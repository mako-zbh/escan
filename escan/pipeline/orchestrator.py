"""扫描流水线编排器 — 分类扫描模式

每个模板的 FOFA 查询结果独立保存，Nuclei 仅用对应模板扫描其专属资产，
ICP 结果按模板名分类输出，避免全量交叉扫描。

4 步骤：
Step 1: YAML tags → FOFA 查询 → 按模板名分类资产
Step 2: 分类资产 → Nuclei 扫描（每模板仅扫描专属资产）
Step 3: 漏洞结果 → 按模板提取 IP/域名
Step 4: IP → ICP 备案查询（按模板名分段）
"""

import json
import os
import queue
import threading
from pathlib import Path

from .. import config  # 运行时配置读取（config.getint 等，勿用快照常量）
from ..config import OUTPUT_DIR
from ..logging_config import get_logger
from ..utils.files import timestamp_dir
from ..utils.network import (
    extract_host_port,
    extract_tags_from_yaml,
    extract_yaml_id,
    is_ipv4,
)
from .cache import (
    get_cached_assets,
    get_scan_stats,
    set_cached_assets,
)
from .fofa import query_fofa, query_fofa_multiple
from .icp import query_ip as reverse_lookup_ip  # IP → 域名反查（仅 ip138）
from .nuclei import scan as nuclei_scan_fn

logger = get_logger("pipeline.orchestrator")

# --- 扫描日志批量写入：单写线程 + 有界队列 --------------------------------
# 原实现每条日志借一次池连接+commit（nuclei 每行 stderr 一条），
# 日志突发会挤占连接池（并发下放大为池耗尽）。改为入队，
# 由后台单写线程聚批后单连接单事务落库；SSE 推送仍即时。
_LOG_QUEUE: "queue.Queue" = queue.Queue(maxsize=20000)
_LOG_WRITER_STARTED = False
_LOG_WRITER_LOCK = threading.Lock()


def _ensure_log_writer() -> None:
    """懒启动后台日志写线程（进程级单例，daemon 随主进程退出）。"""
    global _LOG_WRITER_STARTED
    if _LOG_WRITER_STARTED:
        return
    with _LOG_WRITER_LOCK:
        if _LOG_WRITER_STARTED:
            return
        threading.Thread(target=_log_writer_loop,
                         name="scan-log-writer", daemon=True).start()
        _LOG_WRITER_STARTED = True


def _log_writer_loop() -> None:
    """阻塞取首条，聚齐一小批后单连接单事务写完（失败仅记 debug，不重投）。"""
    from ..database.connection import get_cursor as _get_cursor
    from ..database.dao import insert_scan_log as _insert_log
    while True:
        try:
            first = _LOG_QUEUE.get(timeout=2.0)
        except queue.Empty:
            continue
        batch = [first]
        while len(batch) < 200:
            try:
                batch.append(_LOG_QUEUE.get_nowait())
            except queue.Empty:
                break
        try:
            with _get_cursor() as cur:
                if cur is not None:
                    for tid, step, level, message in batch:
                        _insert_log(cur, tid, step, level, message)
        except Exception as batch_err:
            logger.debug("批量写扫描日志失败 (%d 条): %s",
                         len(batch), batch_err, exc_info=True)


def _enqueue_scan_log(task_id: str, step: int | None, level: str, message: str) -> None:
    """日志入队（有界，满则丢弃本条防内存膨胀；DB 长时间不可用时自然截流）。"""
    _ensure_log_writer()
    try:
        _LOG_QUEUE.put_nowait((task_id, step, level, message))
    except queue.Full:
        logger.debug("扫描日志队列已满，丢弃: %s", message[:100])


# scan_tasks 可更新计数字段白名单（_update_task_step 使用，防止 SQL 拼接注入）
_TASK_COUNT_COLS = {
    "step1_assets": "step1_assets",
    "step2_vulns": "step2_vulns",
    "step3_hosts": "step3_hosts",
    "step4_icp": "step4_icp",
}


def _log_scan_event(task_id: str | None, step: int | None, level: str,
                    message: str, cursor=None) -> None:
    """写入扫描日志到数据库并推送 SSE 事件。

    可在任意后台线程安全调用（通过 lazy import 避免循环依赖）。
    """
    if task_id is None:
        return
    # 1) 写数据库
    from ..database.dao import insert_scan_log as _insert_log
    try:
        if cursor is not None:
            # 调用方已有 cursor（批处理事务内）：直接写，复用其事务
            _insert_log(cursor, task_id, step, level, message)
        else:
            _enqueue_scan_log(task_id, step, level, message)
    except Exception as _log_err:
        # 任务已被删除 / DB 暂不可用等场景：记录但不中断扫描
        logger.debug("写扫描日志失败 (task=%s): %s", task_id, _log_err, exc_info=True)
    # 2) 推送 SSE（后台线程安全 — 使用同步 publish）
    try:
        from ..web.sse import sse_manager as _sse
        _sse.publish_sync(f"{task_id}:logs", "log", {
            "id": None, "step": step, "level": level,
            "message": message, "created_at": None,
        })
    except Exception as _sse_err:
        logger.debug("SSE 推送失败 (task=%s): %s", task_id, _sse_err, exc_info=True)


class StopScanException(Exception):
    """扫描被用户主动停止。"""
    pass


def _check_stop(stop_event: threading.Event | None):
    """检查停止标志，若被设置则抛出 StopScanException。"""
    if stop_event and stop_event.is_set():
        raise StopScanException("扫描已停止")


def _build_region_clause(region: str) -> str:
    """将地域输入转为 FOFA/Hunter 地域过滤片段。

    规则：2-3 位纯大写字母 → country="XX"，其余 → region="XX"
    空字符串 → 不追加过滤。
    """
    region = (region or "").strip()
    if not region:
        return ""
    if region.isascii() and region.isupper() and 2 <= len(region) <= 3 and region.isalpha():
        return f'country="{region}"'
    return f'region="{region}"'


def _resolve_query_fn(engine: str):
    """根据引擎名返回对应的批量查询函数。"""
    if engine == "hunter":
        from .hunter import query_hunter_multiple
        return query_hunter_multiple
    return query_fofa_multiple


def _resolve_single_query_fn(engine: str):
    """根据引擎名返回对应的单条查询函数。"""
    if engine == "hunter":
        from .hunter import query_hunter
        return query_hunter
    return query_fofa


def get_status() -> dict:
    """获取扫描缓存状态。"""
    return get_scan_stats()


# --- 分类扫描（Categorized）---


def _match_template_by_filter(yaml_path: str, keywords: list[str]) -> bool:
    """检查模板是否匹配 filter 关键词。

    两层匹配：
    1. 优先查 fofa_queries.yaml：模板的 FOFA 查询含关键词 → 命中
    2. 回退到 YAML 字段：模板 id/name/tags 含关键词 → 命中

    keywords 中任意一个命中即返回 True。空列表 → 全部模板通过。
    """
    if not keywords:
        return True

    kw_lower = [k.lower() for k in keywords]

    # Layer 1: 从 FOFA store 匹配
    from ..utils.fofa_store import get_fofa_by_template_id
    from ..utils.network import extract_yaml_id

    tid = extract_yaml_id(yaml_path)
    if tid:
        fofa_query = get_fofa_by_template_id(tid)
        if fofa_query:
            fofa_lower = fofa_query.lower()
            if any(kw in fofa_lower for kw in kw_lower):
                return True

    # Layer 2: 回退到 YAML 字段 (id / name / tags)
    try:
        text = open(yaml_path, encoding="utf-8").read()
    except Exception:
        return True  # 读文件失败，不阻塞

    import re
    for m in re.finditer(r"^(?:id|\s*name|\s*tags)\s*:\s*(.+)", text, re.MULTILINE):
        val = m.group(1).strip().strip('"\'')
        if any(kw in val.lower() for kw in kw_lower):
            return True

    return False

def _asset_record(asset, engine: str, query_used: str) -> dict:
    """构造单条资产记录。

    asset: FofaAsset 对象（fofa/hunter 统一返回）或 URL 字符串（向后兼容）。
    """
    from .fofa import FofaAsset, _normalize_dedup_key

    if isinstance(asset, FofaAsset):
        host = asset.ip or asset.host
        return {
            "url": asset.url, "host": host, "port": asset.port,
            "scheme": asset.scheme, "query_used": query_used,
            "title": asset.title,
            "_dedup_key": asset.dedup_key,
        }

    # 向后兼容：纯 URL 字符串
    url = asset
    scheme = "http"
    if "://" in url:
        scheme = url.split("://")[0]
        host_part = url.split("://")[1].split("/")[0]
    else:
        host_part = url.split("/")[0]
    if ":" in host_part:
        host, port_str = host_part.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            port = 443 if scheme == "https" else 80
    else:
        host = host_part
        port = 443 if scheme == "https" else 80
    return {
        "url": url, "host": host, "port": port,
        "scheme": scheme, "query_used": query_used,
        "_dedup_key": _normalize_dedup_key(scheme, host, port),
    }


def _collect_categorized_assets(
    yaml_files: list[str], out_dir: Path, engine: str = "fofa",
    task_id: str | None = None, skip_existing: bool = False,
    region: str = "",
    stop_event: threading.Event | None = None,
    size: int = 100,
    filter_str: str = "",
) -> dict[str, list[str]]:
    """Step 1 核心：逐模板查询 FOFA，资产按模板名分类保存（即时写入）。

    region: 可选地域筛选，如 "CN" → country="CN"，"北京" → region="北京"

    Returns:
        {template_name: [asset_urls]}
    """
    from ..database.connection import get_cursor
    from ..database.dao import insert_discovered_assets as db_insert_assets
    from ..database.dao import upsert_poc_template

    query_fn = _resolve_query_fn(engine)
    cat_dir = out_dir / "categorized"
    cat_dir.mkdir(parents=True, exist_ok=True)

    categorized: dict[str, list[str]] = {}
    template_id_map: dict[str, str] = {}  # filename → real YAML id

    filter_kw = [k.strip() for k in filter_str.split(",") if k.strip()] if filter_str else []

    for filepath in yaml_files:
        filename = os.path.splitext(os.path.basename(filepath))[0]

        # --filter 筛选：不匹配的模板直接跳过
        if filter_kw and not _match_template_by_filter(filepath, filter_kw):
            logger.debug("  [%s] 跳过 (不匹配 filter: %s)", filename, filter_str)
            continue

        # 取 YAML 真实 id，回退至文件名
        real_id = extract_yaml_id(filepath) or filename
        template_id_map[filename] = real_id

        asset_file = cat_dir / f"{filename}_assets.txt"

        # 恢复模式：跳过已有资产文件
        if skip_existing and asset_file.is_file():
            assets = [
                ln for ln in asset_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            categorized[filename] = assets
            logger.info("  [%s] 跳过 (资产文件已存在) → %d 条", filename, len(assets))
            continue

        tags = extract_tags_from_yaml(filepath)
        if not tags:
            logger.warning("  %s → 无 tags，跳过", filename)
            continue

        # 追回地域过滤
        region_clause = _build_region_clause(region)
        if region_clause:
            tags = f"{tags} && {region_clause}"

        _check_stop(stop_event)

        try:
            assets = query_fn([tags], label=filename, size=size)
            # assets 已按去重键去重（FofaAsset 列表），转为 URL 字符串用于文件输出
            categorized[filename] = assets
            count = len(assets)
            logger.info(
                "  [%s] %s → %d 条资产", filename, tags[:60], count
            )
            _log_scan_event(task_id, 1, "INFO",
                            f"[{filename}] 查询 {tags[:50]} → {count} 条资产")
        except Exception as e:
            logger.error(
                "  [%s] 查询失败 | 模板: %s | 查询: %s | 错误: %s: %s",
                filename, filename, tags[:100], type(e).__name__, e,
            )
            categorized[filename] = []
            _log_scan_event(task_id, 1, "ERROR",
                            f"[{filename}] 查询失败: {e}")

        # 即时写入资产文件（崩溃安全）
        if categorized[filename]:
            asset_urls = [a.url if hasattr(a, "url") else a for a in categorized[filename]]
            asset_file.write_text(
                "\n".join(asset_urls) + "\n", encoding="utf-8"
            )

        # 写入数据库
        if task_id and categorized[filename]:
            with get_cursor() as cur:
                if cur is not None:
                    from ..database.dao import get_existing_asset_keys

                    # 确保模板记录存在（满足 FK 约束）
                    upsert_poc_template(cur, {
                        "id": real_id,
                        "name": filename,
                        "severity": None,
                    })

                    records = [
                        _asset_record(a, engine, tags)
                        for a in categorized[filename]
                    ]

                    # 跨任务去重：查询已有资产并过滤
                    hosts = list({r["host"] for r in records if r.get("host")})
                    existing_keys = get_existing_asset_keys(cur, hosts)
                    if existing_keys:
                        before = len(records)
                        records = [r for r in records if r.get("_dedup_key") not in existing_keys]
                        skipped = before - len(records)
                        if skipped:
                            logger.info(
                                "  [%s] 跨任务去重: 跳过 %d 条已有资产",
                                filename, skipped,
                            )

                    if records:
                        try:
                            db_insert_assets(cur, task_id, real_id, records, engine)
                        except Exception as e:
                            logger.error(
                                "  [%s] 入库失败 | 模板: %s | 记录数: %d | 错误: %s: %s",
                                filename, filename, len(records), type(e).__name__, e,
                            )

    # 汇总 JSON 方便程序读取
    _categorized_urls = {
        k: [a.url if hasattr(a, "url") else a for a in v]
        for k, v in categorized.items()
    }
    (cat_dir / "categorized_assets.json").write_text(
        json.dumps(_categorized_urls, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 写入扫描覆盖数据（先确保模板记录存在，满足 FK 约束）
    if task_id:
        from ..database.dao import upsert_poc_template as _upsert_tpl
        from ..database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name, assets in categorized.items():
                    real_id = template_id_map.get(name, name)
                    _upsert_tpl(cur, {"id": real_id, "name": name})
                    upsert_template_coverage(cur, task_id, real_id, {
                        "has_assets": bool(assets),
                        "asset_count": len(assets),
                    })

    total = sum(len(v) for v in categorized.values())
    logger.info(
        "分类资产收集完成: %d 个模板, %d 条资产 → %s",
        len(categorized), total, cat_dir,
    )
    return categorized


def run_categorized_step1(poc_path: str, out_dir: Path, engine: str = "fofa",
                          task_id: str | None = None, skip_existing: bool = False,
                          region: str = "",
                          stop_event: threading.Event | None = None,
                          size: int = 100,
                          filter_str: str = "") -> int:
    """分类 Step 1：收集并分类资产。"""
    poc_abs = os.path.abspath(poc_path)
    if os.path.isfile(poc_abs):
        yaml_files = [poc_abs]
    else:
        yaml_files = [
            os.path.join(poc_abs, f) for f in os.listdir(poc_abs)
            if f.endswith((".yaml", ".yml"))
        ]

    if not yaml_files:
        logger.error("%s 下未找到 YAML 文件", poc_abs)
        return 0

    logger.info("分类 Step 1 (%s): 读取 %d 个 POC 模板", engine.upper(), len(yaml_files))
    categorized = _collect_categorized_assets(
        yaml_files, out_dir, engine, task_id, skip_existing=skip_existing,
        region=region, stop_event=stop_event, size=size,
        filter_str=filter_str,
    )
    return sum(len(v) for v in categorized.values())


def _build_id_map(poc_path: str) -> dict[str, str]:
    """filename(stem) → 模板真实 YAML id（无 id 回退文件名）。

    解决模板 ID 双轨制：poc_templates/scan_results/host_results/icp_results
    全部以真实 id 记账，输出目录内的临时文件仍用文件名。
    """
    id_map: dict[str, str] = {}
    poc_abs = os.path.abspath(poc_path)
    try:
        if os.path.isfile(poc_abs):
            files = [poc_abs]
        else:
            files = [os.path.join(poc_abs, f) for f in os.listdir(poc_abs)
                     if f.endswith((".yaml", ".yml"))]
    except OSError:
        return id_map
    for filepath in files:
        stem = os.path.splitext(os.path.basename(filepath))[0]
        id_map[stem] = extract_yaml_id(filepath) or stem
    return id_map


def run_categorized_step2(poc_path: str, out_dir: Path,
                          task_id: str | None = None, skip_existing: bool = False,
                          stop_event: threading.Event | None = None,
                          filter_str: str = "",
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 2：每个模板只扫描其专属资产，结果合并输出。"""
    from ..database.connection import get_cursor
    from ..database.dao import insert_scan_results as db_insert_results
    from ..database.dao import upsert_poc_template

    cat_dir = out_dir / "categorized"
    if not cat_dir.is_dir():
        logger.error("分类目录不存在: %s，请先执行 Step 1", cat_dir)
        return 0

    # 确保使用绝对路径（避免 Web 线程中相对路径不一致）
    poc_abs = os.path.abspath(poc_path)

    if os.path.isfile(poc_abs):
        templates = {os.path.splitext(os.path.basename(poc_abs))[0]: poc_abs}
    else:
        templates = {}
        for f in os.listdir(poc_abs):
            if f.endswith((".yaml", ".yml")):
                templates[os.path.splitext(f)[0]] = os.path.join(poc_abs, f)

    # filename → real YAML id 映射（未传入时从 poc 目录构建）
    if id_map is None:
        id_map = _build_id_map(poc_path)

    total_hits = 0
    all_lines: list[str] = []
    coverage: dict[str, dict] = {}  # template_name → {was_scanned, hits}

    # 统计：有多少模板需要扫描 vs 跳过
    pending_count = 0
    skip_count = 0
    no_asset_count = 0
    for name in templates:
        result_file = cat_dir / f"{name}_results.txt"
        if skip_existing and result_file.is_file():
            skip_count += 1
            continue
        asset_file = cat_dir / f"{name}_assets.txt"
        if not asset_file.is_file() or asset_file.stat().st_size == 0:
            no_asset_count += 1
            continue
        pending_count += 1

    logger.info(
        "分类 Step 2: %d 个模板 → 扫描 %d / 跳过(已有结果) %d / 无资产 %d",
        len(templates), pending_count, skip_count, no_asset_count,
    )

    filter_kw = [k.strip() for k in filter_str.split(",") if k.strip()] if filter_str else []

    for name, tpath in templates.items():
        real_id = id_map[name]
        _check_stop(stop_event)

        # --filter 筛选
        if filter_kw and not _match_template_by_filter(tpath, filter_kw):
            logger.debug("  [%s] 跳过 (不匹配 filter: %s)", name, filter_str)
            continue

        # 跳过格式异常的模板（如被 markdown 代码块包裹的 .yaml）
        try:
            with open(tpath, encoding="utf-8") as _tf:
                _first_line = _tf.readline().strip()
            if _first_line.startswith("```") or not _first_line:
                logger.warning("  [%s] 跳过（格式异常: %s）", name, tpath)
                _log_scan_event(task_id, 2, "WARNING",
                                f"[{name}] 跳过（格式异常）")
                continue
        except Exception as _fmt_err:
            logger.debug("读取模板首行失败 %s: %s", tpath, _fmt_err, exc_info=True)

        result_file = cat_dir / f"{name}_results.txt"

        # 恢复模式：结果文件已存在则跳过
        if skip_existing and result_file.is_file():
            lines = [
                ln for ln in result_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            coverage[name] = {"was_scanned": True, "hits_found": len(lines)}
            if lines:
                all_lines.extend(f"[{name}] {line}" for line in lines)
                total_hits += len(lines)
            logger.info("  [%s] 跳过 (结果文件已存在) → %d 个漏洞", name, len(lines))
            continue

        asset_file = cat_dir / f"{name}_assets.txt"
        if not asset_file.is_file():
            logger.debug("  [%s] 无资产文件，跳过", name)
            continue

        assets = [
            ln for ln in asset_file.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        if not assets:
            logger.debug("  [%s] 资产为空，跳过", name)
            continue

        # 写入临时目标文件供 nuclei 使用
        tmp_targets = str(cat_dir / f"_{name}_targets.tmp")
        Path(tmp_targets).write_text("\n".join(assets) + "\n", encoding="utf-8")

        logger.info("  [%s] 扫描 %d 个目标...", name, len(assets))
        _log_scan_event(task_id, 2, "INFO",
                        f"[{name}] 扫描 {len(assets)} 个目标...")

        # 实时命中计数：每命中即累计，并按节奏推 SSE（前 10 条逐条，之后每 50 条一条）
        _hit_counter = {"n": 0}

        def _on_nuclei_hit(line: str, _counter=_hit_counter, _name=name) -> None:
            _counter["n"] += 1
            n = _counter["n"]
            if n <= 10 or n % 50 == 0:
                preview = line if len(line) <= 120 else line[:117] + "..."
                tag = f"[{_name}] 命中 #{n}"
                _log_scan_event(task_id, 2, "INFO", f"{tag}: {preview}")

        def _on_nuclei_log(level: str, message: str, _name=name) -> None:
            _log_scan_event(task_id, 2, level.upper(), f"[{_name}] {message}")

        try:
            rc = nuclei_scan_fn(
                tmp_targets, tpath, str(result_file),
                on_hit=_on_nuclei_hit,
                on_log=_on_nuclei_log,
                stop_event=stop_event,
            )
            if rc == 130:
                # 被用户停止：丢弃当前模板的部分结果（恢复时重扫），
                # 标记并向上抛出，由 run_categorized 统一收尾
                result_file.unlink(missing_ok=True)
                raise StopScanException("用户停止扫描")
            if rc != 0:
                # nuclei 失败/崩溃时结果文件是半成品，不能当权威结果，
                # 否则恢复模式见文件即跳过 → 该模板永远只有部分漏洞
                logger.warning("  [%s] nuclei 退出码 %d，丢弃部分结果", name, rc)
                result_file.unlink(missing_ok=True)
        except StopScanException:
            # 停止信号必须冒泡到 run_categorized，不能被下面的 Exception 兜底
            raise
        except FileNotFoundError as e:
            logger.error("  [%s] nuclei 未找到: %s", name, e)
            coverage[name] = {"was_scanned": False, "hits_found": 0}
            continue
        except Exception as e:
            logger.error("  [%s] nuclei 执行异常: %s", name, e)
            result_file.unlink(missing_ok=True)
            coverage[name] = {"was_scanned": False, "hits_found": 0}
            continue

        hits = 0
        if result_file.is_file():
            lines = [
                ln for ln in result_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            if lines:
                all_lines.extend(f"[{name}] {line}" for line in lines)
                total_hits += len(lines)
                hits = len(lines)
                logger.info("  [%s] 发现 %d 个漏洞", name, hits)
                _log_scan_event(task_id, 2, "INFO",
                                f"[{name}] 发现 {hits} 个漏洞")

                # 写入数据库
                if task_id:
                    with get_cursor() as cur:
                        if cur is not None:
                            upsert_poc_template(cur, {"id": real_id, "name": name})
                            db_insert_results(cur, task_id, real_id, lines)

        coverage[name] = {"was_scanned": True, "hits_found": hits}

        # 清理临时文件
        if os.path.isfile(tmp_targets):
            os.remove(tmp_targets)

    # 写入扫描覆盖数据
    if task_id and coverage:
        from ..database.dao import upsert_poc_template as _upsert_tpl
        from ..database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name, cov in coverage.items():
                    real_id = id_map.get(name, name)
                    _upsert_tpl(cur, {"id": real_id, "name": name})
                    upsert_template_coverage(cur, task_id, real_id, cov)

    # 合并所有结果到 nuclei_results.txt
    merged_file = out_dir / "nuclei_results.txt"
    merged_file.write_text("\n".join(all_lines) + "\n", encoding="utf-8")
    logger.info(
        "分类 Step 2 完成: %d 个模板扫描, %d 个漏洞 → %s",
        len(templates), total_hits, merged_file,
    )
    return total_hits


def run_categorized_step3(out_dir: Path, task_id: str | None = None,
                          skip_existing: bool = False,
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 3：从每个模板的 nuclei 结果提取 host，保留模板标签（即时写入）。"""
    from ..database.connection import get_cursor
    from ..database.dao import insert_host_results as db_insert_hosts

    cat_dir = out_dir / "categorized"
    if not cat_dir.is_dir():
        logger.error("分类目录不存在: %s", cat_dir)
        return 0

    all_hosts: set[str] = set()
    template_hosts: dict[str, list[str]] = {}

    for result_file in sorted(cat_dir.iterdir()):
        if not result_file.name.endswith("_results.txt"):
            continue
        template_name = result_file.name[:-len("_results.txt")]
        target_file = cat_dir / f"{template_name}_targets.txt"

        # 恢复模式：跳过已有 targets 文件
        if skip_existing and target_file.is_file():
            hosts = set(
                h for h in target_file.read_text(encoding="utf-8").splitlines()
                if h.strip()
            )
            template_hosts[template_name] = sorted(hosts)
            all_hosts.update(hosts)
            logger.info("  [%s] 跳过 (targets 文件已存在) → %d 个 host", template_name, len(hosts))
            continue

        hosts = set()
        for line in result_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            for prefix in ("http://", "https://"):
                idx = line.find(prefix)
                if idx != -1:
                    line = line[idx:]
                    break
            r = extract_host_port(line)
            if r:
                _, hostname, _ = r
                hosts.add(hostname)

        template_hosts[template_name] = sorted(hosts)
        all_hosts.update(hosts)
        logger.info("  [%s] 提取 %d 个 host", template_name, len(hosts))

        # 即时写入 targets 文件（崩溃安全）
        if hosts:
            target_file.write_text("\n".join(sorted(hosts)) + "\n", encoding="utf-8")

        # 实时写入数据库
        if task_id and hosts:
            with get_cursor() as cur:
                if cur is not None:
                    real_id = (id_map or {}).get(template_name, template_name)
                    db_insert_hosts(cur, task_id, template_name, list(hosts),
                                    template_id=real_id)

    # 汇总 targets.txt（兼容）
    targets_out = out_dir / "targets.txt"
    targets_out.write_text(
        "\n".join(sorted(all_hosts)) + "\n", encoding="utf-8"
    )

    ip_count = sum(1 for h in all_hosts if is_ipv4(h))
    domain_count = len(all_hosts) - ip_count
    logger.info(
        "分类 Step 3 完成: %d 个模板, %d 个 host（IP: %d, 域名: %d）",
        len(template_hosts), len(all_hosts), ip_count, domain_count,
    )

    # 写入覆盖数据
    if task_id and template_hosts:
        from ..database.dao import upsert_poc_template as _upsert_tpl
        from ..database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name in template_hosts:
                    real_id = (id_map or {}).get(name, name)
                    _upsert_tpl(cur, {"id": real_id, "name": real_id})
                    upsert_template_coverage(cur, task_id, real_id, {
                        "hosts_extracted": len(template_hosts[name]),
                    })

    return len(all_hosts)


def run_categorized_step4(out_dir: Path, task_id: str | None = None,
                          skip_existing: bool = False,
                          processed_templates: set | None = None,
                          stop_event: threading.Event | None = None,
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 4：从 nuclei_results.txt 按模板名分组提取 host，分别 ICP 查询。"""
    from ..database.connection import get_cursor
    from ..database.dao import insert_icp_results as db_insert_icp

    nuclei_file = out_dir / "nuclei_results.txt"
    if not nuclei_file.is_file():
        logger.error("nuclei_results.txt 不存在: %s", nuclei_file)
        return 0

    # 恢复模式：从已有 icp_results.txt 解析已处理的模板
    already_processed: set[str] = set(processed_templates) if processed_templates else set()
    icp_out = out_dir / "icp_results.txt"
    if skip_existing and not already_processed and icp_out.is_file():
        for line in icp_out.read_text(encoding="utf-8").splitlines():
            if line.startswith("模板: "):
                already_processed.add(line[4:].strip())

    # 从 nuclei_results.txt 按模板名分组提取 host
    # 格式: [template_name] [protocol] [severity] url
    template_hosts: dict[str, set[str]] = {}
    for line in nuclei_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or not line.startswith("["):
            continue
        end = line.find("]")
        if end == -1:
            continue
        template_name = line[1:end]

        for prefix in ("http://", "https://"):
            idx = line.find(prefix)
            if idx != -1:
                url_part = line[idx:]
                r = extract_host_port(url_part)
                if r:
                    _, hostname, _ = r
                    template_hosts.setdefault(template_name, set()).add(hostname)
                break

    if not template_hosts:
        logger.warning("nuclei_results.txt 中未提取到 host")
        return 0

    total_ips = 0
    found_total = 0  # 有 ICP 备案数据的 IP 数
    new_entries: list[str] = []

    total_templates = len(template_hosts)
    total_ips_all = sum(
        1 for h_list in template_hosts.values()
        for h in h_list if is_ipv4(h)
    )
    _log_scan_event(task_id, 4, "INFO",
        f"ICP 备案将查询 {total_ips_all} 个 IP（约 {total_ips_all * 5 // 60} 分钟），请耐心等待")
    processed_count = 0
    for template_name in sorted(template_hosts):
        _check_stop(stop_event)

        # 恢复模式：跳过已处理的模板
        if skip_existing and template_name in already_processed:
            logger.info("  [%s] 跳过 (ICP 已处理)", template_name)
            continue

        hosts = template_hosts[template_name]
        ips = [h for h in hosts if is_ipv4(h)]
        domains = [h for h in hosts if not is_ipv4(h)]
        processed_count += 1

        # Step A: IP → 域名反查（仅 ip138，并行）
        from concurrent.futures import ThreadPoolExecutor, as_completed
        all_results: list[dict] = []
        ip_domains: set[str] = set()
        ip_results: dict[str, dict | Exception] = {}
        with ThreadPoolExecutor(max_workers=config.getint("ICP_THREADS", "2")) as pool:
            futures = {pool.submit(reverse_lookup_ip, ip): ip for ip in ips}
            for future in as_completed(futures):
                ip = futures[future]
                total_ips += 1
                try:
                    res = future.result()
                    ip_results[ip] = res
                    for entry in res.get("results", []):
                        d = entry.get("domain")
                        if d:
                            ip_domains.add(d)
                except Exception as e:
                    logger.warning("  [%s] IP 反查失败: %s → %s", template_name, ip, e)
                    ip_results[ip] = e

                # 每 10 个 IP 或全部完成时输出进度日志
                ip_done = sum(1 for v in ip_results.values()) if ip_results else 0
                if ip_done % 10 == 0 or ip_done == len(ips):
                    _log_scan_event(task_id, 4, "INFO",
                        f"ICP 进度: [{processed_count}/{total_templates}] {template_name} "
                        f"({ip_done}/{len(ips)} IP, 累计 {total_ips} 个, 已备案 {found_total})")
                    _update_task_step(task_id, 4, step4_icp=found_total)

        # 按原始 IP 顺序整理结果
        for ip in ips:
            entry = ip_results.get(ip)
            if isinstance(entry, Exception):
                all_results.append({"ip": ip, "results": [], "error": str(entry)})
            elif entry is not None:
                all_results.append(entry)

        # Step B: 域名 → MIIT ICP 备案（反查得到的域名 + nuclei 直接提取的域名）
        from .miit_icp import format_output as miit_format
        from .miit_icp import query_icp_batch as miit_query_batch

        all_domains = list(ip_domains | set(domains))
        if all_domains:
            try:
                miit_results = miit_query_batch(all_domains)
                for miit_entry in miit_results:
                    if miit_entry.get("results"):
                        all_results.append(miit_entry)
            except Exception as e:
                logger.error("  [%s] MIIT ICP 查询失败: %s", template_name, e)

        output_line = miit_format(all_results, template_name)
        new_entries.append(output_line + "\n")

        with open(icp_out, "a", encoding="utf-8") as f:
            f.write(output_line + "\n")

        # 写入数据库（icp_results + icp_stats）
        if task_id and all_results:
            with get_cursor() as cur:
                if cur is not None:
                    # 构建 IP/域名 → asset_id 映射（覆盖爱站/ip138 的 IP 和 MIIT 的域名）
                    asset_map: dict[str, str] = {}
                    hosts_for_map = [
                        e["ip"] for e in all_results
                        if e.get("ip")
                    ]
                    if hosts_for_map:
                        cur.execute("""
                            SELECT DISTINCT ON (host) host, asset_id
                            FROM discovered_assets
                            WHERE task_id = %s AND host = ANY(%s)
                        """, (task_id, hosts_for_map))
                        asset_map = {row[0]: row[1] for row in cur.fetchall()}

                    real_id = (id_map or {}).get(template_name, template_name)
                    db_insert_icp(cur, task_id, all_results, real_id, asset_map)

                    # 计算 ICP 统计指标
                    ips_with_data = 0
                    domains_found = 0
                    domains_with_icp = 0

                    for item in all_results:
                        if item.get("error") or not item.get("results"):
                            continue
                        has_data = False
                        for entry in item["results"]:
                            domains_found += 1
                            if entry.get("icp"):
                                domains_with_icp += 1
                                has_data = True
                        if has_data:
                            ips_with_data += 1

                    found_total += ips_with_data

                    from ..database.dao import upsert_poc_template as _upsert_tpl
                    from ..database.dao import upsert_template_icp_stats
                    _upsert_tpl(cur, {"id": real_id, "name": real_id})
                    upsert_template_icp_stats(cur, task_id, real_id, {
                        "ips_queried": len(ips),
                        "ips_with_data": ips_with_data,
                        "domains_found": domains_found,
                        "domains_with_icp": domains_with_icp,
                        "icp_api_supplement": 0,
                    })

        # 标记模板完成（供断点追踪）
        if skip_existing:
            from .checkpoint import mark_step4_template_done
            mark_step4_template_done(out_dir, task_id, template_name)

        logger.info(
            "  [%s] ICP: %d 个 IP（反查）, %d 个域名（MIIT）",
            template_name, len(ips), len(all_domains),
        )

    logger.info("分类 Step 4 完成: %d 个模板, %d 个 IP → %s",
                 len(template_hosts), total_ips, icp_out)

    # 写入覆盖数据
    if task_id and template_hosts:
        from ..database.dao import upsert_poc_template as _upsert_tpl
        from ..database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name in template_hosts:
                    if not skip_existing or name not in already_processed:
                        _upsert_tpl(cur, {"id": name, "name": name})
                        upsert_template_coverage(cur, task_id, name, {
                            "icp_queried": True,
                        })

    return found_total


def _update_task_step(task_id: str | None, step: int, **counts: int) -> None:
    """更新 scan_tasks 的 current_step 和计数，失败静默忽略。

    counts: 可选的 step1_assets/step2_vulns/step3_hosts/step4_icp 实时更新。
    列名经白名单映射，绝不将键名直接拼进 SQL。
    """
    if not task_id:
        return
    try:
        from ..database.connection import get_cursor
        with get_cursor() as cur:
            if cur is not None:
                safe_cols = [
                    (_TASK_COUNT_COLS[k], counts[k])
                    for k in ("step1_assets", "step2_vulns", "step3_hosts", "step4_icp")
                    if k in counts
                ]
                if safe_cols:
                    cols = ", ".join(f"{col} = %s" for col, _ in safe_cols)
                    vals = [v for _, v in safe_cols]
                    cur.execute(
                        f"UPDATE scan_tasks SET current_step = %s, {cols} WHERE task_id = %s",
                        [step, *vals, task_id],
                    )
                else:
                    cur.execute(
                        "UPDATE scan_tasks SET current_step = %s WHERE task_id = %s",
                        (step, task_id),
                    )
    except Exception:
        import logging as _lg
        _lg.getLogger(__name__).warning("更新任务进度失败: %s", task_id, exc_info=True)


def _count_existing_assets(out_dir: Path) -> int:
    cat_dir = out_dir / "categorized"
    total = 0
    if cat_dir.is_dir():
        for f in cat_dir.iterdir():
            if f.name.endswith("_assets.txt"):
                total += sum(1 for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip())
    return total


def _count_existing_results(out_dir: Path) -> int:
    cat_dir = out_dir / "categorized"
    total = 0
    if cat_dir.is_dir():
        for f in cat_dir.iterdir():
            if f.name.endswith("_results.txt"):
                total += sum(1 for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip())
    return total


def _count_existing_hosts(out_dir: Path) -> int:
    targets_file = out_dir / "targets.txt"
    if targets_file.is_file():
        return sum(1 for ln in targets_file.read_text(encoding="utf-8").splitlines() if ln.strip())
    return 0


def _count_icp_entries(out_dir: Path) -> int:
    icp_file = out_dir / "icp_results.txt"
    total = 0
    if icp_file.is_file():
        for line in icp_file.read_text(encoding="utf-8").splitlines():
            if "- 备案号:" in line:
                total += 1
    return total


def _all_steps_done_result(out_dir: Path) -> dict:
    """所有步骤已完成时的返回结果（基于已有输出文件计数）。"""
    return {
        "step1": _count_existing_assets(out_dir),
        "step2": _count_existing_results(out_dir),
        "step3": _count_existing_hosts(out_dir),
        "step4": _count_icp_entries(out_dir),
    }


def _resolve_resume_or_new(
    scan_type: str,
    poc_path: str,
    engine: str,
    resume_from_dir: Path | None,
    task_id: str | None,
    region: str,
    create_task_if_missing: bool,
    resume_label: str,
    filter_str: str = "",
) -> tuple[Path, dict, str | None, int | None, bool]:
    """统一处理「恢复模式」与「新建模式」分支。

    被 run_categorized 与 run_categorized_incremental 共用，消除两者在该段的
    逐字重复。返回 (out_dir, cp, task_id, resume_step, is_resume)；
    当 resume_step 为 None 表示全部已完成，调用方应直接返回 _all_steps_done_result。

    Args:
        scan_type: "categorized" 或 "categorized_incremental"（写入 checkpoint）
        create_task_if_missing: 新建模式下是否创建 scan_task（incremental 不创建）
        resume_label: 恢复日志文案（如"恢复扫描"/"恢复增量扫描"）
    """
    from ..database.connection import get_cursor
    from ..database.dao import create_scan_task
    from .checkpoint import (
        get_resume_step,
        infer_checkpoint,
        init_checkpoint,
        load_checkpoint,
    )

    if resume_from_dir is not None:
        # --- 恢复模式 ---
        out_dir = resume_from_dir
        cp = load_checkpoint(out_dir) or infer_checkpoint(out_dir, scan_type, engine, poc_path)
        task_id = cp.get("task_id")
        region = cp.get("region", region)  # 从断点恢复 region，命令行传入的作为回退
        if not filter_str:
            filter_str = cp.get("filter", "")  # 从断点恢复 filter

        # 校验 task_id 在数据库中是否仍存在（可能已被前端删除）
        if task_id:
            with get_cursor() as cur:
                if cur is not None:
                    cur.execute("SELECT 1 FROM scan_tasks WHERE task_id = %s", (task_id,))
                    if not cur.fetchone():
                        logger.warning("断点中的 task_id 已不存在 (%s)，创建新任务", task_id)
                        task_id = create_scan_task(cur, cp["scan_type"], cp.get("engine", engine), str(out_dir))
                        cp["task_id"] = task_id

        resume_step = get_resume_step(cp)
        if resume_step is None:
            logger.info("所有步骤已完成: %s", out_dir)
            return out_dir, cp, task_id, None, True
        logger.info("%s (%s): 从 Step %d 继续 → %s", resume_label, engine.upper(), resume_step, out_dir)
    else:
        # --- 新建模式 ---
        out_dir = timestamp_dir(
            os.path.join(OUTPUT_DIR, "pipeline")
        )
        logger.info("开始%s (%s)，输出目录: %s", resume_label, engine.upper(), out_dir)
        if task_id:
            # Web 触发时 task_id 已存在但 output_dir 是占位字符串，更新为真实路径
            with get_cursor() as cur:
                if cur is not None:
                    cur.execute(
                        "UPDATE scan_tasks SET output_dir = %s WHERE task_id = %s",
                        (str(out_dir), task_id),
                    )
        elif create_task_if_missing:
            with get_cursor() as cur:
                task_id = create_scan_task(cur, scan_type, engine, str(out_dir))
        cp = init_checkpoint(out_dir, scan_type, engine, poc_path, task_id, region=region, filter_str=filter_str)
        resume_step = 1

    is_resume = resume_from_dir is not None
    return out_dir, cp, task_id, resume_step, is_resume


def _run_steps_234(
    out_dir: Path,
    poc_path: str,
    resume_step: int,
    task_id: str | None,
    is_resume: bool,
    cp: dict,
    stop_event: threading.Event | None,
    track_task: bool,
    step2_start_note: str = "",
    filter_str: str = "",
) -> tuple[int, int, int]:
    """统一编排 Step 2（Nuclei）/ Step 3（Host）/ Step 4（ICP）。

    被 run_categorized 与 run_categorized_incremental 共用。

    Args:
        track_task: True 时向 checkpoint 传真实 task_id 并更新任务进度
                    （run_categorized）；False 时传 None 且不更新（incremental）。
                    注意 mark_step_* 的 task_id 参数当前未使用，传 None 无副作用。
        step2_start_note: Step 2 开始日志的附加说明（如资产数），可选。
    Returns:
        (vuln_count, host_count, ip_count)
    """
    from .checkpoint import mark_step_completed, mark_step_started
    # checkpoint 的 task_id 参数：track_task=False 时传 None（与原 incremental 行为一致）
    ckpt_tid = task_id if track_task else None

    # ==== Step 2: Nuclei 扫描 ====
    if resume_step <= 2:
        logger.info("--- Step 2: Nuclei 扫描 ---")
        mark_step_started(out_dir, ckpt_tid, 2)
        if track_task:
            _update_task_step(task_id, 2)
        start_msg = "开始 Nuclei 漏洞扫描"
        if step2_start_note:
            start_msg = f"{start_msg} — {step2_start_note}"
        _log_scan_event(task_id, 2, "INFO", start_msg)
        id_map = _build_id_map(poc_path)
        vuln_count = run_categorized_step2(poc_path, out_dir, task_id,
                                           skip_existing=is_resume,
                                           stop_event=stop_event,
                                           filter_str=filter_str,
                                           id_map=id_map)
        mark_step_completed(out_dir, ckpt_tid, 2)
        logger.info("Step 2 完成: 共发现 %d 个漏洞", vuln_count)
        if track_task:
            _update_task_step(task_id, 2, step2_vulns=vuln_count)
        _log_scan_event(task_id, 2, "INFO",
                        f"Nuclei 扫描完成: 共发现 {vuln_count} 个漏洞")
    else:
        vuln_count = _count_existing_results(out_dir)
        logger.info("Step 2 跳过（已完成）: %d 个漏洞", vuln_count)
        if track_task:
            _log_scan_event(task_id, None, "INFO",
                            f"Step 2 跳过（已存在结果）: {vuln_count} 个漏洞")

    # ==== Step 3: Host 提取 ====
    if resume_step <= 3:
        logger.info("--- Step 3: Host/IP 提取 ---")
        mark_step_started(out_dir, ckpt_tid, 3)
        if track_task:
            _update_task_step(task_id, 3)
        _log_scan_event(task_id, 3, "INFO", "开始提取 Host/IP")
        # step3 的 task_id：incremental 原传 None，此处保持一致
        step3_tid = task_id if track_task else None
        host_count = run_categorized_step3(out_dir, step3_tid,
                                           skip_existing=is_resume, id_map=id_map)
        mark_step_completed(out_dir, ckpt_tid, 3)
        logger.info("Step 3 完成: 提取 %d 个 host", host_count)
        if track_task:
            _update_task_step(task_id, 3, step3_hosts=host_count)
        _log_scan_event(task_id, 3, "INFO",
                        f"Host 提取完成: 共 {host_count} 个 host")
    else:
        host_count = _count_existing_hosts(out_dir)
        logger.info("Step 3 跳过（已完成）: %d 个 host", host_count)
        if track_task:
            _log_scan_event(task_id, None, "INFO",
                            f"Step 3 跳过（已存在结果）: {host_count} 个 host")

    # ==== Step 4: ICP 备案查询 ====
    if resume_step <= 4:
        logger.info("--- Step 4: ICP 备案查询 ---")
        processed = set(cp.get("step4_templates", [])) if is_resume else None
        mark_step_started(out_dir, ckpt_tid, 4)
        if track_task:
            _update_task_step(task_id, 4)
        _log_scan_event(task_id, 4, "INFO", "开始 ICP 备案查询")
        # step4 两模式均传真实 task_id（与原实现一致）
        ip_count = run_categorized_step4(out_dir, task_id,
                                         skip_existing=is_resume,
                                         processed_templates=processed,
                                         stop_event=stop_event,
                                         id_map=id_map)
        mark_step_completed(out_dir, ckpt_tid, 4)
        logger.info("Step 4 完成: 查询 %d 个 IP", ip_count)
        if track_task:
            _update_task_step(task_id, 4, step4_icp=ip_count)
        _log_scan_event(task_id, 4, "INFO",
                        f"ICP 备案查询完成: 共查询 {ip_count} 个 IP")
    else:
        ip_count = _count_icp_entries(out_dir)
        logger.info("Step 4 跳过（已完成）: %d 个 IP", ip_count)
        if track_task:
            _log_scan_event(task_id, None, "INFO",
                            f"Step 4 跳过（已存在结果）: {ip_count} 个 IP")

    return vuln_count, host_count, ip_count


def run_categorized(
    poc_path: str | None = None, engine: str = "fofa",
    resume_from_dir: Path | None = None,
    task_id: str | None = None,
    stop_event: threading.Event | None = None,
    region: str = "",
    size: int = 100,
    filter_str: str = "",
) -> dict:
    """执行分类扫描流水线（推荐）：每个模板独立查询+扫描，ICP 按模板分类。

    支持断点续扫：传入 resume_from_dir 从上次中断位置继续。
    task_id: 可选，外部预创建的 scan_tasks ID，传入后不再重复创建。
    stop_event: 可选，用于外部停止扫描。
    region: 可选地域筛选，如 "CN" → country="CN"，"北京" → region="北京"
    """
    if poc_path is None:
        from .. import config as _cfg
        poc_path = str(_cfg.ROOT_DIR / "nuclei-poc")
    from ..database.connection import get_cursor
    from ..database.dao import complete_scan_task
    from .checkpoint import mark_step_completed, mark_step_started

    out_dir, cp, task_id, resume_step, is_resume = _resolve_resume_or_new(
        scan_type="categorized", poc_path=poc_path, engine=engine,
        resume_from_dir=resume_from_dir, task_id=task_id, region=region,
        create_task_if_missing=True, resume_label="分类扫描",
        filter_str=filter_str,
    )
    if resume_step is None:
        return _all_steps_done_result(out_dir)

    assets_out = str(out_dir / f"{engine}_assets.txt")

    total_templates = len([
        f for f in os.listdir(os.path.abspath(poc_path))
        if f.endswith((".yaml", ".yml"))
    ]) if os.path.isdir(poc_path) else 1

    # ==== Step 1: 资产收集 ====
    if resume_step <= 1:
        logger.info("--- Step 1: FOFA 资产收集 (%d 个模板) ---", total_templates)
        mark_step_started(out_dir, task_id, 1)
        _update_task_step(task_id, 1)
        _log_scan_event(task_id, 1, "INFO",
                        f"开始收集资产 — 引擎: {engine.upper()}, 模板数: {total_templates}, 每模板: {size} 条")
        asset_count = run_categorized_step1(poc_path, out_dir, engine, task_id,
                                            skip_existing=is_resume,
                                            region=region,
                                            stop_event=stop_event,
                                            size=size,
                                            filter_str=filter_str)
        mark_step_completed(out_dir, task_id, 1)
        logger.info("Step 1 完成: 共收集 %d 条资产", asset_count)
        _update_task_step(task_id, 1, step1_assets=asset_count)
        _log_scan_event(task_id, 1, "INFO",
                        f"资产收集完成: 共 {asset_count} 条资产")
    else:
        asset_count = _count_existing_assets(out_dir)
        logger.info("Step 1 跳过（已完成）: %d 条资产", asset_count)
        _log_scan_event(task_id, None, "INFO",
                        f"Step 1 跳过（已存在缓存）: {asset_count} 条资产")

    # 汇总全部资产到 fofa_assets.txt（兼容）
    cat_dir = out_dir / "categorized"
    all_assets: set[str] = set()
    if cat_dir.is_dir():
        for f in cat_dir.iterdir():
            if f.name.endswith("_assets.txt"):
                for line in f.read_text(encoding="utf-8").splitlines():
                    if line.strip():
                        all_assets.add(line.strip())
    Path(assets_out).parent.mkdir(parents=True, exist_ok=True)
    Path(assets_out).write_text("\n".join(sorted(all_assets)) + "\n", encoding="utf-8")

    # ==== Step 2/3/4: Nuclei / Host / ICP ====
    vuln_count, host_count, ip_count = _run_steps_234(
        out_dir=out_dir, poc_path=poc_path, resume_step=resume_step,
        task_id=task_id, is_resume=is_resume, cp=cp,
        stop_event=stop_event, track_task=True,
        step2_start_note=f"资产数: {len(all_assets)}",
        filter_str=filter_str,
    )

    results = {
        "step1": asset_count,
        "step2": vuln_count,
        "step3": host_count,
        "step4": ip_count,
        "output_dir": str(out_dir),
    }

    # 标记任务完成
    if task_id:
        with get_cursor() as cur:
            complete_scan_task(cur, task_id, "completed", results)

    # 扫描完成后刷新资产库（资产分类/ICP 关联即时可见；失败不阻断）
    try:
        from ..database.connection import get_cursor as _gc2
        from ..database.dao import refresh_asset_library
        with _gc2() as _cur2:
            if _cur2 is not None:
                refresh_asset_library(_cur2)
    except Exception as _al_err:
        logger.warning("刷新资产库失败（不阻断扫描收尾）: %s", _al_err, exc_info=True)

    logger.info("分类扫描完成: %s", results)
    logger.info("输出目录: %s", out_dir)
    return results


def run_categorized_incremental(
    poc_path: str | None = None, engine: str = "fofa",
    resume_from_dir: Path | None = None,
    task_id: str | None = None,
    stop_event: threading.Event | None = None,
    region: str = "",
    size: int = 100,
    filter_str: str = "",
) -> dict:
    """增量分类扫描：跳过已缓存的查询，只扫描新资产。支持断点续扫。
    task_id: 可选，外部预创建的 scan_tasks ID，传入后不再重复创建。
    stop_event: 可选，用于外部停止扫描。
    region: 可选地域筛选，如 "CN" → country="CN"，"北京" → region="北京"
    """
    if poc_path is None:
        from .. import config as _cfg
        poc_path = str(_cfg.ROOT_DIR / "nuclei-poc")
    from .checkpoint import mark_step_completed, mark_step_started

    out_dir, cp, task_id, resume_step, is_resume = _resolve_resume_or_new(
        scan_type="categorized_incremental", poc_path=poc_path, engine=engine,
        resume_from_dir=resume_from_dir, task_id=task_id, region=region,
        create_task_if_missing=False, resume_label="增量分类扫描",
        filter_str=filter_str,
    )
    if resume_step is None:
        return _all_steps_done_result(out_dir)

    # ==== Step 1: 资产收集（缓存命中逻辑，incremental 独有） ====
    if resume_step <= 1:
        # 先枚举 yaml_files（避免在日志行引用未定义变量，修复原 NameError）
        if os.path.isfile(poc_path):
            yaml_files = [poc_path]
        else:
            yaml_files = [
                os.path.join(poc_path, f) for f in os.listdir(poc_path)
                if f.endswith((".yaml", ".yml"))
            ]
        logger.info("--- Step 1: 增量资产收集 (%d 个模板) ---", len(yaml_files))
        mark_step_started(out_dir, None, 1)
        _log_scan_event(task_id, 1, "INFO",
                        f"开始增量资产收集 — 引擎: {engine.upper()}")

        if is_resume:
            # 恢复：用 step1 标准函数（自带 skip_existing + 缓存命中逻辑）
            asset_count = run_categorized_step1(poc_path, out_dir, engine,
                                                task_id=None, skip_existing=True,
                                                region=region,
                                                stop_event=stop_event,
                                                size=size,
                                                filter_str=filter_str)
        else:
            # 新建：缓存命中逻辑
            single_query_fn = _resolve_single_query_fn(engine)
            categorized: dict[str, list[str]] = {}
            new_count = 0
            cache_count = 0
            cat_dir = out_dir / "categorized"
            cat_dir.mkdir(parents=True, exist_ok=True)

            for filepath in yaml_files:
                template_name = os.path.splitext(os.path.basename(filepath))[0]
                tags = extract_tags_from_yaml(filepath)
                if not tags:
                    continue

                cached = get_cached_assets(tags, engine)
                if cached is not None:
                    categorized[template_name] = cached
                    cache_count += 1
                    (cat_dir / f"{template_name}_assets.txt").write_text(
                        "\n".join(cached) + "\n", encoding="utf-8"
                    )
                    continue

                try:
                    assets = single_query_fn(tags, size=size, label=template_name)
                    # assets 已按去重键去重（FofaAsset 列表），转为 URL 字符串用于缓存和文件
                    asset_urls = [a.url if hasattr(a, "url") else a for a in assets]
                    categorized[template_name] = asset_urls
                    set_cached_assets(tags, asset_urls, engine)
                    new_count += 1
                    logger.info("  [%s] %s → %d 条资产(新)", template_name, tags[:60], len(assets))
                    _log_scan_event(task_id, 1, "INFO",
                                    f"[{template_name}] 查询 {tags[:50]} → {len(assets)} 条资产(新)")
                except Exception as e:
                    logger.error("  [%s] 查询失败: %s", template_name, e)
                    categorized[template_name] = []

                (cat_dir / f"{template_name}_assets.txt").write_text(
                    "\n".join(categorized[template_name]) + "\n", encoding="utf-8"
                )

            (cat_dir / "categorized_assets.json").write_text(
                json.dumps(categorized, ensure_ascii=False, indent=2), encoding="utf-8"
            )

            total_assets = sum(len(v) for v in categorized.values())
            asset_count = total_assets
            logger.info(
                "增量分类 Step 1: %d 个模板, %d 条资产 (缓存%d, 新增%d)",
                len(categorized), total_assets, cache_count, new_count,
            )
            _log_scan_event(task_id, 1, "INFO",
                            f"增量资产收集完成: {total_assets} 条资产 (缓存{cache_count}, 新增{new_count})")

        mark_step_completed(out_dir, None, 1)

        # 汇总全部资产
        assets_out = str(out_dir / f"{engine}_assets.txt")
        all_assets = set()
        cat_dir = out_dir / "categorized"
        if cat_dir.is_dir():
            for f in cat_dir.iterdir():
                if f.name.endswith("_assets.txt"):
                    for line in f.read_text(encoding="utf-8").splitlines():
                        if line.strip():
                            all_assets.add(line.strip())
        Path(assets_out).parent.mkdir(parents=True, exist_ok=True)
        Path(assets_out).write_text("\n".join(sorted(all_assets)) + "\n", encoding="utf-8")
    else:
        asset_count = _count_existing_assets(out_dir)

    # ==== Step 2/3/4: Nuclei / Host / ICP ====
    vuln_count, host_count, ip_count = _run_steps_234(
        out_dir=out_dir, poc_path=poc_path, resume_step=resume_step,
        task_id=task_id, is_resume=is_resume, cp=cp,
        stop_event=stop_event, track_task=False,
        filter_str=filter_str,
    )

    results = {
        "step1": asset_count,
        "step2": vuln_count,
        "step3": host_count,
        "step4": ip_count,
        "output_dir": str(out_dir),
    }
    logger.info("增量分类扫描完成: %s", results)
    return results
