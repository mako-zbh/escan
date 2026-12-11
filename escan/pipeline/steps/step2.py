"""Step 2: 分类资产 → Nuclei 扫描（每模板仅扫描专属资产）（自 orchestrator.py 迁出）。"""

from __future__ import annotations

import os
import threading
from pathlib import Path

from ...logging_config import get_logger
from ..errors import StopScanException, check_stop

# monkeypatch 缝：测试替换本模块属性即可拦截 nuclei 子进程调用
from ..nuclei import scan as nuclei_scan_fn
from ..reporting import _log_scan_event
from .common import _match_template_by_filter

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


def run_categorized_step2(poc_path: str, out_dir: Path,
                          task_id: str | None = None, skip_existing: bool = False,
                          stop_event: threading.Event | None = None,
                          filter_str: str = "",
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 2：每个模板只扫描其专属资产，结果合并输出。"""
    from ...database.connection import get_cursor
    from ...database.dao import insert_scan_results as db_insert_results
    from ...database.dao import upsert_poc_template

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
        from .step1 import build_id_map
        id_map = build_id_map(poc_path)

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
        check_stop(stop_event)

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
        from ...database.dao import upsert_poc_template as _upsert_tpl
        from ...database.dao import upsert_template_coverage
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
