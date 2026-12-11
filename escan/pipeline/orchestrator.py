"""扫描流水线编排器 — 分类扫描模式（facade + 顶层编排）

Phase 01 Wave 2 拆分后，本模块只保留：
- 顶层编排：run_categorized / run_categorized_incremental / _run_steps_234
- 兼容门面：re-export 拆分后的公共 API 与内部助手（cli/routes/tests 零改动）

拆分后的职责归属：
- pipeline/steps/{step1..4}.py — 4 个步骤业务体
- pipeline/resume.py          — 断点续扫状态机 + 产物计数
- pipeline/reporting.py       — 日志批量落库 + 任务进度更新 + 事件发布
- pipeline/engines.py         — FOFA/Hunter 引擎分发与查询语法
- pipeline/steps/common.py    — 模板筛选 / 资产记录构造
- pipeline/errors.py          — StopScanException / 停止信号

每个模板的 FOFA 查询结果独立保存，Nuclei 仅用对应模板扫描其专属资产，
ICP 结果按模板名分类输出，避免全量交叉扫描。

4 步骤：
Step 1: YAML tags → FOFA 查询 → 按模板名分类资产
Step 2: 分类资产 → Nuclei 扫描（每模板仅扫描专属资产）
Step 3: 漏洞结果 → 按模板提取 IP/域名
Step 4: IP → ICP 备案查询（按模板名分段）
"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .. import config
from ..logging_config import get_logger
from ..utils.network import extract_tags_from_yaml
from .cache import (
    get_cached_assets,
    get_scan_stats,
    set_cached_assets,
)
from .engines import (
    build_region_clause as build_region_clause,
)
from .engines import (
    resolve_query_fn as resolve_query_fn,
)
from .engines import (
    resolve_single_query_fn as resolve_single_query_fn,
)
from .errors import StopScanException as StopScanException
from .errors import check_stop as check_stop
from .reporting import _log_scan_event as _log_scan_event
from .reporting import _update_task_step as _update_task_step
from .resume import (
    _all_steps_done_result as _all_steps_done_result,
)
from .resume import (
    _count_existing_assets as _count_existing_assets,
)
from .resume import (
    _count_existing_hosts as _count_existing_hosts,
)
from .resume import (
    _count_existing_results as _count_existing_results,
)
from .resume import (
    _count_icp_entries as _count_icp_entries,
)
from .resume import (
    _resolve_resume_or_new as _resolve_resume_or_new,
)
from .steps import (
    build_id_map as build_id_map,
)
from .steps import (
    collect_categorized_assets as collect_categorized_assets,
)
from .steps import (
    run_categorized_step1 as run_categorized_step1,
)
from .steps import (
    run_categorized_step2 as run_categorized_step2,
)
from .steps import (
    run_categorized_step3 as run_categorized_step3,
)
from .steps import (
    run_categorized_step4 as run_categorized_step4,
)
from .steps.common import _asset_record as _asset_record
from .steps.common import _match_template_by_filter as _match_template_by_filter

logger = get_logger("pipeline.orchestrator")

# --- 兼容别名（迁移期保持原导入路径与名称可用） ---
_build_region_clause = build_region_clause
_resolve_query_fn = resolve_query_fn
_resolve_single_query_fn = resolve_single_query_fn
_check_stop = check_stop
_collect_categorized_assets = collect_categorized_assets
_build_id_map = build_id_map


def get_status() -> dict:
    """获取扫描缓存状态。"""
    return get_scan_stats()


# --- 分类扫描（Categorized）---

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

    results: dict[str, int | str] = {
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

        # 漏洞入库核验：step2 统计命中数与 scan_results 实际行数不一致时显著告警
        # （历史教训：nuclei -j JSONL 被按文本格式解析，行已入库但字段全碎）
        try:
            from ..database.dao import count_scan_results
            with get_cursor() as cur:
                if cur is None:
                    raise RuntimeError("no db")
                n = count_scan_results(cur, task_id)
                if n == 0 and int(results.get("step2", 0) or 0) > 0:
                    logger.warning(
                        "漏洞入库核验异常: task=%s step2 统计 %d 个命中但 scan_results=0 行",
                        task_id, int(results.get("step2", 0) or 0),
                    )
                else:
                    logger.info("漏洞入库核验: task=%s scan_results=%d 行", task_id, n)
        except Exception:
            logger.debug("漏洞入库核验跳过（无 DB）", exc_info=True)

        # 资产库增量刷新：只重算本任务触碰的 host（成本∝任务规模，消除快照陈旧）
        # 全量重建仍由 ASSET_LIB_REFRESH_ON_SCAN 门控 + 每小时 maintenance 兜底
        try:
            from ..database.dao import list_task_hosts, refresh_asset_library
            with get_cursor() as cur:
                if cur is not None:
                    touched = list_task_hosts(cur, task_id)
                    if touched:
                        n_rows = refresh_asset_library(cur, hosts=touched)
                        logger.info("资产库增量刷新: task=%s 触碰 %d host（库总 %d 行）",
                                    task_id, len(touched), n_rows)
        except Exception:
            logger.warning("资产库增量刷新失败（不阻断收尾）", exc_info=True)

    _refresh_asset_library_if_enabled()

    logger.info("分类扫描完成: %s", results)
    logger.info("输出目录: %s", out_dir)
    return results


def _refresh_asset_library_if_enabled() -> None:
    """扫描收尾按开关刷新资产库（全量正则 join 重建，代价高）。

    默认关闭（ASSET_LIB_REFRESH_ON_SCAN=false）：页面数据由每小时 maintenance
    定时刷新兜底（最多延迟 1 小时）；开关打开时扫描完成即时重建。失败不阻断。
    """
    if not config.getbool("ASSET_LIB_REFRESH_ON_SCAN", "false"):
        return
    try:
        from ..database.connection import get_cursor as _gc2
        from ..database.dao import refresh_asset_library
        with _gc2() as _cur2:
            if _cur2 is not None:
                refresh_asset_library(_cur2)
    except Exception as _al_err:
        logger.warning("刷新资产库失败（不阻断扫描收尾）: %s", _al_err, exc_info=True)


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

    results: dict[str, int | str] = {
        "step1": asset_count,
        "step2": vuln_count,
        "step3": host_count,
        "step4": ip_count,
        "output_dir": str(out_dir),
    }
    logger.info("增量分类扫描完成: %s", results)
    return results
