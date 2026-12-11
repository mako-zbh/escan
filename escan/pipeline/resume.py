"""断点续扫状态机 — 产物计数与 resume/new 模式解析（自 orchestrator.py 迁出）。"""

from __future__ import annotations

import os
from pathlib import Path

from ..config import OUTPUT_DIR
from ..logging_config import get_logger
from ..utils.files import timestamp_dir  # monkeypatch 缝：测试替换本模块属性

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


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
