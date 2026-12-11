"""扫描进度上报 — 扫描日志落库（批量）+ 任务进度更新 + 事件总线发布。

自 orchestrator.py 原样迁出（Phase 01 Wave 2）：
- 日志批量写：有界队列 + 后台单写线程（原每条日志一次借连接+commit 挤占池）
- SSE 推送改经 escan/events 总线（pipeline 不再 import web.sse）
"""

from __future__ import annotations

import queue
import threading
from typing import Any

from .. import events
from ..logging_config import get_logger

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变

# scan_tasks 可更新计数字段白名单（update_task_step 使用，防止 SQL 拼接注入）
_TASK_COUNT_COLS = {
    "step1_assets": "step1_assets",
    "step2_vulns": "step2_vulns",
    "step3_hosts": "step3_hosts",
    "step4_icp": "step4_icp",
}

# --- 扫描日志批量写入：单写线程 + 有界队列 --------------------------------
# 原实现每条日志借一次池连接+commit（nuclei 每行 stderr 一条），
# 日志突发会挤占连接池（并发下放大为池耗尽）。改为入队，
# 由后台单写线程聚批后单连接单事务落库；SSE 推送仍即时。
_LOG_QUEUE: queue.Queue = queue.Queue(maxsize=20000)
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


def _log_scan_event(task_id: str | None, step: int | None, level: str,
                    message: str, cursor: Any = None) -> None:
    """写入扫描日志到数据库并经事件总线推送（web 桥接转发 SSE）。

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
    # 2) 经事件总线推送（web 桥接订阅后转发 SSE；无订阅者时 no-op）
    try:
        events.publish_log(task_id, step, level, message)
    except Exception as _bus_err:
        logger.debug("事件发布失败 (task=%s): %s", task_id, _bus_err, exc_info=True)


def update_task_step(task_id: str | None, step: int, **counts: int) -> None:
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


# 兼容别名：迁移期保持原调用形态可用
_update_task_step = update_task_step
