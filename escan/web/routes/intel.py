"""漏洞情报统一接入（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import threading

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from ...database.connection import get_cursor
from ...database.dao import (
    complete_scan_task,
    create_scan_task,
    get_scan_logs,
    insert_scan_log,
)
from ._common import (
    _check_concurrency,
    _scan_stop_events,
    _scan_threads,
    _thread_kinds,
    logger,
)

router = APIRouter()

# --- Intel（漏洞情报统一接入）---

class IntelSyncRequest(BaseModel):
    source: str = ""            # 逗号分隔；留空 = official + md-dir
    limit: int | None = None
    dry_run: bool = False
    backfill_ai: bool = False
    auto_approve: bool = False


class IntelReviewRequest(BaseModel):
    action: str = "approve"     # approve | reject


def _start_intel_sync_thread(task_id: str, body: IntelSyncRequest) -> None:
    """启动情报同步后台线程（进度写 scan_logs + SSE）。"""
    from ..sse import sse_manager

    def _run():
        stop_event = threading.Event()
        _scan_stop_events[task_id] = stop_event
        from ...intel.sync import run_sync

        def _log(level: str, message: str) -> None:
            try:
                with get_cursor() as cur:
                    if cur is not None:
                        insert_scan_log(cur, task_id, None, level, message)
            except Exception as e:
                logger.debug("情报同步日志写入失败: %s", e)
            try:
                sse_manager.publish_sync(f"{task_id}:logs", "log", {
                    "id": None, "step": None, "level": level,
                    "message": message, "created_at": None,
                })
            except Exception as e:
                logger.debug("情报同步 SSE 推送失败: %s", e)

        sources = ([s.strip() for s in body.source.split(",") if s.strip()]
                   if body.source else ["official", "md-dir"])
        try:
            _log("INFO", f"情报同步启动: {', '.join(sources)}"
                         f"（limit={body.limit}, dry_run={body.dry_run},"
                         f" backfill_ai={body.backfill_ai}）")
            run_sync(sources, limit=body.limit, auto_approve=body.auto_approve,
                     backfill_ai=body.backfill_ai, dry_run=body.dry_run,
                     log_fn=_log, stop_event=stop_event)
            with get_cursor() as cur:
                if cur is not None:
                    complete_scan_task(cur, task_id, "completed", {})
        except Exception as e:
            logger.error("情报同步任务异常: %s", e, exc_info=True)
            with get_cursor() as cur:
                if cur is not None:
                    insert_scan_log(cur, task_id, None, "ERROR", f"情报同步失败: {e}")
                    complete_scan_task(cur, task_id, "failed", {"error_message": str(e)})
        finally:
            _scan_stop_events.pop(task_id, None)
            _scan_threads.pop(task_id, None)
            _thread_kinds.pop(task_id, None)
            sse_manager.close_task_sync(task_id)
            sse_manager.close_task_sync(f"{task_id}:logs")

    t = threading.Thread(target=_run, daemon=True)
    _thread_kinds[task_id] = "intel"
    _scan_threads[task_id] = t
    t.start()


@router.get("/intel/stats", tags=["Intel"])
def intel_stats():
    """情报条目按状态计数。"""
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute(
            "SELECT status, COUNT(*) FROM intel_entries GROUP BY status")
        counts = dict(cur.fetchall())
    return {"counts": counts, "total": sum(counts.values())}


@router.get("/intel/entries", tags=["Intel"])
def intel_entries_list(
    status: str = Query(default=""),
    source: str = Query(default=""),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
):
    """情报条目列表（审阅队列）。"""
    from ...intel.store import list_intel_entries
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        items, total = list_intel_entries(cur, status=status, source=source,
                                          limit=limit, offset=offset)
    return {"items": items, "total": total}


@router.post("/intel/sync", tags=["Intel"])
def trigger_intel_sync(body: IntelSyncRequest):
    """启动情报同步（后台执行，进度走 /api/intel/sync/{task_id}）。"""
    if body.limit is not None and not (1 <= body.limit <= 5000):
        raise HTTPException(status_code=400, detail="limit 需在 1-5000 之间")
    _check_concurrency("intel")
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, "intel-sync", "intel", "web-triggered")
    assert task_id is not None
    _start_intel_sync_thread(task_id, body)
    logger.info("启动情报同步: %s source=%s limit=%s dry_run=%s",
                task_id, body.source, body.limit, body.dry_run)
    return {"task_id": task_id, "status": "started"}


@router.get("/intel/sync/{task_id}", tags=["Intel"])
def intel_sync_status(task_id: str):
    """情报同步任务状态 + 最近日志（前端轮询）。"""
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute(
            "SELECT status, error_message FROM scan_tasks WHERE task_id = %s",
            (task_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="task not found")
        logs = get_scan_logs(cur, task_id, limit=30, offset=0)
    return {"task_id": task_id, "status": row[0],
            "error": row[1], "logs": logs}


@router.post("/intel/entries/{entry_id}/review", tags=["Intel"])
def intel_review(entry_id: int, body: IntelReviewRequest):
    """审阅单条情报：approve 入库 / reject 丢弃。"""
    from ...intel.review import review_entry
    if body.action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="action 只能是 approve/reject")
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        result = review_entry(cur, entry_id, body.action)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result["message"])
    return result


