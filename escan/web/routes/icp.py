"""ICP 查询与资产库备案补全（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import threading

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ...database.connection import get_cursor
from ...database.dao import (
    complete_scan_task,
    create_scan_task,
    insert_scan_log,
)
from ..models import (
    ICPQueryRequest,
)
from ._common import (
    _check_concurrency,
    _scan_stop_events,
    _scan_threads,
    _serialize,
    _thread_kinds,
    logger,
)

router = APIRouter()

# --- ICP Query ---

@router.post("/icp/query", tags=["ICP"])
def icp_query(body: ICPQueryRequest):
    search = body.search.strip()
    if not search:
        raise HTTPException(status_code=400, detail="请提供查询关键词（域名/单位名称）")

    try:
        from ...pipeline.miit_icp import query_icp_single
        result = query_icp_single(search)
        if result.get("code") == 200:
            items = result.get("params", {}).get("list", [])
            total = result.get("params", {}).get("total", 0)
            return {"items": _serialize(items), "total": total, "search": search}
        else:
            return {"error": result.get("message", "查询失败"), "items": [], "total": 0, "search": search}
    except Exception as e:
        logger.error("ICP 查询失败 [%s]: %s", search, e, exc_info=True)
        raise HTTPException(status_code=500, detail="ICP 查询失败，请稍后重试") from None


class IcpEnrichRequest(BaseModel):
    only_missing: bool = True
    vuln_only: bool = True
    category: str = ""
    province: str = ""
    limit: int | None = None


def _start_icp_enrich_thread(task_id: str, only_missing: bool, vuln_only: bool,
                             category: str,
                             province: str, limit: int | None, resume: bool) -> None:
    """启动 ICP 补全后台线程（trigger 与 resume 共用；线程结束自动清理 SSE）。"""
    def _run():
        stop_event = threading.Event()
        _scan_stop_events[task_id] = stop_event
        from ...pipeline.icp_enrich import run_icp_enrich
        from ..sse import sse_manager
        try:
            run_icp_enrich(
                task_id=task_id, only_missing=only_missing, vuln_only=vuln_only,
                category=category, province=province,
                limit=limit, stop_event=stop_event, resume=resume,
            )
        except Exception as e:
            logger.error("ICP 补全任务异常: %s", e, exc_info=True)
            with get_cursor() as cur:
                if cur is not None:
                    insert_scan_log(cur, task_id, None, "ERROR", f"ICP 补全失败: {e}")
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


@router.post("/icp/enrich", tags=["ICP"])
def trigger_icp_enrich(body: IcpEnrichRequest):
    """启动资产库 ICP 补全任务（后台执行，进度走 /api/scans/{task_id} 系列）。"""
    if body.limit is not None and not (1 <= body.limit <= 50000):
        raise HTTPException(status_code=400, detail="limit 需在 1-50000 之间")

    _check_concurrency("intel")

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, "icp-enrich", "fofa", "web-triggered")

    assert task_id is not None
    _start_icp_enrich_thread(task_id, body.only_missing, body.vuln_only,
                             body.category, body.province, body.limit, resume=False)
    logger.info("启动 ICP 补全: %s only_missing=%s vuln_only=%s category=%s province=%s limit=%s",
                task_id, body.only_missing, body.vuln_only, body.category, body.province, body.limit)
    return {"task_id": task_id, "status": "started"}


