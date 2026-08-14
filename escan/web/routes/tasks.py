"""扫描任务列表（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ...database.connection import get_cursor
from ..models import (
    TaskListResponse,
)
from ._common import (
    _rows_to_dicts,
    _serialize,
)

router = APIRouter()

# --- Tasks ---

@router.get("/tasks", response_model=TaskListResponse, tags=["Tasks"])
def list_tasks(
    limit: int = Query(default=20, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute("""
            SELECT task_id, task_type, engine, status, current_step,
                   step1_assets, step2_vulns, step3_hosts, step4_icp,
                   output_dir, error_message, started_at, completed_at
            FROM scan_tasks ORDER BY started_at DESC LIMIT %s OFFSET %s
        """, (limit, offset))
        columns = ("task_id", "task_type", "engine", "status", "current_step",
                   "step1_assets", "step2_vulns", "step3_hosts", "step4_icp",
                   "output_dir", "error_message", "started_at", "completed_at")
        items = _serialize(_rows_to_dicts(cur, columns))

    # count separately for simplicity
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute("SELECT COUNT(*) FROM scan_tasks")
        total = cur.fetchone()[0]

    return {"items": items, "total": total}


