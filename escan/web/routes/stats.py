"""统计概览与严重级别（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ...database.connection import get_cursor
from ...database.dao import (
    get_db_stats,
    get_severity_distribution,
)
from ..models import (
    StatsResponse,
)
from ._common import (
    _serialize,
)

router = APIRouter()

# --- Stats ---

@router.get("/stats", response_model=StatsResponse, tags=["System"])
def stats():
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return _serialize(get_db_stats(cur))


@router.get("/severity", tags=["System"])
def severity():
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return get_severity_distribution(cur)
