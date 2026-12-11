"""统计概览与严重级别（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import time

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

# /api/stats 进程内 TTL 缓存：大表聚合代价高，前端轮询频繁；30s 内直接复用。
# 无锁双检简化版（并发下最多多算一次，无害）；空结果不缓存（避免冻结空页面）。
_STATS_TTL_SECONDS = 30.0
_stats_cache: tuple[float, dict] | None = None


@router.get("/stats", response_model=StatsResponse, tags=["System"])
def stats():
    global _stats_cache
    from ...database.maintenance import last_maintenance_result

    def _with_maintenance(payload: dict) -> dict:
        # 后台数据治理的失败步骤：原只进日志（曾静默崩溃半年无人知），
        # 露到仪表盘让失败可见。缓存只存纯 DB 数据（空结果不缓存语义
        # 不变），治理状态在响应层叠加——缓存命中/未命中口径一致。
        return {**payload, "maintenance_errors": last_maintenance_result().get("errors", [])}

    cached = _stats_cache
    if cached is not None and time.monotonic() - cached[0] < _STATS_TTL_SECONDS:
        return _with_maintenance(cached[1])
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        data = _serialize(get_db_stats(cur))
    if data:
        _stats_cache = (time.monotonic(), data)
    return _with_maintenance(data) if data else data


@router.get("/severity", tags=["System"])
def severity():
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return get_severity_distribution(cur)
