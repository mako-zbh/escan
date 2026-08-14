"""数据治理 — 定期清理过期数据 + 刷新物化视图。

由 app lifespan 启动后台线程定期执行，也可手动调用 run_maintenance()。

治理内容：
1. 清理过期 query_cache（24h 过期，但无人清理）
2. 清理旧 scan_logs（默认保留 30 天）
3. 刷新物化视图（mv_task_summary 等，供 Dashboard 聚合查询）

设计为幂等、静默失败（不阻断主服务）。
"""

from __future__ import annotations

from ..logging_config import get_logger
from .connection import get_cursor
from .dao import (
    clean_expired_cache, prune_old_scan_logs, refresh_materialized_views,
    refresh_asset_library,
)

logger = get_logger("database.maintenance")


def run_maintenance(retain_log_days: int = 30) -> dict:
    """执行一次完整的数据治理，返回各项清理计数。

    Args:
        retain_log_days: scan_logs 保留天数（默认 30）

    Returns:
        {"expired_cache": N, "old_logs": N, "materialized_views": bool,
         "asset_library": N}
    """
    result = {"expired_cache": 0, "old_logs": 0,
              "materialized_views": False, "asset_library": 0}
    try:
        with get_cursor() as cur:
            if cur is None:
                return result
            result["expired_cache"] = clean_expired_cache(cur)
            result["old_logs"] = prune_old_scan_logs(cur, retain_log_days)
            refresh_materialized_views(cur)
            result["materialized_views"] = True
            result["asset_library"] = refresh_asset_library(cur)
    except Exception as e:
        logger.warning("数据治理执行失败（不阻断服务）: %s", e, exc_info=True)
        return result

    logger.info(
        "数据治理完成: 清理缓存 %d 条, 清理日志 %d 条, 物化视图已刷新, 资产库 %d 条",
        result["expired_cache"], result["old_logs"], result["asset_library"],
    )
    return result
