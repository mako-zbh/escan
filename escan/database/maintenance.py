"""数据治理 — 定期清理过期数据 + 刷新资产库。

由 app lifespan 启动后台线程定期执行，也可手动调用 run_maintenance()。

治理内容：
1. 清理过期 query_cache（24h 过期，但无人清理）
2. 清理旧 scan_logs（默认保留 30 天）
3. 刷新 asset_library 聚合表
（原物化视图刷新已随迁移 v10 移除——三个 MV 无消费方且大表上
REFRESH 出现连接爆炸）

设计为幂等、每步独立容错（单步失败不影响其余步骤）。
"""

from __future__ import annotations

from typing import Any

from ..logging_config import get_logger
from .connection import get_cursor
from .dao import clean_expired_cache, prune_old_scan_logs, refresh_asset_library

logger = get_logger("database.maintenance")


def run_maintenance(retain_log_days: int = 30) -> dict:
    """执行一次完整的数据治理，返回各项清理计数。

    每一步独立容错：单步失败（如磁盘瞬时吃紧导致物化视图刷新失败）
    不影响其余步骤与后续维护循环。

    Args:
        retain_log_days: scan_logs 保留天数（默认 30）

    Returns:
        {"expired_cache": N, "old_logs": N, "asset_library": N, "errors": [str]}
    """
    result: dict[str, Any] = {"expired_cache": 0, "old_logs": 0, "asset_library": 0, "errors": []}

    def _step(name: str, fn, *args):
        """执行单个治理步骤，失败仅记录并继续。"""
        try:
            with get_cursor() as cur:
                if cur is None:
                    return
                result[name] = fn(cur, *args) if args else fn(cur)
        except Exception as e:
            result["errors"].append(f"{name}: {e}")
            logger.warning("数据治理步骤 %s 失败（不阻断其余步骤）: %s", name, e)

    _step("expired_cache", clean_expired_cache)
    _step("old_logs", prune_old_scan_logs, retain_log_days)
    _step("asset_library", refresh_asset_library)

    if result["errors"]:
        logger.warning("数据治理完成（%d 步失败）: %s", len(result["errors"]), result["errors"])
    else:
        logger.info(
            "数据治理完成: 清理缓存 %d 条, 清理日志 %d 条, 资产库 %d 条",
            result["expired_cache"], result["old_logs"], result["asset_library"],
        )
    return result
