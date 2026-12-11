"""数据库统计概览。"""

import threading
import time
from typing import Any

# 仪表盘统计缓存：get_db_stats 每次执行 8 个全表 COUNT + severity GROUP BY，
# 大库上是秒级顺序扫描，而仪表盘是最高频的刷新页面。30s TTL 内直接复用
# 上次结果（扫描完成后的计数最多延迟 30s 可见，可接受）。
_STATS_TTL_SECONDS = 30.0
_STATS_LOCK = threading.Lock()
_stats_cache: dict[str, Any] | None = None
_stats_cached_at = 0.0

# severity 分布 SQL（get_db_stats / get_severity_distribution 共用，防止两处漂移）
_SEVERITY_DIST_SQL = """
    SELECT severity, COUNT(*) FROM scan_results
    WHERE severity IS NOT NULL GROUP BY severity ORDER BY COUNT(*) DESC
"""


def reset_stats_cache() -> None:
    """失效统计缓存（测试 / 手动刷新用）。"""
    global _stats_cache, _stats_cached_at
    with _STATS_LOCK:
        _stats_cache = None
        _stats_cached_at = 0.0


def get_db_stats(cursor: Any) -> dict:
    """获取数据库统计概览（30s TTL 缓存；cursor 为 None 时不缓存）。"""
    global _stats_cache, _stats_cached_at
    if cursor is None:
        return {}

    now = time.monotonic()
    with _STATS_LOCK:
        if _stats_cache is not None and now - _stats_cached_at < _STATS_TTL_SECONDS:
            return dict(_stats_cache)

    stats: dict[str, Any] = {"schema_version": 0}

    cursor.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version")
    stats["schema_version"] = cursor.fetchone()[0]

    for label, table in [
        ("template_count", "poc_templates"),
        ("task_count", "scan_tasks"),
        ("asset_count", "discovered_assets"),
        ("vuln_count", "scan_results"),
        ("host_count", "host_results"),
        ("icp_count", "icp_results"),
    ]:
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        stats[label] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM query_cache")
    stats["cache_count"] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM query_cache WHERE expires_at > NOW()")
    stats["active_cache_count"] = cursor.fetchone()[0]

    # 漏洞按严重级别分布
    cursor.execute(_SEVERITY_DIST_SQL)
    stats["severity_dist"] = dict(cursor.fetchall())

    # 最近任务
    cursor.execute("""
        SELECT task_id, task_type, engine, status, step2_vulns, started_at
        FROM scan_tasks ORDER BY started_at DESC LIMIT 5
    """)
    stats["recent_tasks"] = [dict(zip(
        ("task_id", "task_type", "engine", "status", "vulns", "started_at"), row
    )) for row in cursor.fetchall()]

    with _STATS_LOCK:
        _stats_cache = stats
        _stats_cached_at = now
    return stats


def get_severity_distribution(cursor: Any) -> dict:
    """漏洞按严重级别分布（severity → 数量）。"""
    if cursor is None:
        return {}
    cursor.execute(_SEVERITY_DIST_SQL)
    return dict(cursor.fetchall())
