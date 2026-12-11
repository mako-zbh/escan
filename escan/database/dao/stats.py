"""数据库统计概览。"""

from typing import Any


def get_db_stats(cursor: Any) -> dict:
    """获取数据库统计概览。"""
    if cursor is None:
        return {}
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
    cursor.execute("""
        SELECT severity, COUNT(*) FROM scan_results
        WHERE severity IS NOT NULL GROUP BY severity ORDER BY COUNT(*) DESC
    """)
    stats["severity_dist"] = dict(cursor.fetchall())

    # 最近任务
    cursor.execute("""
        SELECT task_id, task_type, engine, status, step2_vulns, started_at
        FROM scan_tasks ORDER BY started_at DESC LIMIT 5
    """)
    stats["recent_tasks"] = [dict(zip(
        ("task_id", "task_type", "engine", "status", "vulns", "started_at"), row
    )) for row in cursor.fetchall()]

    return stats


def get_severity_distribution(cursor: Any) -> dict:
    """漏洞按严重级别分布（severity → 数量）。"""
    if cursor is None:
        return {}
    cursor.execute("""
        SELECT severity, COUNT(*) FROM scan_results
        WHERE severity IS NOT NULL GROUP BY severity ORDER BY COUNT(*) DESC
    """)
    return dict(cursor.fetchall())
