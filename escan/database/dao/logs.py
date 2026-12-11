"""扫描日志（scan_logs）数据访问，含任务级联删除。"""

from typing import Any

from .common import _ok


def insert_scan_log(cursor: Any, task_id: str, step: int | None, level: str, message: str) -> bool:
    """写入一条扫描日志。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO scan_logs (task_id, step, level, message)
        VALUES (%s, %s, %s, %s)
    """, (task_id, step, level, message))
    return _ok(cursor.rowcount)


def get_scan_logs(cursor: Any, task_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
    """查询扫描日志（最新在前）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT id, task_id, step, level, message, created_at
        FROM scan_logs WHERE task_id = %s
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s
    """, (task_id, limit, offset))
    return [dict(zip(
        ("id", "task_id", "step", "level", "message", "created_at"), row
    )) for row in cursor.fetchall()]


def get_scan_logs_since(cursor: Any, task_id: str, since_id: int = 0) -> list[dict]:
    """查询指定 ID 之后的新日志（用于增量轮询）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT id, task_id, step, level, message, created_at
        FROM scan_logs WHERE task_id = %s AND id > %s
        ORDER BY created_at
        LIMIT 200
    """, (task_id, since_id))
    return [dict(zip(
        ("id", "task_id", "step", "level", "message", "created_at"), row
    )) for row in cursor.fetchall()]


def update_task_current_step(cursor: Any, task_id: str, step: int) -> bool:
    """更新扫描任务的当前步骤。"""
    if cursor is None:
        return False
    cursor.execute("""
        UPDATE scan_tasks SET current_step = %s WHERE task_id = %s
    """, (step, task_id))
    return _ok(cursor.rowcount)


def delete_scan_logs(cursor: Any, task_id: str) -> int:
    """删除指定任务的所有扫描日志，返回删除条数。"""
    if cursor is None:
        return 0
    cursor.execute("DELETE FROM scan_logs WHERE task_id = %s", (task_id,))
    return cursor.rowcount


def prune_old_scan_logs(cursor: Any, retain_days: int = 30) -> int:
    """删除超过 retain_days 天的扫描日志，返回删除条数。

    scan_logs 高频写入（每次命中一行），是表膨胀主因。
    保留近期日志供前端回放，旧日志定期清理。
    """
    if cursor is None or retain_days <= 0:
        return 0
    cursor.execute(
        "DELETE FROM scan_logs WHERE created_at < NOW() - (%s || ' days')::interval",
        (str(retain_days),),
    )
    return cursor.rowcount


def delete_scan_task(cursor: Any, task_id: str) -> dict:
    """级联删除扫描任务及其所有关联数据。返回各表删除条数。"""
    if cursor is None:
        return {}
    stats = {}

    cursor.execute("DELETE FROM scan_logs WHERE task_id = %s", (task_id,))
    stats["scan_logs"] = cursor.rowcount

    cursor.execute("DELETE FROM discovered_assets WHERE task_id = %s", (task_id,))
    stats["discovered_assets"] = cursor.rowcount

    cursor.execute("DELETE FROM scan_results WHERE task_id = %s", (task_id,))
    stats["scan_results"] = cursor.rowcount

    cursor.execute("DELETE FROM host_results WHERE task_id = %s", (task_id,))
    stats["host_results"] = cursor.rowcount

    cursor.execute("DELETE FROM icp_results WHERE task_id = %s", (task_id,))
    stats["icp_results"] = cursor.rowcount

    cursor.execute("DELETE FROM template_scan_coverage WHERE task_id = %s", (task_id,))
    stats["template_scan_coverage"] = cursor.rowcount

    cursor.execute("DELETE FROM template_icp_stats WHERE task_id = %s", (task_id,))
    stats["template_icp_stats"] = cursor.rowcount

    cursor.execute("DELETE FROM checkpoint_snapshots WHERE task_id = %s", (task_id,))
    stats["checkpoint_snapshots"] = cursor.rowcount

    cursor.execute("DELETE FROM scan_tasks WHERE task_id = %s", (task_id,))
    stats["scan_tasks"] = cursor.rowcount

    return stats
