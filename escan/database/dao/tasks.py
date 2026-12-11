"""扫描任务表（scan_tasks）数据访问。"""

import uuid
from typing import Any

from .common import logger


def create_scan_task(cursor: Any, task_type: str, engine: str, output_dir: str) -> str | None:
    """创建扫描任务，返回 task_id UUID 字符串。"""
    if cursor is None:
        return None
    task_id = str(uuid.uuid4())
    cursor.execute("""
        INSERT INTO scan_tasks (task_id, task_type, engine, status, output_dir, started_at)
        VALUES (%s, %s, %s, 'running', %s, NOW())
    """, (task_id, task_type, engine, output_dir))
    logger.debug("创建扫描任务: %s (%s/%s)", task_id, task_type, engine)
    return task_id


def complete_scan_task(cursor: Any, task_id: str, status: str, counts: dict, error: str | None = None) -> None:
    """标记扫描任务完成，写入各步计数。"""
    if cursor is None:
        return
    cursor.execute("""
        UPDATE scan_tasks
        SET status = %s,
            step1_assets = %s, step2_vulns = %s,
            step3_hosts = %s, step4_icp = %s,
            current_step = %s,
            error_message = %s,
            completed_at = NOW()
        WHERE task_id = %s
    """, (
        status,
        counts.get("step1", 0), counts.get("step2", 0),
        counts.get("step3", 0), counts.get("step4", 0),
        0,  # current_step cleared on completion
        error, task_id,
    ))


def reap_stale_tasks(cursor: Any) -> int:
    """启动时清理僵死任务：将所有 status='running' 的任务标记为 'stopped'。

    服务重启会导致后台扫描线程丢失，这些任务会永久卡在 running。
    本函数在应用启动时调用，把它们修正为 stopped（带 error_message 标注）。
    返回受影响行数。
    """
    if cursor is None:
        return 0
    cursor.execute("""
        UPDATE scan_tasks
        SET status = 'stopped',
            error_message = COALESCE(error_message, '') || '服务重启，任务被中断',
            completed_at = NOW()
        WHERE status = 'running'
    """)
    affected = cursor.rowcount
    if affected > 0:
        logger.warning("启动时发现 %d 个僵死 running 任务，已修正为 stopped", affected)
    return affected


# --- 任务查询与状态流转（自 web/routes 收拢，D-09）---

# 任务列表/详情公共列（与既有 SELECT 列序一致）
_TASK_DETAIL_COLUMNS = ("task_id", "task_type", "engine", "status", "current_step",
                        "step1_assets", "step2_vulns", "step3_hosts", "step4_icp",
                        "output_dir", "error_message", "started_at", "completed_at")


def get_scan_task_detail(cursor: Any, task_id: str) -> dict | None:
    """单个任务的全字段详情。任务不存在返回 None。"""
    if cursor is None:
        return None
    cursor.execute("""
        SELECT task_id, task_type, engine, status, current_step,
               step1_assets, step2_vulns, step3_hosts, step4_icp,
               output_dir, error_message, started_at, completed_at
        FROM scan_tasks WHERE task_id = %s
    """, (task_id,))
    row = cursor.fetchone()
    if not row:
        return None
    return dict(zip(_TASK_DETAIL_COLUMNS, row))


def list_scan_tasks(cursor: Any, limit: int, offset: int) -> list[dict]:
    """任务列表（按开始时间倒序分页）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT task_id, task_type, engine, status, current_step,
               step1_assets, step2_vulns, step3_hosts, step4_icp,
               output_dir, error_message, started_at, completed_at
        FROM scan_tasks ORDER BY started_at DESC LIMIT %s OFFSET %s
    """, (limit, offset))
    return [dict(zip(_TASK_DETAIL_COLUMNS, row)) for row in cursor.fetchall()]


def count_scan_tasks(cursor: Any) -> int:
    """任务总数。"""
    if cursor is None:
        return 0
    cursor.execute("SELECT COUNT(*) FROM scan_tasks")
    return cursor.fetchone()[0]


def get_scan_task_status(cursor: Any, task_id: str) -> str | None:
    """任务状态单值（停止前校验用）。任务不存在返回 None。"""
    if cursor is None:
        return None
    cursor.execute(
        "SELECT status FROM scan_tasks WHERE task_id = %s",
        (task_id,),
    )
    row = cursor.fetchone()
    return row[0] if row else None


def get_scan_task_resume_info(cursor: Any, task_id: str) -> tuple | None:
    """续跑所需信息 (task_type, engine, status, output_dir)。任务不存在返回 None。"""
    if cursor is None:
        return None
    cursor.execute(
        "SELECT task_type, engine, status, output_dir FROM scan_tasks WHERE task_id = %s",
        (task_id,),
    )
    return cursor.fetchone()


def get_scan_task_state(cursor: Any, task_id: str) -> tuple | None:
    """任务 (status, error_message)。任务不存在返回 None。"""
    if cursor is None:
        return None
    cursor.execute(
        "SELECT status, error_message FROM scan_tasks WHERE task_id = %s",
        (task_id,))
    return cursor.fetchone()


def mark_scan_task_stopped(cursor: Any, task_id: str) -> None:
    """标记任务为 stopped（用户停止），写入完成时间。"""
    if cursor is None:
        return
    cursor.execute(
        "UPDATE scan_tasks SET status = 'stopped', completed_at = NOW() WHERE task_id = %s",
        (task_id,),
    )


def mark_scan_task_running(cursor: Any, task_id: str) -> None:
    """任务置回 running（续跑），清空错误信息与完成时间。"""
    if cursor is None:
        return
    cursor.execute(
        "UPDATE scan_tasks SET status = 'running', error_message = NULL, completed_at = NULL WHERE task_id = %s",
        (task_id,),
    )


def update_scan_task_output_dir(cursor: Any, output_dir: str, task_id: str) -> None:
    """回写任务实际输出目录（扫描完成后以 results 为准）。"""
    if cursor is None:
        return
    cursor.execute(
        "UPDATE scan_tasks SET output_dir = %s WHERE task_id = %s",
        (output_dir, task_id),
    )


# prune_old_scan_data 删除过期任务时的子表清理顺序：
# 先删各 task_id 关联子表，最后删 scan_tasks 本身，避免孤儿行。
_PRUNE_CHILD_TABLES = (
    "scan_results",
    "discovered_assets",
    "host_results",
    "icp_results",
    "template_scan_coverage",
    "template_icp_stats",
    "checkpoint_snapshots",
    "scan_logs",
)


def prune_old_scan_data(cursor: Any, retain_days: int) -> int:
    """数据保留策略：删除 started_at 早于 retain_days 天的任务及其全部子表数据。

    由每小时 maintenance 在 DATA_RETENTION_DAYS > 0 时调用（默认 0 关闭）。
    返回删除的任务数。"""
    if cursor is None or retain_days <= 0:
        return 0
    cursor.execute(
        "SELECT task_id FROM scan_tasks WHERE started_at < NOW() - (%s || ' days')::interval",
        (str(retain_days),),
    )
    task_ids = [row[0] for row in cursor.fetchall()]
    if not task_ids:
        return 0
    for table in _PRUNE_CHILD_TABLES:
        cursor.execute(f"DELETE FROM {table} WHERE task_id = ANY(%s)", (task_ids,))
    cursor.execute("DELETE FROM scan_tasks WHERE task_id = ANY(%s)", (task_ids,))
    return len(task_ids)
