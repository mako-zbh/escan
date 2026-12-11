"""routes 包共享层：公共导入、共享状态（后台线程注册表/并发控制/登录限流）与辅助函数。"""

from __future__ import annotations

import threading

from fastapi import HTTPException

from ... import config  # 运行时配置（并发上限等热生效读取）
from ...logging_config import get_logger

logger = get_logger("web.routes")

# 后台扫描管理（共享注册表：所有域模块经 _common 访问，勿在域模块内重建）
_scan_threads: dict[str, threading.Thread] = {}
_scan_stop_events: dict[str, threading.Event] = {}
# 线程种类登记（并发上限用）：task_id → "scan"（nuclei 扫描）| "intel"（ICP 补全/情报同步）
_thread_kinds: dict[str, str] = {}
# 注册表写锁：登记是一对写（threads+kinds），并发登记/清理时防 check-then-act 竞态
_registry_lock = threading.Lock()


def register_thread(task_id: str, thread: threading.Thread, kind: str) -> None:
    """登记后台线程及种类（_check_concurrency 依赖 kind 完整，勿分开写）。"""
    with _registry_lock:
        _scan_threads[task_id] = thread
        _thread_kinds[task_id] = kind

def _alive_count(kind: str) -> int:
    """统计指定种类的存活后台线程数，顺带清理死线程登记。"""
    dead = [tid for tid, t in _scan_threads.items() if not t.is_alive()]
    for tid in dead:
        _scan_threads.pop(tid, None)
        _scan_stop_events.pop(tid, None)
        _thread_kinds.pop(tid, None)
    return sum(
        1 for tid, k in _thread_kinds.items()
        if k == kind and _scan_threads.get(tid) is not None
        and _scan_threads[tid].is_alive()
    )


def _check_concurrency(kind: str) -> None:
    """超并发上限 → 429 拒绝（不做排队：队列引入等待语义，复杂度高收益低）。"""
    limit_key = "SCAN_MAX_CONCURRENT" if kind == "scan" else "INTEL_MAX_CONCURRENT"
    limit = config.getint(limit_key, "2" if kind == "scan" else "1")
    running = _alive_count(kind)
    if running >= limit:
        raise HTTPException(
            status_code=429,
            detail=f"并发任务已达上限（{running} 个运行中），请停止后再试")

# 登录失败限流（防暴力破解）：client_ip → (失败次数, 窗口起始单调时间)
_login_failures: dict[str, tuple[int, float]] = {}
_login_lock = threading.Lock()
_LOGIN_MAX_FAILURES = 10
_LOGIN_WINDOW_SECONDS = 300.0

# --- 辅助函数 ---

def _rows_to_dicts(rows, columns):
    return [dict(zip(columns, row)) for row in rows]


def _serialize(obj):
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize(v) for v in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


# 从 matched_url 提取 host 的 SQL 表达式（list_vulnerabilities / export 共用）
_VULN_HOST_EXPR = "(regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]"

# ICP 关联的 LATERAL 子查询（两处 SELECT 完全相同，避免复制粘贴漂移）
# 别名统一：外层 hr/ir2，子查询里 hr_sub/ir_sub，互不冲突
_VULN_ICP_EXISTS_SQL = f"""EXISTS (
    SELECT 1 FROM host_results hr_sub
    JOIN icp_results ir_sub ON ir_sub.task_id = hr_sub.task_id
        AND (ir_sub.ip_address = hr_sub.host OR ir_sub.domain = hr_sub.host)
    WHERE hr_sub.template_id = sr.template_id
      AND hr_sub.task_id = sr.task_id
      AND hr_sub.host = {_VULN_HOST_EXPR}
      AND (ir_sub.icp_number IS NOT NULL OR ir_sub.icp_api IS NOT NULL)
)"""

_VULN_ICP_NOT_EXISTS_SQL = _VULN_ICP_EXISTS_SQL.replace("EXISTS (", "NOT EXISTS (", 1)

# 主查询的 ICP 关联 LATERAL 子查询（list/export 的 SELECT 列表共用）
_VULN_ICP_LATERAL = """LEFT JOIN LATERAL (
    SELECT ir2.domain AS icp_domain,
           ir2.icp_number,
           ir2.icp_api ->> 'company_name' AS icp_company
    FROM host_results hr
    JOIN icp_results ir2
        ON ir2.task_id = hr.task_id
        AND (ir2.ip_address = hr.host OR ir2.domain = hr.host)
    WHERE hr.template_id = sr.template_id
      AND hr.task_id = sr.task_id
      AND hr.host = (regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]
      AND (ir2.icp_number IS NOT NULL OR ir2.icp_api IS NOT NULL)
    LIMIT 1
) ir ON true"""


def _build_vuln_where(severity: str, search: str, has_icp: str) -> tuple[str, list]:
    """构建漏洞列表的 WHERE 子句及参数（list_vulnerabilities / export 共用）。

    消除原先两处复制粘贴、别名不一致（hr3/hr2）的 WHERE 构造逻辑。

    Returns:
        (where_clause, params): where_clause 形如 "WHERE ... AND ..." 或空串
    """
    where: list[str] = []
    params: list = []

    if severity:
        where.append("sr.severity = %s")
        params.append(severity)

    if search:
        where.append("(pt.name ILIKE %s OR sr.matched_url ILIKE %s)")
        params.extend([f"%{search}%", f"%{search}%"])

    if has_icp == "1":
        where.append(_VULN_ICP_EXISTS_SQL)
    elif has_icp == "0":
        where.append(_VULN_ICP_NOT_EXISTS_SQL)

    where_clause = "WHERE " + " AND ".join(where) if where else ""
    return where_clause, params


def _sync_output_dir_from_checkpoint(cur, task_id: str):
    """从断点快照回写 output_dir。"""
    from pathlib import Path as _P
    cur.execute(
        "SELECT state->>'output_dir' FROM checkpoint_snapshots WHERE task_id = %s",
        (task_id,),
    )
    row = cur.fetchone()
    if row and row[0] and _P(row[0]).is_dir():
        cur.execute(
            "UPDATE scan_tasks SET output_dir = %s WHERE task_id = %s",
            (row[0], task_id),
        )



