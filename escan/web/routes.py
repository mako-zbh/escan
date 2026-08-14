"""eScan REST API — FastAPI 路由（迁移自 Flask Blueprint）。

所有端点前缀: /api
SSE 流端点: /api/scans/{task_id}/stream, /api/scans/{task_id}/logs/stream
"""

from __future__ import annotations

import csv
import io
import os
import threading
import time
from pathlib import Path as FsPath

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel

from .. import config  # 运行时配置（并发上限等热生效读取）
from ..config import POC_DIR
from ..database.connection import get_cursor
from ..database.dao import (
    complete_scan_task,
    create_scan_task,
    get_db_stats,
    get_scan_logs,
    get_scan_logs_since,
    insert_scan_log,
)
from ..database.dao import (
    delete_scan_logs as dao_delete_logs,
)
from ..database.dao import (
    delete_scan_task as dao_delete_task,
)
from ..logging_config import get_logger
from ..utils.network import validate_proxy_url
from .auth import (
    create_access_token,
    is_auth_enabled,
    require_auth_query,
    verify_credentials,
    verify_token,
)
from .models import (
    ConfigUpdateRequest,
    ICPQueryRequest,
    ProxyAddRequest,
    ProxyBatchAddRequest,
    ProxyBatchTestRequest,
    ProxyBatchTestResponse,
    ProxyRemoveRequest,
    ProxyStatusResponse,
    ProxyTestRequest,
    ProxyTestResponse,
    ProxyToggleRequest,
    ScanTriggerRequest,
    ScanTriggerResponse,
    StatsResponse,
    TaskListResponse,
    TemplateDetailResponse,
    TemplateListResponse,
    VulnerabilityListResponse,
)

router = APIRouter()
# 公开路由（无需鉴权）：health、auth/login、auth/check、SSE 流
public_router = APIRouter()
logger = get_logger("web.routes")

# 后台扫描管理
_scan_threads: dict[str, threading.Thread] = {}
_scan_stop_events: dict[str, threading.Event] = {}
# 线程种类登记（并发上限用）：task_id → "scan"（nuclei 扫描）| "intel"（ICP 补全/情报同步）
_thread_kinds: dict[str, str] = {}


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


# --- Health ---

@public_router.get("/health", tags=["System"])
async def health():
    return {"status": "ok"}


# --- Auth ---

class LoginRequest(BaseModel):
    username: str
    password: str


@public_router.post("/auth/login", tags=["Auth"])
async def login(body: LoginRequest, request: Request):
    """管理员登录，成功返回 JWT token。"""
    if not is_auth_enabled():
        raise HTTPException(status_code=403, detail="认证未启用（未配置 ADMIN_PASSWORD）")

    client_ip = getattr(request.client, "host", "unknown") if request.client else "unknown"
    now = time.monotonic()

    with _login_lock:
        # 顺带清理过期窗口，防止字典无界增长
        for ip in [k for k, (_, ws) in _login_failures.items() if now - ws > _LOGIN_WINDOW_SECONDS]:
            del _login_failures[ip]
        count, window_start = _login_failures.get(client_ip, (0, now))
        if now - window_start > _LOGIN_WINDOW_SECONDS:
            count, window_start = 0, now
        if count >= _LOGIN_MAX_FAILURES:
            raise HTTPException(status_code=429, detail="尝试次数过多，请稍后再试")

    if not verify_credentials(body.username, body.password):
        with _login_lock:
            _login_failures[client_ip] = (count + 1, window_start)
        raise HTTPException(status_code=401, detail="用户名或密码错误")

    with _login_lock:
        _login_failures.pop(client_ip, None)

    token, expires_at = create_access_token(body.username)
    return {
        "token": token,
        "expires_at": expires_at.isoformat(),
        "username": body.username,
    }


@public_router.get("/auth/check", tags=["Auth"])
async def auth_check(authorization: str | None = Header(default=None)):
    """检查当前 token 是否有效（前端路由守卫用）。"""
    if not is_auth_enabled():
        return {"valid": True, "auth_enabled": False}
    if not authorization:
        raise HTTPException(status_code=401, detail="未提供认证凭据")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="认证格式错误")
    username = verify_token(parts[1])
    if username is None:
        raise HTTPException(status_code=401, detail="token 无效或已过期")
    return {"valid": True, "auth_enabled": True, "username": username}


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
        cur.execute("""
            SELECT severity, COUNT(*) FROM scan_results
            WHERE severity IS NOT NULL GROUP BY severity ORDER BY COUNT(*) DESC
        """)
        return dict(cur.fetchall())


# --- Templates ---

@router.get("/templates", response_model=TemplateListResponse, tags=["Templates"])
def list_templates(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
    severity: str = Query(default=""),
    search: str = Query(default=""),
    has_icp: str = Query(default=""),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        inner_where = []
        outer_where = []
        params: list = []

        if severity:
            inner_where.append("pt.severity = %s")
            params.append(severity)

        if search:
            inner_where.append("pt.name ILIKE %s")
            params.append(f"%{search}%")

        if has_icp == "1":
            outer_where.append("icp_count > 0")
        elif has_icp == "0":
            outer_where.append("icp_count = 0")

        inner_clause = "WHERE " + " AND ".join(inner_where) if inner_where else ""
        outer_clause = "WHERE " + " AND ".join(outer_where) if outer_where else ""

        cur.execute(f"""
            WITH template_stats AS (
                SELECT pt.template_id, pt.name, pt.severity, pt.fofa_query, pt.file_path,
                       pt.created_at, pt.updated_at,
                       COALESCE(tc.total_assets, 0) AS asset_count,
                       COALESCE(tc.total_hits, 0) AS hit_count,
                       COALESCE(tc.domain_count, 0) AS domain_count,
                       COALESCE(tc.icp_count, 0) AS icp_count
                FROM poc_templates pt
                LEFT JOIN (
                    SELECT tsc.template_id,
                           SUM(tsc.asset_count) AS total_assets,
                           SUM(tsc.hits_found) AS total_hits,
                           SUM(tsc.hosts_extracted) AS domain_count,
                           COUNT(DISTINCT ir.icp_result_id) AS icp_count
                    FROM template_scan_coverage tsc
                    LEFT JOIN host_results hr
                        ON hr.template_id = tsc.template_id AND hr.task_id = tsc.task_id
                    LEFT JOIN icp_results ir
                        ON ir.task_id = tsc.task_id
                        AND (hr.host = ir.ip_address OR hr.host = ir.domain)
                    GROUP BY tsc.template_id
                ) tc ON tc.template_id = pt.template_id
                {inner_clause}
            )
            SELECT * FROM template_stats
            {outer_clause}
            ORDER BY asset_count DESC
            LIMIT %s OFFSET %s
        """, params + [limit, offset])

        columns = ("template_id", "name", "severity", "fofa_query", "file_path",
                   "created_at", "updated_at",
                   "asset_count", "hit_count", "domain_count", "icp_count")
        items = _serialize(_rows_to_dicts(cur, columns))

        cur.execute(f"""
            WITH template_stats AS (
                SELECT pt.template_id,
                       COALESCE(tc.icp_count, 0) AS icp_count
                FROM poc_templates pt
                LEFT JOIN (
                    SELECT tsc.template_id,
                           COUNT(DISTINCT ir.icp_result_id) AS icp_count
                    FROM template_scan_coverage tsc
                    LEFT JOIN host_results hr
                        ON hr.template_id = tsc.template_id AND hr.task_id = tsc.task_id
                    LEFT JOIN icp_results ir
                        ON ir.task_id = tsc.task_id
                        AND (hr.host = ir.ip_address OR hr.host = ir.domain)
                    GROUP BY tsc.template_id
                ) tc ON tc.template_id = pt.template_id
                {inner_clause}
            )
            SELECT COUNT(*) FROM template_stats {outer_clause}
        """, params)
        total = cur.fetchone()[0]

        return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/templates/{template_id}", response_model=TemplateDetailResponse, tags=["Templates"])
def template_detail(template_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        cur.execute("""
            SELECT template_id, name, severity, tags, fofa_query, file_path,
                   api_truncated, created_at, updated_at
            FROM poc_templates WHERE template_id = %s
        """, (template_id,))
        t_columns = ("template_id", "name", "severity", "tags", "fofa_query",
                     "file_path", "api_truncated", "created_at", "updated_at")
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="template not found")

        template = dict(zip(t_columns, row))

        cur.execute("""
            SELECT tsc.task_id, tsc.has_assets, tsc.asset_count,
                   tsc.was_scanned, tsc.hits_found, tsc.hosts_extracted,
                   tsc.icp_queried,
                   st.status, st.started_at, st.completed_at
            FROM template_scan_coverage tsc
            JOIN scan_tasks st ON st.task_id = tsc.task_id
            WHERE tsc.template_id = %s
            ORDER BY st.started_at DESC
        """, (template_id,))
        c_columns = ("task_id", "has_assets", "asset_count", "was_scanned",
                     "hits_found", "hosts_extracted", "icp_queried",
                     "status", "started_at", "completed_at")
        template["tasks"] = _serialize(_rows_to_dicts(cur, c_columns))

        cur.execute("""
            SELECT COUNT(DISTINCT ir.ip_address) FILTER (WHERE ir.ip_address ~ '^\\d+\\.\\d+\\.\\d+\\.\\d+$'),
                   COUNT(DISTINCT ir.icp_result_id),
                   COUNT(DISTINCT ir.domain) FILTER (WHERE ir.domain IS NOT NULL),
                   COUNT(DISTINCT ir.icp_result_id) FILTER (WHERE ir.icp_number IS NOT NULL OR ir.icp_api IS NOT NULL),
                   COUNT(DISTINCT ir.icp_result_id) FILTER (WHERE ir.icp_api IS NOT NULL)
            FROM icp_results ir
            WHERE ir.template_id = %s
        """, (template_id,))
        row = cur.fetchone()
        template["icp_summary"] = {
            "ips_queried": row[0] or 0,
            "ips_with_data": row[1] or 0,
            "domains_found": row[2] or 0,
            "domains_with_icp": row[3] or 0,
            "icp_api_supplement": row[4] or 0,
        } if row else {}

        return _serialize(template)


@router.get("/templates/{template_id}/urls", tags=["Templates"])
def template_urls(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if task_id:
            cur.execute("""
                SELECT da.asset_id, da.task_id, da.url, da.host, da.port, da.scheme,
                       da.title, da.engine, da.discovered_at,
                       ir.icp_number, ir.icp_api ->> 'company_name' AS icp_company,
                       ir.domain AS icp_domain
                FROM discovered_assets da
                LEFT JOIN icp_results ir
                    ON ir.asset_id = da.asset_id
                WHERE da.template_id = %s AND da.task_id = %s
                ORDER BY da.discovered_at DESC
            """, (template_id, task_id))
        else:
            cur.execute("""
                SELECT da.asset_id, da.task_id, da.url, da.host, da.port, da.scheme,
                       da.title, da.engine, da.discovered_at,
                       ir.icp_number, ir.icp_api ->> 'company_name' AS icp_company,
                       ir.domain AS icp_domain
                FROM discovered_assets da
                LEFT JOIN icp_results ir
                    ON ir.asset_id = da.asset_id
                WHERE da.template_id = %s
                ORDER BY da.discovered_at DESC
            """, (template_id,))

        columns = ("asset_id", "task_id", "url", "host", "port", "scheme", "title", "engine",
                   "discovered_at", "icp_number", "icp_company", "icp_domain")
        return _serialize(_rows_to_dicts(cur, columns))


@router.get("/templates/{template_id}/domains", tags=["Templates"])
def template_domains(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if task_id:
            cur.execute("""
                SELECT host_result_id, task_id, template_name, host, is_ip, extracted_at
                FROM host_results
                WHERE template_id = %s AND task_id = %s
                ORDER BY host
            """, (template_id, task_id))
        else:
            cur.execute("""
                SELECT host_result_id, task_id, template_name, host, is_ip, extracted_at
                FROM host_results
                WHERE template_id = %s
                ORDER BY host
            """, (template_id,))

        columns = ("host_result_id", "task_id", "template_name", "host", "is_ip", "extracted_at")
        return _serialize(_rows_to_dicts(cur, columns))


@router.get("/templates/{template_id}/icp", tags=["Templates"])
def template_icp(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if task_id:
            cur.execute("""
                SELECT DISTINCT ir.icp_result_id, ir.task_id, ir.ip_address, ir.domain,
                       ir.icp_number, ir.source,
                       ir.icp_api ->> 'company_name' AS company,
                       ir.queried_at, ir.asset_id
                FROM icp_results ir
                WHERE ir.template_id = %s AND ir.task_id = %s
                ORDER BY ir.domain
            """, (template_id, task_id))
        else:
            cur.execute("""
                SELECT DISTINCT ir.icp_result_id, ir.task_id, ir.ip_address, ir.domain,
                       ir.icp_number, ir.source,
                       ir.icp_api ->> 'company_name' AS company,
                       ir.queried_at, ir.asset_id
                FROM icp_results ir
                WHERE ir.template_id = %s
                ORDER BY ir.domain
            """, (template_id,))

        columns = ("icp_result_id", "task_id", "ip_address", "domain",
                   "icp_number", "source", "company", "queried_at", "asset_id")
        return _serialize(_rows_to_dicts(cur, columns))


@router.get("/templates/{template_id}/vulns", tags=["Templates"])
def template_vulns(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if task_id:
            cur.execute("""
                SELECT result_id, task_id, protocol, severity, matched_url, raw_line, scanned_at
                FROM scan_results
                WHERE template_id = %s AND task_id = %s
                ORDER BY scanned_at DESC
            """, (template_id, task_id))
        else:
            cur.execute("""
                SELECT result_id, task_id, protocol, severity, matched_url, raw_line, scanned_at
                FROM scan_results
                WHERE template_id = %s
                ORDER BY scanned_at DESC
            """, (template_id,))

        columns = ("result_id", "task_id", "protocol", "severity", "matched_url", "raw_line", "scanned_at")
        return _serialize(_rows_to_dicts(cur, columns))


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


# --- Scans ---

def _run_scan_bg(task_id: str, scan_type: str, poc: str, engine: str,
                 resume_dir: str | None = None, region: str = "",
                 size: int = 100):
    """后台线程执行扫描。"""
    from pathlib import Path as _Path

    from .sse import sse_manager

    stop_event = threading.Event()
    _scan_stop_events[task_id] = stop_event

    from ..database.connection import get_cursor as _get_cursor
    from ..database.dao import complete_scan_task as dao_complete
    from ..database.dao import insert_scan_log

    rf_dir = _Path(resume_dir) if resume_dir else None

    def _publish_progress(step, message, current=None, total=None):
        """同步发布进度到 SSE（线程安全）。"""
        try:
            sse_manager.publish_sync(task_id, "progress", {
                "step": step, "message": message,
                "current": current, "total": total,
            })
        except Exception as _e:
            logger.debug("SSE 进度推送失败 (task=%s): %s", task_id, _e, exc_info=True)

    def _publish_log(log_id, step, level, message, created_at):
        """发布日志到 SSE（线程安全）。"""
        try:
            sse_manager.publish_sync(f"{task_id}:logs", "log", {
                "id": log_id, "step": step, "level": level,
                "message": message, "created_at": created_at,
            })
        except Exception as _e:
            logger.debug("SSE 日志推送失败 (task=%s): %s", task_id, _e, exc_info=True)

    try:
        # 写入启动日志（DB + SSE）
        from ..database.dao import insert_scan_log as _insert_log
        try:
            with _get_cursor() as cur:
                if cur is not None:
                    _insert_log(cur, task_id, None, "INFO", "扫描已启动")
        except Exception as _e:
            logger.debug("写入启动日志失败 (task=%s): %s", task_id, _e, exc_info=True)
        _publish_log(None, None, "INFO", "扫描已启动", None)

        if scan_type == "categorized-incremental":
            from ..pipeline.orchestrator import run_categorized_incremental
            results = run_categorized_incremental(poc, engine,
                                                   resume_from_dir=rf_dir,
                                                   task_id=task_id,
                                                   stop_event=stop_event,
                                                   region=region,
                                                   size=size)
        else:
            from ..pipeline.orchestrator import run_categorized
            results = run_categorized(poc, engine,
                                       resume_from_dir=rf_dir,
                                       task_id=task_id,
                                       stop_event=stop_event,
                                       region=region,
                                       size=size)

        step4_count = results.get("step4", 0)
        real_output_dir = results.get("output_dir", "")
        _publish_progress(None, "扫描完成", current=1, total=1)

        with _get_cursor() as cur:
            if cur is not None:
                if real_output_dir:
                    cur.execute(
                        "UPDATE scan_tasks SET output_dir = %s WHERE task_id = %s",
                        (real_output_dir, task_id),
                    )
                dao_complete(cur, task_id, "completed", {
                    "step1": results.get("step1", 0),
                    "step2": results.get("step2", 0),
                    "step3": results.get("step3", 0),
                    "step4": step4_count,
                })
                insert_scan_log(cur, task_id, None, "INFO", "扫描完成")

        sse_manager.close_task_sync(task_id)
        sse_manager.close_task_sync(f"{task_id}:logs")

        logger.info("后台扫描完成: %s [%s]", task_id, scan_type)

    except Exception as e:
        from ..pipeline.orchestrator import StopScanException
        if isinstance(e, StopScanException):
            logger.info("后台扫描已停止: %s", task_id)
            with _get_cursor() as cur:
                if cur is not None:
                    _sync_output_dir_from_checkpoint(cur, task_id)
                    insert_scan_log(cur, task_id, None, "WARNING", "扫描被用户停止")
        else:
            logger.error("后台扫描失败: %s %s", task_id, str(e))
            with _get_cursor() as cur:
                if cur is not None:
                    dao_complete(cur, task_id, "failed", {}, str(e))
                    insert_scan_log(cur, task_id, None, "ERROR", f"扫描失败: {e}")

        _publish_progress(None, f"扫描失败: {e}")
        sse_manager.close_task_sync(task_id)
        sse_manager.close_task_sync(f"{task_id}:logs")
    finally:
        _scan_stop_events.pop(task_id, None)
        _scan_threads.pop(task_id, None)
        _thread_kinds.pop(task_id, None)


@router.post("/scans", response_model=ScanTriggerResponse, status_code=200, tags=["Scans"])
def trigger_scan(body: ScanTriggerRequest):
    scan_type = body.type
    poc = body.poc or POC_DIR
    engine = body.engine
    region = body.region

    if scan_type not in ("categorized", "categorized-incremental"):
        raise HTTPException(status_code=400, detail="无效的扫描类型")
    if engine not in ("fofa", "hunter"):
        raise HTTPException(status_code=400, detail="无效的搜索引擎")

    if not os.path.isdir(poc):
        raise HTTPException(status_code=400, detail=f"POC 目录不存在: {poc}")

    # 限制 poc 为 POC_DIR 子树：防止指向任意含 YAML 的目录
    # （nuclei 模板支持 code 协议可执行命令）
    try:
        poc_real = os.path.realpath(poc)
        poc_root = os.path.realpath(POC_DIR)
        if not (poc_real == poc_root or poc_real.startswith(poc_root + os.sep)):
            raise HTTPException(status_code=400, detail=f"POC 目录必须位于 {POC_DIR} 内")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="POC 路径无效") from None

    # region 仅允许普通文字（地域名/国家码），拒绝可注入 FOFA 语法的字符
    if region and any(c in region for c in '"\'&|()='):
        raise HTTPException(status_code=400, detail="region 含非法字符")

    # 并发上限：拒绝连点导致的 N 个并发 nuclei 进程
    _check_concurrency("scan")

    task_id = None
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, scan_type, engine, "web-triggered")

    if task_id:
        t = threading.Thread(
            target=_run_scan_bg,
            args=(task_id, scan_type, poc, engine, None, region, body.size),
            daemon=True,
        )
        _thread_kinds[task_id] = "scan"
        _scan_threads[task_id] = t
        t.start()
        logger.info("启动后台扫描: %s type=%s poc=%s engine=%s region=%s size=%s",
                    task_id, scan_type, poc, engine, region, body.size)

    return {"task_id": task_id, "status": "started"}


@router.get("/scans/{task_id}", tags=["Scans"])
def scan_status(task_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute("""
            SELECT task_id, task_type, engine, status, current_step,
                   step1_assets, step2_vulns, step3_hosts, step4_icp,
                   output_dir, error_message, started_at, completed_at
            FROM scan_tasks WHERE task_id = %s
        """, (task_id,))
        columns = ("task_id", "task_type", "engine", "status", "current_step",
                   "step1_assets", "step2_vulns", "step3_hosts", "step4_icp",
                   "output_dir", "error_message", "started_at", "completed_at")
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="task not found")
        return _serialize(dict(zip(columns, row)))


@router.get("/scans/{task_id}/logs", tags=["Scans"])
def scan_logs(
    task_id: str,
    since: int = Query(default=0),
    limit: int = Query(default=200, ge=1, le=2000),
    offset: int = Query(default=0, ge=0, le=100000),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        if since > 0:
            logs = get_scan_logs_since(cur, task_id, since)
        else:
            logs = get_scan_logs(cur, task_id, limit, offset)

        return _serialize(logs)


@public_router.get("/scans/{task_id}/stream", tags=["SSE"])
async def scan_progress_stream(task_id: str, token: str | None = Query(default=None)):
    """SSE 端点 — 实时推送扫描进度事件。

    EventSource 不支持自定义 header，通过 query 参数 ?token=xxx 传 JWT。
    """
    require_auth_query(token)  # 认证未启用时放行
    from .sse import sse_progress_generator
    return StreamingResponse(
        sse_progress_generator(task_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@public_router.get("/scans/{task_id}/logs/stream", tags=["SSE"])
async def scan_logs_stream(task_id: str, token: str | None = Query(default=None)):
    """SSE 端点 — 实时推送扫描日志行。

    EventSource 不支持自定义 header，通过 query 参数 ?token=xxx 传 JWT。
    """
    require_auth_query(token)
    from .sse import sse_log_generator
    return StreamingResponse(
        sse_log_generator(task_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


def _require_valid_task_id(task_id: str) -> None:
    """task_id 非法（非 UUID）→ 404，避免 psycopg2 uuid 转换 500。"""
    import uuid as _uuid
    try:
        _uuid.UUID(task_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="task not found") from None


@router.post("/scans/{task_id}/stop", tags=["Scans"])
def stop_scan(task_id: str):
    _require_valid_task_id(task_id)
    stop_event = _scan_stop_events.get(task_id)

    if stop_event is not None:
        stop_event.set()

    with get_cursor() as cur:
        if cur is not None:
            cur.execute(
                "SELECT status FROM scan_tasks WHERE task_id = %s",
                (task_id,),
            )
            row = cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="task not found")

            current_status = row[0]
            if current_status not in ("running", "started"):
                raise HTTPException(status_code=400, detail=f"任务状态为 {current_status}，无法停止")

            if stop_event is None:
                insert_scan_log(cur, task_id, None, "WARNING",
                                "强制停止：服务可能重启导致线程丢失")
            cur.execute(
                "UPDATE scan_tasks SET status = 'stopped', completed_at = NOW() WHERE task_id = %s",
                (task_id,),
            )

    logger.info("停止扫描: %s (stop_event=%s)", task_id, stop_event is not None)
    return {"task_id": task_id, "status": "stopped"}


@router.post("/scans/{task_id}/resume", tags=["Scans"])
def resume_scan(task_id: str):
    from pathlib import Path

    _require_valid_task_id(task_id)
    # 停止后旧线程可能仍在收尾（写结果文件/checkpoint）；
    # 线程未退出前禁止续跑，避免对同一 output_dir 双写
    live = _scan_threads.get(task_id)
    if live is not None and live.is_alive():
        raise HTTPException(status_code=400,
                            detail="任务线程尚未退出，请稍候再继续")

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute(
            "SELECT task_type, engine, status, output_dir FROM scan_tasks WHERE task_id = %s",
            (task_id,),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="task not found")

        scan_type, engine, status, output_dir = row

        if status != "stopped":
            raise HTTPException(status_code=400, detail=f"任务状态为 {status}，只能继续已停止的任务")

        # ICP 补全任务：走 icp_enrich 的断点续跑（范围参数从 checkpoint 恢复）
        if scan_type == "icp-enrich":
            cur.execute(
                "UPDATE scan_tasks SET status = 'running', error_message = NULL, completed_at = NULL WHERE task_id = %s",
                (task_id,),
            )
            _start_icp_enrich_thread(task_id, True, True, "", "", None, resume=True)
            logger.info("继续 ICP 补全: %s", task_id)
            return {"task_id": task_id, "status": "running"}

        if not output_dir or not Path(output_dir).is_dir():
            raise HTTPException(status_code=400, detail=f"输出目录不存在: {output_dir}")

        cur.execute(
            "UPDATE scan_tasks SET status = 'running', error_message = NULL, completed_at = NULL WHERE task_id = %s",
            (task_id,),
        )

    resume_dir = Path(output_dir)

    from ..pipeline.checkpoint import load_checkpoint_file
    cp = load_checkpoint_file(resume_dir)
    poc = (cp or {}).get("poc_path", POC_DIR) if cp else POC_DIR

    t = threading.Thread(
        target=_run_scan_bg,
        args=(task_id, scan_type, poc, engine, output_dir),
        daemon=True,
    )
    _scan_threads[task_id] = t
    t.start()
    logger.info("恢复扫描: %s type=%s engine=%s dir=%s", task_id, scan_type, engine, output_dir)

    return {"task_id": task_id, "status": "running"}


@router.delete("/scans/{task_id}/logs", tags=["Scans"])
def delete_scan_logs(task_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        count = dao_delete_logs(cur, task_id)
        logger.info("删除扫描日志: %s (%d 条)", task_id, count)
        return {"task_id": task_id, "deleted": count}


@router.delete("/scans/{task_id}", tags=["Scans"])
def delete_scan_task(task_id: str):
    if task_id in _scan_threads:
        stop_event = _scan_stop_events.get(task_id)
        if stop_event:
            stop_event.set()
        _scan_threads.pop(task_id, None)
        _scan_stop_events.pop(task_id, None)
        _thread_kinds.pop(task_id, None)

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        stats = dao_delete_task(cur, task_id)
        logger.info("删除扫描任务: %s %s", task_id, stats)
        return {"task_id": task_id, "deleted": stats}


# --- ICP Query ---

@router.post("/icp/query", tags=["ICP"])
def icp_query(body: ICPQueryRequest):
    search = body.search.strip()
    if not search:
        raise HTTPException(status_code=400, detail="请提供查询关键词（域名/单位名称）")

    try:
        from ..pipeline.miit_icp import query_icp_single
        result = query_icp_single(search)
        if result.get("code") == 200:
            items = result.get("params", {}).get("list", [])
            total = result.get("params", {}).get("total", 0)
            return {"items": _serialize(items), "total": total, "search": search}
        else:
            return {"error": result.get("message", "查询失败"), "items": [], "total": 0, "search": search}
    except Exception as e:
        logger.error("ICP 查询失败 [%s]: %s", search, e, exc_info=True)
        raise HTTPException(status_code=500, detail="ICP 查询失败，请稍后重试") from None


# --- Assets（资产库） ---

@router.get("/assets", tags=["Assets"])
def list_assets(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
    category: str = Query(default=""),
    icp_province: str = Query(default=""),
    has_icp: str = Query(default=""),
    engine: str = Query(default=""),
    vuln_only: bool = Query(default=False),
    q: str = Query(default=""),
):
    """资产库列表（分类筛选 + 关键词搜索 + 分页）。"""
    from ..database.dao import list_asset_library
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        items, total = list_asset_library(
            cur, limit, offset, category=category, icp_province=icp_province,
            has_icp=has_icp, engine=engine, vuln_only=vuln_only, q=q,
        )
    return {"items": _serialize(items), "total": total, "limit": limit, "offset": offset}


@router.get("/assets/stats", tags=["Assets"])
def asset_stats():
    """资产库聚类统计（分类/省份/指纹/主体/漏洞/引擎分布）。"""
    from ..database.dao import get_asset_library_stats
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return _serialize(get_asset_library_stats(cur))


@router.get("/assets/host-ports", tags=["Assets"])
def asset_host_ports(host: str = Query(default="")):
    """同主机全部端口资产（端口概览展开）。"""
    if not host.strip():
        raise HTTPException(status_code=400, detail="host 不能为空")
    from ..database.dao import list_asset_host_ports
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return _serialize(list_asset_host_ports(cur, host))


@router.get("/assets/export", tags=["Assets"])
def asset_export(
    category: str = Query(default=""),
    icp_province: str = Query(default=""),
    has_icp: str = Query(default=""),
    vuln_only: bool = Query(default=False),
    q: str = Query(default=""),
):
    """资产库 CSV 导出（当前筛选条件，上限 10000 条）。"""
    from ..database.dao import list_asset_library
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        items, _ = list_asset_library(
            cur, 10000, 0, category=category, icp_province=icp_province,
            has_icp=has_icp, vuln_only=vuln_only, q=q,
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["主机", "端口", "协议", "标题", "系统类型", "指纹", "来源引擎",
                     "备案号", "备案主体", "省份", "单位性质",
                     "模板数", "URL数", "漏洞数", "最高危", "首次发现", "最近发现"])
    for row in items:
        writer.writerow([
            row.get("host"), row.get("port"), row.get("scheme"), row.get("title"),
            row.get("category"), ", ".join(row.get("fingerprints") or []),
            ", ".join(row.get("engines") or []),
            row.get("icp_number"), row.get("icp_company"), row.get("icp_province"),
            row.get("icp_nature"),
            row.get("template_count"), row.get("url_count"), row.get("vuln_count"),
            row.get("severity_max"),
            row.get("first_seen_at"), row.get("last_seen_at"),
        ])
    content = output.getvalue()
    output.close()
    return Response(
        content=content, media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=assets.csv"},
    )


@router.post("/assets/refresh", tags=["Assets"])
def asset_refresh():
    """手动刷新资产库（全量聚合），返回行数与耗时。"""
    import time as _time

    from ..database.dao import refresh_asset_library
    t0 = _time.monotonic()
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        count = refresh_asset_library(cur)
    elapsed = round((_time.monotonic() - t0) * 1000)
    logger.info("资产库手动刷新完成: %d 条（%dms）", count, elapsed)
    return {"rows": count, "elapsed_ms": elapsed}


@router.get("/assets/{host}/{port}", tags=["Assets"])
def asset_detail(host: str, port: int):
    """资产详情画像。scheme 按常见顺序回退探测（http → https → 默认 http）。"""
    from ..database.dao import get_asset_library_detail
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        detail = None
        for scheme in ("http", "https"):
            detail = get_asset_library_detail(cur, host, port, scheme)
            if detail:
                break
    if not detail:
        raise HTTPException(status_code=404, detail="asset not found")
    return _serialize(detail)


class IcpEnrichRequest(BaseModel):
    only_missing: bool = True
    vuln_only: bool = True
    category: str = ""
    province: str = ""
    limit: int | None = None


def _start_icp_enrich_thread(task_id: str, only_missing: bool, vuln_only: bool,
                             category: str,
                             province: str, limit: int | None, resume: bool) -> None:
    """启动 ICP 补全后台线程（trigger 与 resume 共用；线程结束自动清理 SSE）。"""
    def _run():
        stop_event = threading.Event()
        _scan_stop_events[task_id] = stop_event
        from ..pipeline.icp_enrich import run_icp_enrich
        from .sse import sse_manager
        try:
            run_icp_enrich(
                task_id=task_id, only_missing=only_missing, vuln_only=vuln_only,
                category=category, province=province,
                limit=limit, stop_event=stop_event, resume=resume,
            )
        except Exception as e:
            logger.error("ICP 补全任务异常: %s", e, exc_info=True)
            with get_cursor() as cur:
                if cur is not None:
                    insert_scan_log(cur, task_id, None, "ERROR", f"ICP 补全失败: {e}")
                    complete_scan_task(cur, task_id, "failed", {"error_message": str(e)})
        finally:
            _scan_stop_events.pop(task_id, None)
            _scan_threads.pop(task_id, None)
            _thread_kinds.pop(task_id, None)
            sse_manager.close_task_sync(task_id)
            sse_manager.close_task_sync(f"{task_id}:logs")

    t = threading.Thread(target=_run, daemon=True)
    _thread_kinds[task_id] = "intel"
    _scan_threads[task_id] = t
    t.start()


@router.post("/icp/enrich", tags=["ICP"])
def trigger_icp_enrich(body: IcpEnrichRequest):
    """启动资产库 ICP 补全任务（后台执行，进度走 /api/scans/{task_id} 系列）。"""
    if body.limit is not None and not (1 <= body.limit <= 50000):
        raise HTTPException(status_code=400, detail="limit 需在 1-50000 之间")

    _check_concurrency("intel")

    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, "icp-enrich", "fofa", "web-triggered")

    assert task_id is not None
    _start_icp_enrich_thread(task_id, body.only_missing, body.vuln_only,
                             body.category, body.province, body.limit, resume=False)
    logger.info("启动 ICP 补全: %s only_missing=%s vuln_only=%s category=%s province=%s limit=%s",
                task_id, body.only_missing, body.vuln_only, body.category, body.province, body.limit)
    return {"task_id": task_id, "status": "started"}


# --- Intel（漏洞情报统一接入）---

class IntelSyncRequest(BaseModel):
    source: str = ""            # 逗号分隔；留空 = official + md-dir
    limit: int | None = None
    dry_run: bool = False
    backfill_ai: bool = False
    auto_approve: bool = False


class IntelReviewRequest(BaseModel):
    action: str = "approve"     # approve | reject


def _start_intel_sync_thread(task_id: str, body: IntelSyncRequest) -> None:
    """启动情报同步后台线程（进度写 scan_logs + SSE）。"""
    from .sse import sse_manager

    def _run():
        stop_event = threading.Event()
        _scan_stop_events[task_id] = stop_event
        from ..intel.sync import run_sync

        def _log(level: str, message: str) -> None:
            try:
                with get_cursor() as cur:
                    if cur is not None:
                        insert_scan_log(cur, task_id, None, level, message)
            except Exception as e:
                logger.debug("情报同步日志写入失败: %s", e)
            try:
                sse_manager.publish_sync(f"{task_id}:logs", "log", {
                    "id": None, "step": None, "level": level,
                    "message": message, "created_at": None,
                })
            except Exception as e:
                logger.debug("情报同步 SSE 推送失败: %s", e)

        sources = ([s.strip() for s in body.source.split(",") if s.strip()]
                   if body.source else ["official", "md-dir"])
        try:
            _log("INFO", f"情报同步启动: {', '.join(sources)}"
                         f"（limit={body.limit}, dry_run={body.dry_run},"
                         f" backfill_ai={body.backfill_ai}）")
            run_sync(sources, limit=body.limit, auto_approve=body.auto_approve,
                     backfill_ai=body.backfill_ai, dry_run=body.dry_run,
                     log_fn=_log, stop_event=stop_event)
            with get_cursor() as cur:
                if cur is not None:
                    complete_scan_task(cur, task_id, "completed", {})
        except Exception as e:
            logger.error("情报同步任务异常: %s", e, exc_info=True)
            with get_cursor() as cur:
                if cur is not None:
                    insert_scan_log(cur, task_id, None, "ERROR", f"情报同步失败: {e}")
                    complete_scan_task(cur, task_id, "failed", {"error_message": str(e)})
        finally:
            _scan_stop_events.pop(task_id, None)
            _scan_threads.pop(task_id, None)
            _thread_kinds.pop(task_id, None)
            sse_manager.close_task_sync(task_id)
            sse_manager.close_task_sync(f"{task_id}:logs")

    t = threading.Thread(target=_run, daemon=True)
    _thread_kinds[task_id] = "intel"
    _scan_threads[task_id] = t
    t.start()


@router.get("/intel/stats", tags=["Intel"])
def intel_stats():
    """情报条目按状态计数。"""
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute(
            "SELECT status, COUNT(*) FROM intel_entries GROUP BY status")
        counts = dict(cur.fetchall())
    return {"counts": counts, "total": sum(counts.values())}


@router.get("/intel/entries", tags=["Intel"])
def intel_entries_list(
    status: str = Query(default=""),
    source: str = Query(default=""),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=100000),
):
    """情报条目列表（审阅队列）。"""
    from ..intel.store import list_intel_entries
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        items, total = list_intel_entries(cur, status=status, source=source,
                                          limit=limit, offset=offset)
    return {"items": items, "total": total}


@router.post("/intel/sync", tags=["Intel"])
def trigger_intel_sync(body: IntelSyncRequest):
    """启动情报同步（后台执行，进度走 /api/intel/sync/{task_id}）。"""
    if body.limit is not None and not (1 <= body.limit <= 5000):
        raise HTTPException(status_code=400, detail="limit 需在 1-5000 之间")
    _check_concurrency("intel")
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        task_id = create_scan_task(cur, "intel-sync", "intel", "web-triggered")
    assert task_id is not None
    _start_intel_sync_thread(task_id, body)
    logger.info("启动情报同步: %s source=%s limit=%s dry_run=%s",
                task_id, body.source, body.limit, body.dry_run)
    return {"task_id": task_id, "status": "started"}


@router.get("/intel/sync/{task_id}", tags=["Intel"])
def intel_sync_status(task_id: str):
    """情报同步任务状态 + 最近日志（前端轮询）。"""
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        cur.execute(
            "SELECT status, error_message FROM scan_tasks WHERE task_id = %s",
            (task_id,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="task not found")
        logs = get_scan_logs(cur, task_id, limit=30, offset=0)
    return {"task_id": task_id, "status": row[0],
            "error": row[1], "logs": logs}


@router.post("/intel/entries/{entry_id}/review", tags=["Intel"])
def intel_review(entry_id: int, body: IntelReviewRequest):
    """审阅单条情报：approve 入库 / reject 丢弃。"""
    from ..intel.review import review_entry
    if body.action not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="action 只能是 approve/reject")
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        result = review_entry(cur, entry_id, body.action)
    if not result.get("ok"):
        raise HTTPException(status_code=400, detail=result["message"])
    return result


# --- Vulnerabilities ---

@router.get("/vulnerabilities", response_model=VulnerabilityListResponse, tags=["Vulnerabilities"])
def list_vulnerabilities(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0, le=100000),
    severity: str = Query(default=""),
    search: str = Query(default=""),
    has_icp: str = Query(default=""),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        where_clause, params = _build_vuln_where(severity, search, has_icp)

        cur.execute(f"""
            SELECT COUNT(*)
            FROM scan_results sr
            JOIN poc_templates pt ON pt.template_id = sr.template_id
            {where_clause}
        """, params)
        total = cur.fetchone()[0]

        cur.execute(f"""
            SELECT pt.name AS vuln_name,
                   sr.severity,
                   sr.matched_url AS asset,
                   sr.scanned_at,
                   ir.icp_domain,
                   ir.icp_number,
                   ir.icp_company
            FROM scan_results sr
            JOIN poc_templates pt ON pt.template_id = sr.template_id
            {_VULN_ICP_LATERAL}
            {where_clause}
            ORDER BY sr.scanned_at DESC
            LIMIT %s OFFSET %s
        """, params + [limit, offset])

        columns = ("vuln_name", "severity", "asset", "scanned_at",
                   "icp_domain", "icp_number", "icp_company")
        items = _serialize(_rows_to_dicts(cur, columns))

        return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/vulnerabilities/export", tags=["Vulnerabilities"])
def vulnerabilities_export(
    severity: str = Query(default=""),
    search: str = Query(default=""),
    has_icp: str = Query(default=""),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        where_clause, params = _build_vuln_where(severity, search, has_icp)

        cur.execute(f"""
            SELECT pt.name AS vuln_name,
                   sr.severity,
                   sr.matched_url AS asset,
                   sr.scanned_at,
                   ir.icp_domain,
                   ir.icp_number,
                   ir.icp_company
            FROM scan_results sr
            JOIN poc_templates pt ON pt.template_id = sr.template_id
            {_VULN_ICP_LATERAL}
            {where_clause}
            ORDER BY sr.scanned_at DESC
        """, params)

        columns = ("vuln_name", "severity", "asset", "scanned_at",
                   "icp_domain", "icp_number", "icp_company")
        rows = _rows_to_dicts(cur, columns)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["漏洞名称", "严重度", "资产URL", "域名", "ICP备案号", "备案主体", "扫描时间"])
    for row in rows:
        writer.writerow([
            row.get("vuln_name", ""),
            row.get("severity", ""),
            row.get("asset", ""),
            row.get("icp_domain", ""),
            row.get("icp_number", ""),
            row.get("icp_company", ""),
            row.get("scanned_at", ""),
        ])

    csv_content = output.getvalue()
    output.close()

    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities.csv"},
    )


# --- Config ---

_CONFIG_FILES = {
    "env": FsPath(__file__).resolve().parent.parent.parent / ".env",
    "local": FsPath(__file__).resolve().parent.parent.parent / ".env.local",
}

# 视为敏感的键名（值需脱敏）。匹配时忽略大小写 + 部分匹配。
_SENSITIVE_KEYWORDS = ("KEY", "SECRET", "PASSWORD", "PASSWD", "PWD", "TOKEN", "COOKIE", "CREDENTIAL")


def _is_sensitive_key(key: str) -> bool:
    k = key.upper()
    return any(w in k for w in _SENSITIVE_KEYWORDS)


def _redact_config_content(content: str) -> str:
    """脱敏配置内容：保留键名和注释，敏感值替换为占位符。

    保留结构（键名、注释、非敏感值、空值键）便于在配置页判断「哪些已配置」，
    敏感值统一替换为 <redacted>，避免通过 API 泄露密钥。
    空值键（KEY= 或 KEY=""）不脱敏，以免误导用户以为有值。
    """
    redacted_lines = []
    for line in content.splitlines():
        stripped = line.strip()
        # 保留空行、注释、非键值行
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            redacted_lines.append(line)
            continue
        key, sep, value = line.partition("=")
        # 空值键不脱敏（KEY= / KEY="" / KEY='' 均视为无值）
        raw_val = value.strip().strip("\"'")
        if _is_sensitive_key(key.strip()) and raw_val:
            redacted_lines.append(f"{key}=<redacted>")
        else:
            redacted_lines.append(line)
    return "\n".join(redacted_lines)


def _restore_redacted(current_path: FsPath, new_content: str) -> str:
    """恢复提交内容中的脱敏占位符为当前文件中的原值。

    前端配置页将敏感值显示为 <redacted>，用户保存时这些字段会以字面
    "<redacted>" 提交。此函数优先从当前文件读取原值恢复，若文件本身
    已被外部工具脱敏（<redacted>），则回退到 os.environ 中的值。
    """
    if "<redacted>" not in new_content:
        return new_content

    import os

    # 建立 key → original_value 映射
    # 优先级：当前文件 > os.environ（防御外部工具已将文件脱敏的场景）
    old_kv: dict[str, str] = {}
    try:
        if current_path.is_file():
            old_text = current_path.read_text(encoding="utf-8")
            for line in old_text.splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    key, _, val = line.partition("=")
                    old_kv[key.strip()] = val.strip()
    except Exception:
        pass  # 读失败时继续走 os.environ 回退

    # 逐行处理新内容
    restored_lines = []
    for line in new_content.splitlines():
        stripped = line.strip()
        if "<redacted>" not in stripped or "=" not in stripped or stripped.startswith("#"):
            restored_lines.append(line)
            continue
        key, _, val = stripped.partition("=")
        key_stripped = key.strip()
        val_stripped = val.strip().strip("\"'")
        if val_stripped == "<redacted>":
            # 恢复原值：优先用文件中的值（非 <redacted>），否则从 os.environ 读取
            original = old_kv.get(key_stripped, "")
            if original and "<redacted>" not in original:
                pass  # 使用文件中的值
            else:
                original = os.environ.get(key_stripped, "")
            if original and "<redacted>" not in original:
                indent = line[:len(line) - len(line.lstrip())]
                restored_lines.append(f"{indent}{key_stripped}={original}")
                continue
        restored_lines.append(line)

    return "\n".join(restored_lines)


def _check_admin_access(request: Request | None, x_admin_token: str | None) -> None:
    """校验配置写操作权限。

    鉴权策略（满足任一即放行）：
    1. 请求头 X-Admin-Token 与环境变量 ADMIN_TOKEN 匹配（生产部署推荐）
    2. 未配置 ADMIN_TOKEN 且请求来自 localhost（本地开发友好）

    否则抛 403。
    """
    admin_token = os.environ.get("ADMIN_TOKEN", "").strip()
    client_host = getattr(request.client, "host", "") if (request is not None and request.client) else ""

    # 策略1：token 匹配（使用恒定时间比较防时序攻击）
    if admin_token and x_admin_token:
        import hmac
        if hmac.compare_digest(admin_token, x_admin_token):
            return
        raise HTTPException(status_code=403, detail="管理员 token 无效")

    # 策略2：未配置 token + localhost 放行
    if not admin_token and client_host in ("127.0.0.1", "::1", "localhost"):
        return

    # 未配置 token 且非 localhost：拒绝远程写
    if not admin_token:
        raise HTTPException(
            status_code=403,
            detail="远程访问被拒：请设置 ADMIN_TOKEN 环境变量并通过 X-Admin-Token 请求头鉴权",
        )

    # 配置了 token 但请求未带 token
    raise HTTPException(status_code=403, detail="缺少 X-Admin-Token 请求头")


@router.get("/config", tags=["Config"])
def get_config(
    source: str = Query(default="env", description="env | local"),
    request: Request = None,  # type: ignore[assignment]  # FastAPI 注入，可选默认
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    """读取配置文件内容。

    默认返回脱敏内容（敏感值替换为 <redacted>）。
    传 X-Admin-Token 且匹配 ADMIN_TOKEN 时返回明文。
    """
    try:
        config_file = _CONFIG_FILES.get(source)
        if not config_file:
            raise HTTPException(status_code=400, detail=f"无效的 source: {source}，可选: env, local")
        if config_file.is_file():
            with open(config_file, encoding="utf-8") as f:
                content = f.read()
        else:
            content = ""

        # 判断是否返回明文：仅在 token 匹配时（恒定时间比较防时序攻击）
        admin_token = os.environ.get("ADMIN_TOKEN", "").strip()
        if admin_token and x_admin_token:
            import hmac as _hmac
            reveal = _hmac.compare_digest(admin_token, x_admin_token)
        else:
            reveal = False
        if not reveal:
            content = _redact_config_content(content)

        return {"path": str(config_file), "content": content, "source": source, "redacted": not reveal}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("读取配置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="读取配置失败") from None


@router.put("/config", tags=["Config"])
def update_config(
    body: ConfigUpdateRequest,
    source: str = Query(default="env", description="env | local"),
    request: Request = None,  # type: ignore[assignment]  # FastAPI 注入，可选默认
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    """更新配置文件（需鉴权）。

    鉴权：X-Admin-Token 匹配 ADMIN_TOKEN；或未配置 token 时仅允许 localhost。
    """
    _check_admin_access(request, x_admin_token)

    content = body.content
    if not isinstance(content, str):
        raise HTTPException(status_code=400, detail="content 必须是字符串")

    config_file = _CONFIG_FILES.get(source)
    if not config_file:
        raise HTTPException(status_code=400, detail=f"无效的 source: {source}，可选: env, local")

    try:
        backup_path = str(config_file) + ".bak"
        if config_file.is_file():
            import shutil
            shutil.copy2(str(config_file), backup_path)

        # 恢复脱敏占位符：将 <redacted> 替换为当前文件中的原值
        # 防止前端提交脱敏内容时将敏感字段覆盖为字面 "<redacted>"
        restored = _restore_redacted(config_file, content)
        if restored != content:
            logger.info("已恢复 %d 个脱敏字段的原值", sum(1 for a, b in zip(content.splitlines(), restored.splitlines()) if a != b))

        config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(config_file, "w", encoding="utf-8") as f:
            f.write(restored)

        from ..config import reload_env
        reload_env()

        logger.info("配置文件已更新: %s", config_file)
        return {"path": str(config_file), "saved": True, "backup": backup_path, "source": source}
    except Exception as e:
        logger.error("更新配置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="更新配置失败") from None


# --- Proxy Pool Management ---

_PROXY_TOGGLE_KEYS = ["PROXY_ENABLED_FOFA", "PROXY_ENABLED_HUNTER", "PROXY_ENABLED_NUCLEI", "PROXY_ENABLED_ICP", "PROXY_ENABLED_DEEPSEEK"]


def _get_proxy_file_path() -> FsPath:
    """代理文件绝对路径。"""
    from ..config import PROXY_FILE, ROOT_DIR
    p = FsPath(PROXY_FILE)
    if not p.is_absolute():
        p = ROOT_DIR / p
    return p


def _redact_proxy_url(url: str) -> str:
    """脱敏代理 URL 中的 user:pass 凭据（用于日志输出）。"""
    from urllib.parse import urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.username and not parts.password:
        return url
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


def _write_proxy_file(lines: list[str]) -> None:
    """原子写入代理文件（先写临时文件再 rename）。"""
    import tempfile
    path = _get_proxy_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, str(path))
    except Exception:
        os.unlink(tmp)
        raise


def _read_dotenv() -> dict[str, str]:
    """读取 .env 文件为 dict。"""
    env_file = FsPath(__file__).resolve().parent.parent.parent / ".env"
    result: dict[str, str] = {}
    if not env_file.is_file():
        return result
    with open(env_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            result[k.strip()] = v.strip().strip("\"'")
    return result


def _write_dotenv(data: dict[str, str]) -> None:
    """回写 .env，保留原有注释和空行，仅更新匹配的 key=value 行，追加新增 key。"""
    env_file = FsPath(__file__).resolve().parent.parent.parent / ".env"
    backup = str(env_file) + ".bak"

    if env_file.is_file():
        import shutil
        shutil.copy2(str(env_file), backup)

    original_lines: list[str] = []
    if env_file.is_file():
        original_lines = env_file.read_text(encoding="utf-8").splitlines()

    new_lines = []
    updated_keys = set()
    for line in original_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in data:
                new_lines.append(f"{k}={data[k]}")
                updated_keys.add(k)
                continue
        new_lines.append(line)

    for k, v in data.items():
        if k not in updated_keys:
            new_lines.append(f"{k}={v}")

    env_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    from ..config import _load_dotenv
    _load_dotenv()


def _reload_proxy_pool():
    """强制重新加载代理池单例（添加/删除代理后调用）。"""
    from ..utils import proxy as proxy_mod
    proxy_mod._pool = None
    proxy_mod._pool_initialized = None  # 重置为未尝试状态，下次 get_proxy_pool 重新初始化


@router.get("/proxy/status", response_model=ProxyStatusResponse, tags=["Proxy"])
def proxy_status():
    """获取代理池状态：代理列表、健康状态、组件开关。"""
    from .. import config as _cfg
    from ..utils.proxy import get_proxy_pool

    pool = get_proxy_pool()

    proxy_file = _get_proxy_file_path()
    if proxy_file.is_file():
        raw_lines = [
            ln for ln in proxy_file.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
    else:
        raw_lines = []

    pool_status = pool.status() if pool else {
        "total": len(raw_lines), "available": len(raw_lines), "in_cooldown": 0,
        "strategy": _cfg.get("PROXY_STRATEGY", "round_robin"),
        "cooldown_seconds": _cfg.getfloat("PROXY_COOLDOWN", "60"),
        "max_failures": _cfg.getint("PROXY_MAX_FAILURES", "3"),
        "proxies": [
            {"url": u, "failures": 0, "in_cooldown": False, "cooldown_remaining": 0}
            for u in raw_lines
        ],
    }

    pool_status["toggles"] = {
        "fofa": _cfg.getbool("PROXY_ENABLED_FOFA", "0"),
        "hunter": _cfg.getbool("PROXY_ENABLED_HUNTER", "0"),
        "nuclei": _cfg.getbool("PROXY_ENABLED_NUCLEI", "0"),
        "icp": _cfg.getbool("PROXY_ENABLED_ICP", "0"),
        "deepseek": _cfg.getbool("PROXY_ENABLED_DEEPSEEK", "0"),
    }
    pool_status["file_path"] = str(proxy_file)
    pool_status["pool_loaded"] = pool is not None

    return pool_status


@router.post("/proxy/test", response_model=ProxyTestResponse, tags=["Proxy"])
async def proxy_test(body: ProxyTestRequest):
    """测试单个代理的连通性。"""
    import time as _time

    import requests as _requests

    url = body.url.strip()
    if len(url) > 500:
        return {"url": url, "success": False, "latency_ms": 0, "error": "代理地址过长"}
    # SSRF 防护：仅接受 http/https 且主机非回环/链路本地等不安全目标
    err = validate_proxy_url(url)
    if err:
        return {"url": url, "success": False, "latency_ms": 0, "error": err}

    test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]
    proxy_dict = {"http": url, "https": url}

    start = _time.monotonic()
    try:
        for test_url in test_urls:
            resp = _requests.get(test_url, proxies=proxy_dict, timeout=10)
            if resp.status_code >= 500:
                raise RuntimeError(f"{test_url} returned {resp.status_code}")
        latency = (_time.monotonic() - start) * 1000
        return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
    except Exception as e:
        latency = (_time.monotonic() - start) * 1000
        return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}


@router.post("/proxy/add", tags=["Proxy"])
def proxy_add(body: ProxyAddRequest):
    """向代理文件追加一个代理。"""
    url = body.url.strip()
    path = _get_proxy_file_path()

    lines = []
    if path.is_file():
        lines = [
            ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]

    if url in lines:
        raise HTTPException(status_code=400, detail="代理已存在")

    lines.append(url)
    _write_proxy_file(lines)
    _reload_proxy_pool()

    logger.info("代理已添加: %s", _redact_proxy_url(url))
    return {"message": "添加成功", "url": url, "total": len(lines)}


@router.post("/proxy/batch-test", response_model=ProxyBatchTestResponse, tags=["Proxy"])
async def proxy_batch_test(body: ProxyBatchTestRequest):
    """批量测试代理连通性（并发测试）。"""
    import asyncio
    import time as _time

    import requests as _requests

    test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]

    # 数量与并发上限：防止海量 URL 打满线程/连接
    if len(body.urls) > 200:
        raise HTTPException(status_code=400, detail="单次最多测试 200 个代理")
    if any(len(u) > 500 for u in body.urls):
        raise HTTPException(status_code=400, detail="代理地址过长")

    sem = asyncio.Semaphore(20)

    async def _test_one(url: str) -> dict:
        url = url.strip()
        # SSRF 防护：不安全目标直接判失败，不发起连接
        err = validate_proxy_url(url)
        if err:
            return {"url": url, "success": False, "latency_ms": 0, "error": err}
        proxy_dict = {"http": url, "https": url}
        start = _time.monotonic()
        async with sem:
            try:
                for tu in test_urls:
                    resp = await asyncio.to_thread(
                        _requests.get, tu, proxies=proxy_dict, timeout=10
                    )
                    if resp.status_code >= 500:
                        raise RuntimeError(f"{tu} returned {resp.status_code}")
                latency = (_time.monotonic() - start) * 1000
                return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
            except Exception as e:
                latency = (_time.monotonic() - start) * 1000
                return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}

    tasks = [_test_one(u) for u in body.urls]
    results = await asyncio.gather(*tasks)

    success_count = sum(1 for r in results if r["success"])
    return ProxyBatchTestResponse(
        results=[ProxyTestResponse(**r) for r in results],
        total=len(results),
        success_count=success_count,
        fail_count=len(results) - success_count,
    )


@router.post("/proxy/batch-add", tags=["Proxy"])
async def proxy_batch_add(body: ProxyBatchAddRequest):
    """批量添加代理（可选先测试后添加）。"""
    import asyncio
    import time as _time

    import requests as _requests

    all_urls = [u.strip() for u in body.urls if u.strip()]

    # 数量上限（与 batch-test 一致）
    if len(all_urls) > 200:
        raise HTTPException(status_code=400, detail="单次最多添加 200 个代理")
    if any(len(u) > 500 for u in all_urls):
        raise HTTPException(status_code=400, detail="代理地址过长")

    # 1) 可选先测试
    passed_urls: set[str] = set()
    failed_results: list[dict] = []

    if body.test_before_add:
        test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]

        sem = asyncio.Semaphore(20)

        async def _test_one(url: str) -> dict:
            # SSRF 防护：不安全目标直接判失败，不发起连接
            err = validate_proxy_url(url)
            if err:
                return {"url": url, "success": False, "latency_ms": 0, "error": err}
            proxy_dict = {"http": url, "https": url}
            start = _time.monotonic()
            async with sem:
                try:
                    for tu in test_urls:
                        resp = await asyncio.to_thread(
                            _requests.get, tu, proxies=proxy_dict, timeout=10
                        )
                        if resp.status_code >= 500:
                            raise RuntimeError(f"{tu} returned {resp.status_code}")
                    latency = (_time.monotonic() - start) * 1000
                    return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
                except Exception as e:
                    latency = (_time.monotonic() - start) * 1000
                    return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}

        task_results = await asyncio.gather(*[_test_one(u) for u in all_urls])
        for tr in task_results:
            if tr["success"]:
                passed_urls.add(tr["url"])
            else:
                failed_results.append(tr)
        candidate_urls = list(passed_urls)
    else:
        candidate_urls = all_urls

    # 2) 读取现有代理
    path = _get_proxy_file_path()
    existing: set[str] = set()
    if path.is_file():
        existing = set(
            ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )

    # 3) 去重 + 写入
    new_urls = [u for u in candidate_urls if u not in existing]
    skipped = len(candidate_urls) - len(new_urls)

    if new_urls:
        all_lines = list(existing) + new_urls
        _write_proxy_file(all_lines)
        _reload_proxy_pool()

    logger.info(
        "批量添加代理: 请求=%d, 新增=%d, 跳过=%d, 失败=%d",
        len(all_urls), len(new_urls), skipped, len(failed_results),
    )
    return {
        "message": f"批量添加完成: 新增 {len(new_urls)} 个, 跳过 {skipped} 个"
                    + (f", 失败 {len(failed_results)} 个" if failed_results else ""),
        "total_requested": len(all_urls),
        "added": len(new_urls),
        "skipped": skipped,
        "failed": len(failed_results),
        "failed_details": failed_results if failed_results else None,
    }


@router.delete("/proxy/remove", tags=["Proxy"])
def proxy_remove(body: ProxyRemoveRequest):
    """从代理文件删除一个代理。"""
    url = body.url.strip()
    path = _get_proxy_file_path()

    if not path.is_file():
        raise HTTPException(status_code=404, detail="代理文件不存在")

    lines = [
        ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]

    if url not in lines:
        raise HTTPException(status_code=404, detail="代理不存在")

    lines.remove(url)
    _write_proxy_file(lines)
    _reload_proxy_pool()

    logger.info("代理已删除: %s", _redact_proxy_url(url))
    return {"message": "删除成功", "url": url, "total": len(lines)}


@router.put("/proxy/toggle", tags=["Proxy"])
def proxy_toggle(body: ProxyToggleRequest):
    """更新各组件的代理开关（写 .env）。"""
    env_data = _read_dotenv()

    toggle_map = {
        "PROXY_ENABLED_FOFA": body.fofa,
        "PROXY_ENABLED_HUNTER": body.hunter,
        "PROXY_ENABLED_NUCLEI": body.nuclei,
        "PROXY_ENABLED_ICP": body.icp,
        "PROXY_ENABLED_DEEPSEEK": body.deepseek,
    }

    changed = {}
    for key, val in toggle_map.items():
        if val is not None:
            env_data[key] = "1" if val else "0"
            changed[key] = "1" if val else "0"

    if changed:
        _write_dotenv(env_data)
        # 通知配置系统重新加载 .env
        from ..config import reload_env as _reload_cfg
        _reload_cfg()
        _reload_proxy_pool()

    logger.info("代理开关已更新: %s", changed)
    return {"message": "开关已更新", "toggles": changed}


@router.post("/config/reload", tags=["Config"])
def config_reload():
    """重新加载 .env / .env.local 配置文件，无需重启服务。

    修改配置文件后调用此端点使配置立即生效。
    """
    from ..config import reload_env
    reload_env()
    logger.info("配置已重载")
    return {"message": "配置已重新加载", "status": "ok"}



# --- Settings（设置页固定表单） ---

class SettingsSaveRequest(BaseModel):
    values: dict[str, str] = {}


def _env_local_path() -> FsPath:
    """.env.local 绝对路径（ROOT_DIR 下，桌面/开发模式通用）。"""
    from ..config import ROOT_DIR
    return FsPath(ROOT_DIR) / ".env.local"


def _write_env_local(updates: dict[str, str]) -> None:
    """把表单值写入 .env.local：仅更新/追加表单键，保留其他键与注释。"""
    env_file = _env_local_path()
    backup = str(env_file) + ".bak"
    import shutil
    if env_file.is_file():
        shutil.copy2(str(env_file), backup)

    lines: list[str] = []
    if env_file.is_file():
        lines = env_file.read_text(encoding="utf-8").splitlines()

    new_lines: list[str] = []
    updated: set[str] = set()
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                new_lines.append(f"{k}={updates[k]}")
                updated.add(k)
                continue
        new_lines.append(line)
    for k, v in updates.items():
        if k not in updated:
            new_lines.append(f"{k}={v}")
    new_lines.append("")

    env_file.write_text("\n".join(new_lines), encoding="utf-8")

    from ..config import reload_env
    reload_env()


@router.get("/settings/meta", tags=["Settings"])
def settings_meta():
    """设置页字段 schema（唯一数据源）。"""
    from .settings_fields import SETTINGS_FIELDS, SETTINGS_GROUPS
    return {"groups": SETTINGS_GROUPS, "fields": SETTINGS_FIELDS}


@router.get("/settings", tags=["Settings"])
def get_settings():
    """当前生效的配置值（明文，JWT 保护）。"""
    from .. import config as _cfg
    from .settings_fields import SETTINGS_FIELDS
    values = {
        f["key"]: _cfg.get(f["key"], f.get("default", ""))
        for f in SETTINGS_FIELDS
    }
    return {"values": values}


@router.put("/settings", tags=["Settings"])
def save_settings(body: SettingsSaveRequest):
    """保存表单值到 .env.local 并热重载，立即生效。"""
    from .settings_fields import SETTINGS_KEYS

    unknown = set(body.values) - SETTINGS_KEYS
    if unknown:
        raise HTTPException(status_code=400, detail=f"未知配置项: {', '.join(sorted(unknown))}")
    for k, v in body.values.items():
        if not isinstance(v, str):
            raise HTTPException(status_code=400, detail=f"{k} 必须是字符串")
        # .env 逐行写入，值含换行可注入任意配置键（如 HOST=0.0.0.0），必须拒绝
        if "\n" in v or "\r" in v:
            raise HTTPException(status_code=400, detail=f"{k} 的值不能包含换行")

    try:
        _write_env_local(dict(body.values))
    except Exception as e:
        logger.error("保存设置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="保存配置失败") from None

    logger.info("设置已保存并热重载: %d 项", len(body.values))
    return {"message": "已保存并生效", "updated": len(body.values)}
