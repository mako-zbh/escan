"""扫描结果（scan_results）与主机提取（host_results）数据访问。"""

import uuid
from typing import Any


def insert_scan_results(cursor: Any, task_id: str, template_id: str,
                         lines: list[str]) -> int:
    """批量插入 nuclei 扫描结果。每行格式: [template] [proto] [severity] URL"""
    if cursor is None or not lines:
        return 0

    from psycopg2.extras import execute_values

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        # 解析: [template-name] [protocol] [severity] url
        parts = line.split(" ", 3)
        protocol = parts[1].strip("[]") if len(parts) > 1 else None
        severity = parts[2].strip("[]") if len(parts) > 2 else None
        matched_url = parts[3] if len(parts) > 3 else (parts[0] if len(parts) == 1 else line)
        rows.append((
            str(uuid.uuid4()), task_id, template_id,
            protocol, severity, matched_url, line,
        ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO scan_results
            (result_id, task_id, template_id, protocol, severity, matched_url, raw_line)
        VALUES %s
        ON CONFLICT (task_id, template_id, matched_url) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


def get_scan_results_by_task(cursor: Any, task_id: str) -> list[dict]:
    if cursor is None:
        return []
    cursor.execute("""
        SELECT r.result_id, r.template_id, r.protocol, r.severity, r.matched_url, r.raw_line, r.scanned_at
        FROM scan_results r WHERE r.task_id = %s ORDER BY r.scanned_at
    """, (task_id,))
    return [dict(zip(
        ("result_id", "template_id", "protocol", "severity", "matched_url", "raw_line", "scanned_at"), row
    )) for row in cursor.fetchall()]


def insert_host_results(cursor: Any, task_id: str, template_name: str,
                        hosts: list[str], template_id: str | None = None) -> int:
    """批量插入 host 提取结果，按 (task_id, template_name, host) 去重。"""
    if cursor is None or not hosts:
        return 0
    from psycopg2.extras import execute_values

    tid = template_id or template_name
    rows = [
        (str(uuid.uuid4()), task_id, template_name, h, tid, False)
        for h in hosts
    ]
    execute_values(cursor, """
        INSERT INTO host_results
            (host_result_id, task_id, template_name, host, template_id, is_ip)
        VALUES %s
        ON CONFLICT (task_id, template_name, host) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


# --- 漏洞查询（自 web/routes/_common.py 收拢，D-09）---

# 从 matched_url 提取 host 的 SQL 表达式（漏洞列表/导出共用）
_VULN_HOST_EXPR = "(regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]"

# ICP 关联的 EXISTS 子查询（列表/导出共用，避免复制粘贴漂移）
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

# 主查询的 ICP 关联 LATERAL 子查询（漏洞列表/导出的 SELECT 列表共用）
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

# 漏洞列表/导出的 SELECT 列（列名与行值按序配对）
_VULN_ROW_COLUMNS = ("vuln_name", "severity", "asset", "scanned_at",
                     "icp_domain", "icp_number", "icp_company")


def _build_vuln_where(severity: str, search: str, has_icp: str) -> tuple[str, list]:
    """构建漏洞列表的 WHERE 子句及参数（列表/导出共用）。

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


def list_vulnerabilities(cursor: Any, limit: int, offset: int, severity: str = "",
                         search: str = "", has_icp: str = "") -> tuple[list[dict], int]:
    """漏洞列表（筛选 + 分页），返回 (items, total)。"""
    if cursor is None:
        return [], 0
    where_clause, params = _build_vuln_where(severity, search, has_icp)

    cursor.execute(f"""
        SELECT COUNT(*)
        FROM scan_results sr
        JOIN poc_templates pt ON pt.template_id = sr.template_id
        {where_clause}
    """, params)
    total = cursor.fetchone()[0]

    cursor.execute(f"""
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

    items = [dict(zip(_VULN_ROW_COLUMNS, row)) for row in cursor.fetchall()]
    return items, total


def export_vulnerabilities(cursor: Any, severity: str = "", search: str = "",
                           has_icp: str = "", limit: int = 0) -> list[dict]:
    """漏洞全量导出行（CSV 导出用，筛选条件同列表）。

    limit > 0 时按 scanned_at 倒序截断前 N 行（EXPORT_MAX_ROWS 内存上限）。
    """
    if cursor is None:
        return []
    where_clause, params = _build_vuln_where(severity, search, has_icp)

    limit_clause = "LIMIT %s" if limit and limit > 0 else ""
    cursor.execute(f"""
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
        {limit_clause}
    """, params + [limit] if limit_clause else params)

    return [dict(zip(_VULN_ROW_COLUMNS, row)) for row in cursor.fetchall()]
