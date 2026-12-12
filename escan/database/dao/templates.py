"""POC 模板表（poc_templates）数据访问。"""

from typing import Any

from .common import _ok


def upsert_poc_template(cursor: Any, data: dict) -> bool:
    """插入或更新 POC 模板。

    category 未显式传入时按指纹/名称自动分类；已存在的 category
    不被自动值覆盖（COALESCE 保留旧值），便于人工 UPDATE 修正。
    """
    if cursor is None:
        return False
    from ...utils.system_category import classify_template

    tags = data.get("tags")
    category = data.get("category") or classify_template(tags, data.get("name"))
    cursor.execute("""
        INSERT INTO poc_templates (template_id, name, severity, tags, category, file_path, fofa_query, api_truncated, created_at, updated_at)
        VALUES (%(template_id)s, %(name)s, %(severity)s, %(tags)s, %(category)s, %(file_path)s, %(fofa_query)s, %(api_truncated)s, NOW(), NOW())
        ON CONFLICT (template_id) DO UPDATE SET
            name = EXCLUDED.name,
            -- 扫描流程 upsert 只带 {id,name}（severity=None）：COALESCE 防止
            -- 每次扫描把登记好的 severity 抹成 NULL（2026-12-12 实测 70 模板受害）
            severity = COALESCE(EXCLUDED.severity, poc_templates.severity),
            tags = COALESCE(EXCLUDED.tags, poc_templates.tags),
            category = COALESCE(poc_templates.category, EXCLUDED.category),
            file_path = COALESCE(EXCLUDED.file_path, poc_templates.file_path),
            fofa_query = COALESCE(EXCLUDED.fofa_query, poc_templates.fofa_query),
            -- 截断标记一旦为真不可回退（低信息量的 upsert 不覆盖历史事实）
            api_truncated = poc_templates.api_truncated OR EXCLUDED.api_truncated,
            updated_at = NOW()
    """, {
        "template_id": data["id"],
        "name": data["name"],
        "severity": data.get("severity"),
        "tags": tags,
        "category": category,
        "file_path": data.get("file"),
        "fofa_query": data.get("fofa_query"),
        "api_truncated": data.get("api_truncated", False),
    })
    return _ok(cursor.rowcount)


def list_template_categories(cursor: Any) -> list[dict]:
    """系统类型分布（模板库分类筛选下拉用）：[{category, count}]，按数量降序。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT COALESCE(category, '其他系统') AS category, COUNT(*) AS count
        FROM poc_templates
        GROUP BY 1
        ORDER BY count DESC, category
    """)
    return [dict(zip(("category", "count"), row)) for row in cursor.fetchall()]


def get_poc_template_files(cursor: Any, template_ids: list[str]) -> dict[str, str | None]:
    """批量查模板登记的文件路径（勾选扫描用）；未登记的 ID 不在返回 dict 中。"""
    if cursor is None or not template_ids:
        return {}
    cursor.execute(
        "SELECT template_id, file_path FROM poc_templates WHERE template_id = ANY(%s)",
        (list(template_ids),),
    )
    return {row[0]: row[1] for row in cursor.fetchall()}


def get_poc_template(cursor: Any, template_id: str) -> dict | None:
    if cursor is None:
        return None
    cursor.execute(
        "SELECT template_id, name, severity, tags, created_at, updated_at "
        "FROM poc_templates WHERE template_id = %s",
        (template_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    return dict(zip(
        ("template_id", "name", "severity", "tags", "created_at", "updated_at"), row
    ))


# --- 模板列表/详情聚合查询（自 web/routes/templates.py 收拢，D-09）---

def list_templates(cursor: Any, limit: int, offset: int, severity: str = "",
                   search: str = "", has_icp: str = "", category: str = "") -> tuple[list[dict], int]:
    """模板列表（coverage 聚合统计 + 筛选 + 分页），返回 (items, total)。

    category: 按系统类型筛选（值来自 classify_template 自动分类，见
    utils/system_category.py，由模板 tags/名称推导）。
    """
    if cursor is None:
        return [], 0

    inner_where = []
    outer_where = []
    params: list = []

    if severity:
        inner_where.append("pt.severity = %s")
        params.append(severity)

    if search:
        inner_where.append("pt.name ILIKE %s")
        params.append(f"%{search}%")

    if category:
        inner_where.append("pt.category = %s")
        params.append(category)

    if has_icp == "1":
        outer_where.append("icp_count > 0")
    elif has_icp == "0":
        outer_where.append("icp_count = 0")

    inner_clause = "WHERE " + " AND ".join(inner_where) if inner_where else ""
    outer_clause = "WHERE " + " AND ".join(outer_where) if outer_where else ""

    cursor.execute(f"""
        WITH template_stats AS (
            SELECT pt.template_id, pt.name, pt.severity, pt.fofa_query, pt.file_path,
                   pt.category, pt.created_at, pt.updated_at,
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

    items = [dict(zip(
        ("template_id", "name", "severity", "fofa_query", "file_path", "category",
         "created_at", "updated_at",
         "asset_count", "hit_count", "domain_count", "icp_count"), row
    )) for row in cursor.fetchall()]

    cursor.execute(f"""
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
    total = cursor.fetchone()[0]

    return items, total


def get_template_detail(cursor: Any, template_id: str) -> dict | None:
    """模板详情：基础行 + 各任务扫描覆盖 + ICP 汇总。模板不存在返回 None。"""
    if cursor is None:
        return None

    cursor.execute("""
        SELECT template_id, name, severity, tags, fofa_query, file_path,
               api_truncated, created_at, updated_at
        FROM poc_templates WHERE template_id = %s
    """, (template_id,))
    t_columns = ("template_id", "name", "severity", "tags", "fofa_query",
                 "file_path", "api_truncated", "created_at", "updated_at")
    row = cursor.fetchone()
    if not row:
        return None

    template = dict(zip(t_columns, row))

    cursor.execute("""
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
    template["tasks"] = [dict(zip(c_columns, r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT COUNT(DISTINCT ir.ip_address) FILTER (WHERE ir.ip_address ~ '^\\d+\\.\\d+\\.\\d+\\.\\d+$'),
               COUNT(DISTINCT ir.icp_result_id),
               COUNT(DISTINCT ir.domain) FILTER (WHERE ir.domain IS NOT NULL),
               COUNT(DISTINCT ir.icp_result_id) FILTER (WHERE ir.icp_number IS NOT NULL OR ir.icp_api IS NOT NULL),
               COUNT(DISTINCT ir.icp_result_id) FILTER (WHERE ir.icp_api IS NOT NULL)
        FROM icp_results ir
        WHERE ir.template_id = %s
    """, (template_id,))
    row = cursor.fetchone()
    template["icp_summary"] = {
        "ips_queried": row[0] or 0,
        "ips_with_data": row[1] or 0,
        "domains_found": row[2] or 0,
        "domains_with_icp": row[3] or 0,
        "icp_api_supplement": row[4] or 0,
    } if row else {}

    return template


def list_template_urls(cursor: Any, template_id: str, task_id: str = "") -> list[dict]:
    """模板关联的资产 URL 明细（含 ICP 关联列），可选按任务过滤。"""
    if cursor is None:
        return []

    if task_id:
        cursor.execute("""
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
        cursor.execute("""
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
    return [dict(zip(columns, r)) for r in cursor.fetchall()]


def list_template_domains(cursor: Any, template_id: str, task_id: str = "") -> list[dict]:
    """模板提取到的主机/域名列表，可选按任务过滤。"""
    if cursor is None:
        return []

    if task_id:
        cursor.execute("""
            SELECT host_result_id, task_id, template_name, host, is_ip, extracted_at
            FROM host_results
            WHERE template_id = %s AND task_id = %s
            ORDER BY host
        """, (template_id, task_id))
    else:
        cursor.execute("""
            SELECT host_result_id, task_id, template_name, host, is_ip, extracted_at
            FROM host_results
            WHERE template_id = %s
            ORDER BY host
        """, (template_id,))

    columns = ("host_result_id", "task_id", "template_name", "host", "is_ip", "extracted_at")
    return [dict(zip(columns, r)) for r in cursor.fetchall()]


def list_template_icp(cursor: Any, template_id: str, task_id: str = "") -> list[dict]:
    """模板关联的 ICP 备案记录（去重），可选按任务过滤。"""
    if cursor is None:
        return []

    if task_id:
        cursor.execute("""
            SELECT DISTINCT ir.icp_result_id, ir.task_id, ir.ip_address, ir.domain,
                   ir.icp_number, ir.source,
                   ir.icp_api ->> 'company_name' AS company,
                   ir.queried_at, ir.asset_id
            FROM icp_results ir
            WHERE ir.template_id = %s AND ir.task_id = %s
            ORDER BY ir.domain
        """, (template_id, task_id))
    else:
        cursor.execute("""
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
    return [dict(zip(columns, r)) for r in cursor.fetchall()]


def list_template_vulns(cursor: Any, template_id: str, task_id: str = "") -> list[dict]:
    """模板命中的漏洞结果列表，可选按任务过滤。"""
    if cursor is None:
        return []

    if task_id:
        cursor.execute("""
            SELECT result_id, task_id, protocol, severity, matched_url, raw_line, scanned_at
            FROM scan_results
            WHERE template_id = %s AND task_id = %s
            ORDER BY scanned_at DESC
        """, (template_id, task_id))
    else:
        cursor.execute("""
            SELECT result_id, task_id, protocol, severity, matched_url, raw_line, scanned_at
            FROM scan_results
            WHERE template_id = %s
            ORDER BY scanned_at DESC
        """, (template_id,))

    columns = ("result_id", "task_id", "protocol", "severity", "matched_url", "raw_line", "scanned_at")
    return [dict(zip(columns, r)) for r in cursor.fetchall()]
