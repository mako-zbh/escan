"""模板库（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ...database.connection import get_cursor
from ..models import (
    TemplateDetailResponse,
    TemplateListResponse,
)
from ._common import (
    _rows_to_dicts,
    _serialize,
)

router = APIRouter()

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


