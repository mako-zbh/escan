"""漏洞总览（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from ...database.connection import get_cursor
from ..models import (
    VulnerabilityListResponse,
)
from ._common import (
    _VULN_ICP_LATERAL,
    _build_vuln_where,
    _rows_to_dicts,
    _serialize,
)

router = APIRouter()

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


