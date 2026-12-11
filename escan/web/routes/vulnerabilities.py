"""漏洞总览（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from ... import config
from ...database.connection import get_cursor
from ...database.dao import export_vulnerabilities
from ...database.dao import (
    list_vulnerabilities as dao_list_vulnerabilities,
)
from ..models import (
    VulnerabilityListResponse,
)
from ._common import (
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

        items, total = dao_list_vulnerabilities(cur, limit, offset, severity, search, has_icp)
        return {"items": _serialize(items), "total": total, "limit": limit, "offset": offset}


@router.get("/vulnerabilities/export", tags=["Vulnerabilities"])
def vulnerabilities_export(
    severity: str = Query(default=""),
    search: str = Query(default=""),
    has_icp: str = Query(default=""),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        max_rows = config.getint("EXPORT_MAX_ROWS", "50000")  # 运行时读取，热重载生效
        rows = export_vulnerabilities(cur, severity, search, has_icp, limit=max_rows)

    # 截断时在首行加注释提示（D5：上限消除内存风险，不做流式改造）
    truncated = max_rows > 0 and len(rows) >= max_rows
    output = io.StringIO()
    if truncated:
        output.write(
            f"# 注意：结果超过导出上限 {max_rows} 行，仅导出最新 {max_rows} 行；"
            f"请缩小筛选范围（严重度/关键词/备案）获取完整数据\n"
        )
    writer = csv.writer(output)
    writer.writerow(["漏洞名称", "严重度", "资产URL", "域名", "ICP备案号", "备案主体", "扫描时间", "命中次数"])
    for row in rows:
        writer.writerow([
            row.get("vuln_name", ""),
            row.get("severity", ""),
            row.get("asset", ""),
            row.get("icp_domain", ""),
            row.get("icp_number", ""),
            row.get("icp_company", ""),
            row.get("scanned_at", ""),
            row.get("hit_count", ""),
        ])

    csv_content = output.getvalue()
    output.close()

    return Response(
        content=csv_content,
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=vulnerabilities.csv"},
    )
