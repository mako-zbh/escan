"""资产库（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from ...database.connection import get_cursor
from ._common import (
    _serialize,
    logger,
)

router = APIRouter()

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
    from ...database.dao import list_asset_library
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
    from ...database.dao import get_asset_library_stats
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return _serialize(get_asset_library_stats(cur))


@router.get("/assets/host-ports", tags=["Assets"])
def asset_host_ports(host: str = Query(default="")):
    """同主机全部端口资产（端口概览展开）。"""
    if not host.strip():
        raise HTTPException(status_code=400, detail="host 不能为空")
    from ...database.dao import list_asset_host_ports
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
    from ...database.dao import list_asset_library
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        items, _ = list_asset_library(
            cur, 10000, 0, category=category, icp_province=icp_province,
            has_icp=has_icp, vuln_only=vuln_only, q=q,
        )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["主机", "端口", "协议", "标题", "实体类型", "实体", "入口数",
                     "成员主机", "系统类型", "指纹", "组件", "来源引擎",
                     "备案号", "备案主体", "省份", "单位性质",
                     "模板数", "URL数", "漏洞数", "最高危", "首次发现", "最近发现"])
    for row in items:
        writer.writerow([
            row.get("host"), row.get("port"), row.get("scheme"), row.get("title"),
            row.get("entity_type"), row.get("entity"), row.get("member_count"),
            " ".join(str(h) for h in (row.get("member_hosts") or [])),
            row.get("category"), ", ".join(row.get("fingerprints") or []),
            ", ".join(row.get("components") or []),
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

    from ...database.dao import refresh_asset_library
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
    from ...database.dao import get_asset_library_detail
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


