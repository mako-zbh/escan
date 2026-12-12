"""模板库（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from ...database.connection import get_cursor
from ...database.dao import (
    get_template_detail,
    list_template_domains,
    list_template_icp,
    list_template_urls,
    list_template_vulns,
)
from ...database.dao import (
    list_template_categories as dao_list_template_categories,
)
from ...database.dao import (
    list_templates as dao_list_templates,
)
from ..models import (
    TemplateDetailResponse,
    TemplateListResponse,
)
from ._common import (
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
    category: str = Query(default="", description="系统类型筛选（tags 自动分类）"),
):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        items, total = dao_list_templates(cur, limit, offset, severity, search, has_icp, category)
        return {"items": _serialize(items), "total": total, "limit": limit, "offset": offset}


@router.get("/templates/categories", tags=["Templates"])
def template_categories():
    """系统类型分布（分类筛选下拉数据源；值由模板 tags/名称自动分类而来）。"""
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")
        return _serialize(dao_list_template_categories(cur))


@router.post("/templates/sync", tags=["Templates"])
def sync_templates_endpoint(poc_dir: str = Query(default=""), force: bool = Query(default=False)):
    """把 nuclei-poc 目录的模板登记进 DB（仅登记不扫描）；新传模板后页面立即可见。

    force=True 时跳过指纹查重（同指纹不同漏洞的误杀放行，被拦清单见返回值
    duplicate_files）。
    """
    from ...pipeline.template_sync import sync_templates

    try:
        return sync_templates(poc_dir or None, force=force)
    except FileNotFoundError as err:
        raise HTTPException(status_code=404, detail=str(err)) from err
    except RuntimeError as err:
        raise HTTPException(status_code=503, detail=str(err)) from err


@router.get("/templates/{template_id}", response_model=TemplateDetailResponse, tags=["Templates"])
def template_detail(template_id: str):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        template = get_template_detail(cur, template_id)
        if template is None:
            raise HTTPException(status_code=404, detail="template not found")

        return _serialize(template)


@router.get("/templates/{template_id}/urls", tags=["Templates"])
def template_urls(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        return _serialize(list_template_urls(cur, template_id, task_id))


@router.get("/templates/{template_id}/domains", tags=["Templates"])
def template_domains(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        return _serialize(list_template_domains(cur, template_id, task_id))


@router.get("/templates/{template_id}/icp", tags=["Templates"])
def template_icp(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        return _serialize(list_template_icp(cur, template_id, task_id))


@router.get("/templates/{template_id}/vulns", tags=["Templates"])
def template_vulns(template_id: str, task_id: str = Query(default="")):
    with get_cursor() as cur:
        if cur is None:
            raise HTTPException(status_code=503, detail="database not available")

        return _serialize(list_template_vulns(cur, template_id, task_id))
