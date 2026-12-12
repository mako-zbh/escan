"""step 共享助手 — 模板筛选与资产记录构造（自 orchestrator.py 迁出）。"""

from __future__ import annotations

from typing import Any

from ...logging_config import get_logger

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


def _match_template_by_filter(yaml_path: str, keywords: list[str]) -> bool:
    """检查模板是否匹配 filter 关键词。

    两层匹配：
    1. 优先查 fofa_queries.yaml：模板的 FOFA 查询含关键词 → 命中
    2. 回退到 YAML 字段：模板 id/name/tags 含关键词 → 命中

    keywords 中任意一个命中即返回 True。空列表 → 全部模板通过。
    """
    if not keywords:
        return True

    kw_lower = [k.lower() for k in keywords]

    # Layer 1: 从 FOFA store 匹配
    from ...utils.fofa_store import get_fofa_by_template_id
    from ...utils.network import extract_yaml_id

    tid = extract_yaml_id(yaml_path)
    if tid:
        fofa_query = get_fofa_by_template_id(tid)
        if fofa_query:
            fofa_lower = fofa_query.lower()
            if any(kw in fofa_lower for kw in kw_lower):
                return True

    # Layer 2: 回退到 YAML 字段 (id / name / tags)
    try:
        text = open(yaml_path, encoding="utf-8").read()
    except Exception:
        return True  # 读文件失败，不阻塞

    import re
    for m in re.finditer(r"^(?:id|\s*name|\s*tags)\s*:\s*(.+)", text, re.MULTILINE):
        val = m.group(1).strip().strip('"\'')
        if any(kw in val.lower() for kw in kw_lower):
            return True

    return False


def _asset_record(asset: Any, engine: str, query_used: str) -> dict:
    """构造单条资产记录。

    asset: FofaAsset 对象（fofa/hunter 统一返回）或 URL 字符串（向后兼容）。
    """
    from ..fofa import FofaAsset, _normalize_dedup_key

    if isinstance(asset, FofaAsset):
        host = asset.ip or asset.host
        return {
            "url": asset.url, "host": host, "port": asset.port,
            "scheme": asset.scheme, "query_used": query_used,
            "title": asset.title,
            "components": asset.components,
            "_dedup_key": asset.dedup_key,
        }

    # 向后兼容：纯 URL 字符串
    url = asset
    scheme = "http"
    if "://" in url:
        scheme = url.split("://")[0]
        host_part = url.split("://")[1].split("/")[0]
    else:
        host_part = url.split("/")[0]
    if ":" in host_part:
        host, port_str = host_part.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            port = 443 if scheme == "https" else 80
    else:
        host = host_part
        port = 443 if scheme == "https" else 80
    return {
        "url": url, "host": host, "port": port,
        "scheme": scheme, "query_used": query_used,
        "_dedup_key": _normalize_dedup_key(scheme, host, port),
    }
