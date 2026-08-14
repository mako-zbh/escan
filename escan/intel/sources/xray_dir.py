"""本地 xray poc 目录来源适配器（如 PeiQi-WIKI 等 xray 格式镜像的本地 clone）。

xray 格式无法直接入库为 nuclei 模板（P2 只提取指纹/查询记入待审队列，
后续可人工或 AI 转换成 nuclei 后再导入）。目录默认 <ROOT>/intel-xray，
可用 INTEL_XRAY_DIR 覆盖。
"""

from __future__ import annotations

import threading
from pathlib import Path

import yaml

from ...config import ROOT_DIR, get
from ..models import FORMAT_XRAY, RawIntel
from .base import SourceAdapter, register


def _parse_xray(source: str, source_id: str, content: str) -> RawIntel:
    item = RawIntel(source=source, source_id=source_id, format=FORMAT_XRAY,
                    yaml=content)
    try:
        doc = yaml.safe_load(content)
    except Exception as e:
        item.meta["parse_error"] = str(e)
        return item
    if not isinstance(doc, dict):
        item.meta["parse_error"] = "YAML 根节点不是 map"
        return item
    name = str(doc.get("name") or source_id)
    item.title = name.replace("poc-yaml-", "")
    detail = doc.get("detail") or {}
    if isinstance(detail, dict):
        fp = detail.get("fingerprint")
        if fp:
            item.query = str(fp).strip()
        links = detail.get("links") or []
        if isinstance(links, list):
            item.references = [str(l) for l in links]
    return item


class XrayDirSource(SourceAdapter):
    name = "xray-dir"

    def __init__(self):
        self._dir = Path(get("INTEL_XRAY_DIR", str(ROOT_DIR / "intel-xray")))

    def fetch(self, since=None, limit=None, stop_event=None):
        items: list[RawIntel] = []
        if not self._dir.is_dir():
            return items, None
        files = sorted(self._dir.rglob("*.yaml"), key=lambda p: p.stat().st_mtime)
        for f in files:
            if stop_event is not None and stop_event.is_set():
                break
            if limit is not None and len(items) >= limit:
                break
            try:
                content = f.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            items.append(_parse_xray(
                self.name, f.relative_to(self._dir).as_posix(), content))
        return items, None


register("xray-dir", XrayDirSource)
