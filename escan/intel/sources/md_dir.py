"""本地 MD 归档目录来源适配器。

把公众号/先知等漏洞文章的 MD 归档放进一个目录（默认 <ROOT>/intel-md，
可用 INTEL_MD_DIR 覆盖），同步时自动发现新增文章，清洗管道复用现有
agent 转换链路（OCR → DeepSeek → YAML → 查重 → 入库）。

增量由 intel_entries(source='md-dir', source_id=相对路径, raw_hash) 承担：
同路径同内容跳过，内容变化重新处理。目录扫描 O(n)，本地量级可接受。
"""

from __future__ import annotations

import threading
from pathlib import Path

from ...config import ROOT_DIR, get
from ..models import FORMAT_MD, RawIntel
from .base import SourceAdapter, register


class MdDirSource(SourceAdapter):
    name = "md-dir"

    def __init__(self):
        self._dir = Path(get("INTEL_MD_DIR", str(ROOT_DIR / "intel-md")))

    def fetch(self, since=None, limit=None, stop_event=None):
        items: list[RawIntel] = []
        if not self._dir.is_dir():
            return items, None
        files = sorted(self._dir.rglob("*.md"), key=lambda p: p.stat().st_mtime)
        for f in files:
            if stop_event is not None and stop_event.is_set():
                break
            if limit is not None and len(items) >= limit:
                break
            try:
                content = f.read_text(encoding="utf-8")
            except Exception:
                continue
            item = RawIntel(
                source=self.name,
                source_id=f.relative_to(self._dir).as_posix(),
                format=FORMAT_MD,
                md=content,
            )
            # 标题作为待审展示用
            for line in content.splitlines():
                if line.startswith("# "):
                    item.title = line[2:].strip()
                    break
            item.compute_hash()
            items.append(item)
        return items, None


register("md-dir", MdDirSource)
