"""漏洞情报归一化模型与状态常量。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field


# intel_entries.status 取值
STATUS_PENDING = "pending"        # 待审阅（缺查询/低置信/需人工确认）
STATUS_IMPORTED = "imported"      # 已入库（nuclei-poc + store + poc_templates）
STATUS_DUPLICATE = "duplicate"    # 查重命中，跳过
STATUS_INVALID = "invalid"        # 格式异常 / nuclei 校验失败
STATUS_REJECTED = "rejected"      # 人工丢弃

# 来源条目格式：决定清洗管道走哪条分支
FORMAT_NUCLEI = "nuclei"  # 已是 nuclei YAML
FORMAT_MD = "md"          # MD 漏洞文章（复用 agent 转换链路）
FORMAT_XRAY = "xray"      # xray poc 格式（P2：AI 转换/仅指纹情报）

# 可入库的终止状态
TERMINAL_STATUSES = {STATUS_IMPORTED, STATUS_DUPLICATE, STATUS_INVALID, STATUS_REJECTED}


@dataclass
class RawIntel:
    """来源适配器产出的原始条目（未清洗，字段可为空）。"""

    source: str
    source_id: str
    format: str = FORMAT_NUCLEI
    raw_hash: str = ""
    title: str = ""
    description: str = ""
    product: str = ""
    severity: str = ""
    cve: str = ""
    fingerprint: str = ""
    query: str = ""
    yaml: str = ""
    md: str = ""
    tags: list = field(default_factory=list)
    references: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)

    def compute_hash(self) -> str:
        """原始内容指纹：增量/幂等的唯一依据。"""
        payload = self.yaml or self.md or f"{self.query}|{self.title}|{self.source_id}"
        self.raw_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        return self.raw_hash

    def to_dict(self) -> dict:
        d = {
            "source": self.source, "source_id": self.source_id,
            "format": self.format, "raw_hash": self.raw_hash,
            "title": self.title, "description": self.description,
            "product": self.product, "severity": self.severity,
            "cve": self.cve, "fingerprint": self.fingerprint,
            "query": self.query, "tags": self.tags,
            "references": self.references, "meta": self.meta,
        }
        if self.yaml:
            d["yaml"] = self.yaml
        if self.md:
            d["md"] = self.md
        return d


@dataclass
class CleanResult:
    """单条清洗结果（供 CLI 汇总与 Web 审阅）。"""

    source: str = ""
    source_id: str = ""
    status: str = STATUS_PENDING
    title: str = ""
    template_id: str = ""
    fingerprint: str = ""
    query: str = ""
    category: str = ""
    severity: str = ""
    cve: str = ""
    reason: str = ""
