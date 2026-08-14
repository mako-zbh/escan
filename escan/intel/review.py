"""情报审阅 — Web「情报源」页的 approve/reject 落地逻辑。"""

from __future__ import annotations

import tempfile
from pathlib import Path

from ..logging_config import get_logger
from . import clean as intel_clean
from . import store as intel_store
from .models import (
    FORMAT_MD, FORMAT_NUCLEI, FORMAT_XRAY,
    STATUS_IMPORTED, STATUS_INVALID, STATUS_PENDING, STATUS_REJECTED,
    RawIntel,
)

logger = get_logger("intel.review")


def review_entry(cursor, entry_id: int, action: str) -> dict:
    """审阅单条情报条目。

    - reject: 状态置为 rejected（不删除原始缓存）
    - approve: 用缓存的原始内容重新清洗并强制入库：
        nuclei → auto_approve + AI 补全查询后入库
        md     → 走 AI 转换链路
        xray   → 暂不支持，返回错误（模板转换后续版本实现）

    Returns: {"id", "action", "status", "template_id", "message"}
    """
    if cursor is None:
        return {"id": entry_id, "action": action, "ok": False, "status": "",
                "template_id": "", "message": "数据库不可用"}

    cursor.execute(
        "SELECT source, source_id, status, raw_hash FROM intel_entries WHERE id = %s",
        (entry_id,))
    row = cursor.fetchone()
    if not row:
        return {"id": entry_id, "action": action, "ok": False, "status": "",
                "template_id": "", "message": "条目不存在"}
    source, source_id, status, raw_hash = row

    if action == "reject":
        if status == STATUS_IMPORTED:
            return {"id": entry_id, "action": action, "ok": False, "status": status,
                    "template_id": "", "message": "已入库条目不能丢弃"}
        cursor.execute(
            "UPDATE intel_entries SET status = %s, error = '人工丢弃' WHERE id = %s",
            (STATUS_REJECTED, entry_id))
        return {"id": entry_id, "action": action, "ok": True,
                "status": STATUS_REJECTED,
                "template_id": "", "message": "已丢弃"}

    if action != "approve":
        return {"id": entry_id, "action": action, "ok": False, "status": status,
                "template_id": "", "message": f"未知动作: {action}"}

    if status == STATUS_IMPORTED:
        return {"id": entry_id, "action": action, "ok": True, "status": status,
                "template_id": "", "message": "已入库，无需重复操作"}

    cached = intel_clean._find_cached_raw(source, source_id)
    if cached is None:
        return {"id": entry_id, "action": action, "ok": False, "status": status,
                "template_id": "", "message": "无缓存原始内容，无法入库（重新同步后再试）"}

    fmt, content = cached
    if fmt == FORMAT_XRAY:
        return {"id": entry_id, "action": action, "ok": False, "status": status,
                "template_id": "", "message": "xray 格式模板转换尚未支持（后续版本）"}

    # 重新清洗：换 raw_hash 强制跳过「内容未变化」短路
    item = RawIntel(source=source, source_id=source_id, format=fmt,
                    yaml=content if fmt == FORMAT_NUCLEI else "",
                    md=content if fmt == FORMAT_MD else "")
    item.compute_hash()
    item.raw_hash = "review:" + item.raw_hash

    from ..agent.dedup import DedupIndex
    from ..config import POC_DIR
    index = DedupIndex(POC_DIR)
    opts = intel_clean.CleanOptions(auto_approve=True, backfill_ai=True)

    if fmt == FORMAT_MD:
        from ..agent.converter import convert_one
        with tempfile.TemporaryDirectory(prefix="escan-review-") as tmp:
            md_path = Path(tmp) / "article.md"
            md_path.write_text(content, encoding="utf-8")
            result = convert_one(str(md_path), skip_existing=True, dedup_index=index)
        if result.get("skipped"):
            return {"id": entry_id, "action": action, "ok": True, "status": "duplicate",
                    "template_id": "", "message": f"查重跳过: {result.get('matched')}"}
        if not result.get("success"):
            return {"id": entry_id, "action": action, "ok": False, "status": STATUS_INVALID,
                    "template_id": "", "message": result.get("error") or "转换失败"}
        tid = Path(result["output"]).stem
        cursor.execute(
            "UPDATE intel_entries SET status = %s, template_id = %s,"
            " imported_at = NOW(), error = '审阅入库' WHERE id = %s",
            (STATUS_IMPORTED, tid, entry_id))
        return {"id": entry_id, "action": action, "ok": True, "status": STATUS_IMPORTED,
                "template_id": tid, "message": "MD 转换入库"}

    res = intel_clean._clean_one(item, index, opts, cursor)
    return {"id": entry_id, "action": action, "ok": res.status == STATUS_IMPORTED,
            "status": res.status,
            "template_id": res.template_id,
            "message": f"{res.reason}（查询: {res.query or '无'}）"}
