"""六步清洗管道：归一化 → 指纹 → 查询解析 → 分类 → 查重 → 校验/入库。

支持两种条目格式：
- FORMAT_NUCLEI：已是 nuclei YAML，走本地六步（nuclei 校验、查重、落库）。
- FORMAT_MD：MD 漏洞文章，复用 agent 转换链路（OCR → DeepSeek → YAML），
  dry-run 时只做查重预检、不调用 AI。

入库策略（默认）：解析出可用 FOFA 查询（来源自带 / store 命中）即自动入库；
无查询 → pending（除非 clean_opts.auto_approve）。--dry-run 全程不写文件、
不写 DB（除临时校验文件），只返回计划结果。
"""

from __future__ import annotations

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..logging_config import get_logger
from . import store as intel_store
from .models import (
    FORMAT_MD,
    FORMAT_NUCLEI,
    FORMAT_XRAY,
    STATUS_DUPLICATE,
    STATUS_IMPORTED,
    STATUS_INVALID,
    STATUS_PENDING,
    CleanResult,
    RawIntel,
)

logger = get_logger("intel.clean")


@dataclass
class CleanOptions:
    auto_approve: bool = False   # 无查询也入库（模板将无 FOFA 查询，慎用）
    dry_run: bool = False
    backfill_ai: bool = False    # P2：AI 兜底生成查询


def _normalize_query(q: str) -> str:
    """复用项目内 FOFA 查询清洗（去 HTML/转义等历史脏数据）。"""
    from ..utils.network import _normalize_fofa_query
    if not q:
        return ""
    return _normalize_fofa_query(q) or ""


def _extract_fingerprint(yaml_content: str, fallback: str) -> str:
    from ..agent.converter import _extract_fingerprint_from_yaml
    try:
        return _extract_fingerprint_from_yaml(yaml_content, fallback) or fallback
    except Exception:
        return fallback


def _parse_nuclei_yaml(content: str) -> tuple[dict | None, str]:
    """解析 nuclei YAML，返回 (doc, error)。"""
    try:
        doc = yaml.safe_load(content)
    except Exception as e:
        return None, f"YAML 解析失败: {e}"
    if not isinstance(doc, dict):
        return None, "YAML 根节点不是 map"
    if not doc.get("id"):
        return None, "缺少 id 字段"
    return doc, ""


def _first_request(doc: dict) -> tuple[str, str]:
    """提取首个请求的 (method, path)，供查重与校验。"""
    reqs = doc.get("requests")
    if isinstance(reqs, list) and reqs:
        req = reqs[0]
        if isinstance(req, dict):
            method = str(req.get("method") or "GET").upper()
            path = req.get("path")
            if isinstance(path, list) and path:
                return method, str(path[0])
            if isinstance(path, str):
                return method, path
    return "GET", ""


def _pseudo_md(title: str, query: str, cve: str, method: str, path: str) -> str:
    """把模板特征拼成伪 MD，复用现有 check_dedup 的 L1-L5 逻辑。"""
    parts = [f"# {title}", ""]
    if cve:
        parts.append(f"CVE 编号: {cve}")
    if query:
        parts += ["", "## Fofa", query]
    if path:
        parts += ["", "## 漏洞POC", f"| {method} {path}"]
    return "\n".join(parts)


def _check_dedup(index, title: str, query: str, cve: str,
                 method: str, path: str, template_id: str) -> dict:
    from ..agent.dedup import check_dedup

    # L0：模板 id 已存在 → 直接重复
    if template_id and index.by_id.get(template_id):
        return {"level": 1, "level_name": "L0-ID",
                "matched_id": template_id, "matched_file": index.by_id[template_id]["file"],
                "reason": f"模板 id 已存在: {template_id}"}
    md = _pseudo_md(title, query, cve, method, path)
    result = check_dedup(md, index)
    return result


def _skip_level(match: dict) -> bool:
    """L1/L2/L3/L5 跳过；L0 也跳过；L4 仅警告。"""
    return match.get("level") in (1, 2, 3, 5)


def _index_import(index, template_id: str, name: str, cve: str,
                  query: str, method: str, path: str, file: str) -> None:
    """入库后同步更新查重索引，保证同批次后续条目也能命中去重。"""
    from ..agent.dedup import _hash
    entry = {"file": file, "name": name}
    index.by_id.setdefault(template_id, entry)
    if cve:
        index.by_cve.setdefault(cve, []).append(template_id)
    if query:
        index.by_fofa.setdefault(_hash(query), []).append(template_id)
    if path:
        index.by_path.setdefault(f"{method}:{path}", []).append(template_id)


# --- 主入口 ---

def clean_batch(items: list[RawIntel], index, opts: CleanOptions,
                cursor=None) -> list[CleanResult]:
    """批量清洗。cursor 为 None 时内部开连接（Web 审阅场景）。"""
    own_conn = cursor is None
    results: list[CleanResult] = []
    for item in items:
        if own_conn:
            from ..database.connection import get_cursor
            with get_cursor() as cur:
                results.append(_clean_one(item, index, opts, cur))
        else:
            results.append(_clean_one(item, index, opts, cursor))
    return results


def _clean_one(item: RawIntel, index, opts: CleanOptions, cur) -> CleanResult:
    item.compute_hash()
    res = CleanResult(source=item.source, source_id=item.source_id,
                      title=item.title, severity=item.severity, cve=item.cve)

    # 幂等：同 hash 已处理过 → 直接返回既有状态
    existing = intel_store.get_intel_entry(cur, item.source, item.source_id)
    if existing and existing.get("raw_hash") == item.raw_hash:
        if existing.get("status") in (STATUS_IMPORTED, STATUS_DUPLICATE,
                                      STATUS_INVALID, STATUS_PENDING):
            res.status = existing["status"]
            res.template_id = existing.get("template_id") or ""
            res.reason = "内容未变化，沿用上次结果"
            return res

    if item.format == FORMAT_MD:
        return _clean_md(item, index, opts, cur)
    if item.format == FORMAT_XRAY:
        return _clean_xray(item, opts, cur)

    return _clean_nuclei(item, index, opts, cur, res)


def _clean_xray(item: RawIntel, opts: CleanOptions, cur) -> CleanResult:
    """xray 格式：只提取指纹/查询记入待审队列（模板转换需人工/AI 后续处理）。"""
    res = CleanResult(source=item.source, source_id=item.source_id,
                      title=item.title, severity=item.severity, cve=item.cve)
    if "parse_error" in item.meta:
        res.status = STATUS_INVALID
        res.reason = str(item.meta["parse_error"])
        _record(cur, opts, item, res)
        return res
    # 指纹：从文件名/标题推导
    from ..utils.fofa_store import derive_fingerprint_from_id
    slug = re.sub(r"[^a-z0-9-]+", "-", (item.title or item.source_id).lower()).strip("-")
    res.fingerprint = derive_fingerprint_from_id(slug) or slug
    # 查询：适配器已提取 > 自行从 detail.fingerprint 提取
    query = _normalize_query(item.query)
    if not query:
        try:
            doc = yaml.safe_load(item.yaml or "")
            detail = (doc or {}).get("detail") or {}
            if isinstance(detail, dict) and detail.get("fingerprint"):
                query = _normalize_query(str(detail["fingerprint"]))
        except Exception:
            query = ""
    res.query = query
    res.status = STATUS_PENDING
    res.reason = "xray 格式：已提取指纹/查询，待转换为 nuclei 模板"
    _record(cur, opts, item, res)
    return res


def _cache_raw(item: RawIntel) -> str:
    """待审条目原始内容落盘，供审阅 approve 时重新清洗。返回缓存路径或空串。"""
    from ..config import ROOT_DIR
    from ..config import get as _cfg_get
    cache = Path(_cfg_get("INTEL_CACHE_DIR", str(ROOT_DIR / ".intel-cache"))) / "pending"
    cache.mkdir(parents=True, exist_ok=True)
    ext = ".md" if item.format == FORMAT_MD else ".yaml"
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", item.source_id)[:80]
    p = cache / f"{item.source}__{safe}__{item.raw_hash}{ext}"
    p.write_text(item.md or item.yaml or "", encoding="utf-8")
    return str(p)


def _find_cached_raw(source: str, source_id: str) -> tuple[str, str] | None:
    """按 (source, source_id) 找最近一次缓存的原始内容，返回 (format, content)。"""
    from ..config import ROOT_DIR
    from ..config import get as _cfg_get
    cache = Path(_cfg_get("INTEL_CACHE_DIR", str(ROOT_DIR / ".intel-cache"))) / "pending"
    if not cache.is_dir():
        return None
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "_", source_id)[:80]
    matches = sorted(cache.glob(f"{source}__{safe}__*"), key=lambda p: p.stat().st_mtime)
    if not matches:
        return None
    p = matches[-1]
    fmt = FORMAT_MD if p.suffix == ".md" else FORMAT_NUCLEI
    return fmt, p.read_text(encoding="utf-8")


def _record(cur, opts: CleanOptions, item: RawIntel, res: CleanResult) -> None:
    """记账（intel_entries upsert）；dry-run 完全不写 DB。"""
    if opts.dry_run:
        return
    if res.status == STATUS_PENDING:
        _cache_raw(item)
    intel_store.upsert_intel_entry(
        cur, item, res.status, title=res.title, cve=res.cve,
        fingerprint=res.fingerprint, query=res.query, category=res.category,
        severity=res.severity, template_id=(
            res.template_id if res.status == STATUS_IMPORTED else ""),
        error=res.reason if res.status != STATUS_IMPORTED else "")


def _clean_md(item: RawIntel, index, opts: CleanOptions, cur) -> CleanResult:
    res = CleanResult(source=item.source, source_id=item.source_id,
                      title=item.title, severity=item.severity, cve=item.cve)
    from ..agent.dedup import check_dedup, should_skip

    match = check_dedup(item.md or "", index)
    if should_skip(match):
        res.status = STATUS_DUPLICATE
        res.reason = f"{match['level_name']}: {match['reason']}"
        _record(cur, opts, item, res)
        return res

    if opts.dry_run:
        res.status = STATUS_PENDING
        res.reason = "dry-run：查重通过，待 AI 转换"
        return res

    # 走现有 agent 转换链路（convert_one 内含查重/校验/落库/FOFA store 写入）
    from ..agent.converter import convert_one
    with tempfile.TemporaryDirectory(prefix="escan-intel-") as tmp:
        md_path = Path(tmp) / "article.md"
        md_path.write_text(item.md or "", encoding="utf-8")
        result = convert_one(str(md_path), skip_existing=True, dedup_index=index)
    if result.get("skipped"):
        res.status = STATUS_DUPLICATE
        res.reason = f"查重跳过: {result.get('matched')} ({result.get('level')})"
        _record(cur, opts, item, res)
        return res
    if not result.get("success"):
        res.status = STATUS_INVALID
        res.reason = result.get("error") or "转换失败"
        _record(cur, opts, item, res)
        return res

    out = Path(result["output"])
    res.status = STATUS_IMPORTED
    res.template_id = out.stem
    res.reason = "MD 转换入库"
    # 从产物补齐指纹/查询/分类信息
    content = out.read_text(encoding="utf-8")
    doc, err = _parse_nuclei_yaml(content)
    if doc is None:
        res.reason += f"（产物解析失败: {err}）"
    else:
        res.fingerprint = _extract_fingerprint(content, out.stem)
        res.query = _resolve_query(res.template_id, res.fingerprint)
        # MD 无 FOFA 章节时 AI 兜底补查询（backfill-ai 开启时）
        if not res.query and opts.backfill_ai:
            res.query = _ai_backfill_query(item, res.title, res.fingerprint)
            if res.query:
                intel_store.save_fofa_entry(res.template_id, res.fingerprint, res.query)
                res.reason = "MD 转换入库（AI 补全查询）"
        from ..utils.system_category import classify_template
        res.category = classify_template(res.fingerprint, str(doc.get("info", {}).get("name") or ""))
        _upsert_poc_template(cur, doc, res, out)
    _record(cur, opts, item, res)
    return res


def _resolve_query(template_id: str, fingerprint: str) -> str:
    """查询解析：模板 id → 指纹 → store。返回空串表示无。"""
    from ..utils.fofa_store import get_fofa_by_fingerprint, get_fofa_by_template_id
    q = get_fofa_by_template_id(template_id) if template_id else None
    if q:
        return _normalize_query(q)
    if fingerprint:
        q = get_fofa_by_fingerprint(fingerprint)
        if q:
            return _normalize_query(q)
    return ""


def _clean_nuclei(item: RawIntel, index, opts: CleanOptions, cur,
                  res: CleanResult) -> CleanResult:
    doc, err = _parse_nuclei_yaml(item.yaml or "")
    if doc is None:
        res.status = STATUS_INVALID
        res.reason = err
        _record(cur, opts, item, res)
        return res

    template_id = str(doc["id"])
    # 外部来源 id 可能是路径逃逸（../ 等），入库前清洗并回写 id 字段
    from ..agent.converter import sanitize_template_id
    safe_id = sanitize_template_id(template_id)
    if safe_id != template_id:
        item.yaml = re.sub(r"^id:\s*.+$", f"id: {safe_id}",
                           item.yaml or "", count=1, flags=re.MULTILINE)
        template_id = safe_id
    info = doc.get("info") or {}
    name = str(info.get("name") or item.title or template_id)
    severity = str(info.get("severity") or item.severity or "").lower()
    res.title = name
    res.severity = severity
    res.template_id = template_id

    # ② 指纹：tags 首项指纹化，否则从 id 推导
    fingerprint = item.fingerprint or _extract_fingerprint(item.yaml or "", template_id)
    res.fingerprint = fingerprint

    # ③ 查询解析：来源自带 → store → （P2: AI 兜底）
    query = _normalize_query(item.query) or _resolve_query(template_id, fingerprint)
    if not query and opts.backfill_ai:
        query = _ai_backfill_query(item, name, fingerprint)
    res.query = query

    # ④ 分类
    from ..utils.system_category import classify_template
    res.category = classify_template(fingerprint, name)

    # ⑤ 查重（L0 id + L1-L5）
    method, path = _first_request(doc)
    match = _check_dedup(index, name, query, res.cve, method, path, template_id)
    if _skip_level(match):
        res.status = STATUS_DUPLICATE
        res.reason = f"{match['level_name']}: {match['reason']}"
        _record(cur, opts, item, res)
        return res

    # ⑥ nuclei 校验（dry-run 同样校验，只写临时文件）
    with tempfile.TemporaryDirectory(prefix="escan-validate-") as tmp:
        tmp_yaml = Path(tmp) / f"{template_id}.yaml"
        tmp_yaml.write_text(item.yaml or "", encoding="utf-8")
        from ..agent.validator import validate_yaml
        ok, verr = validate_yaml(str(tmp_yaml))
    if not ok:
        res.status = STATUS_INVALID
        res.reason = f"nuclei 校验失败: {verr[:200]}"
        _record(cur, opts, item, res)
        return res

    # 入库策略：有查询自动入库；无查询进 pending（除非 --auto-approve）
    if query or opts.auto_approve:
        res.status = STATUS_IMPORTED
        res.reason = "自动入库" if query else "auto-approve 入库（无查询）"
        if not opts.dry_run:
            target = intel_store.save_template_file(template_id, item.yaml or "")
            intel_store.save_fofa_entry(template_id, fingerprint, query)
            _upsert_poc_template(cur, doc, res, None)
            _index_import(index, template_id, name, res.cve, query,
                          method, path, str(target))
    else:
        res.status = STATUS_PENDING
        res.reason = "无可用 FOFA 查询，待审阅/AI 补全"

    _record(cur, opts, item, res)
    return res


def _upsert_poc_template(cur, doc: dict, res: CleanResult, out: Path | None) -> None:
    """同步 poc_templates（幂等 upsert，保留人工修正的 category）。"""
    if cur is None:
        return
    from ..database.dao import upsert_poc_template
    info = doc.get("info") or {}
    tags = info.get("tags")
    tags_val = ",".join(str(t) for t in tags) if isinstance(tags, list) else (tags or "")
    upsert_poc_template(cur, {
        "id": str(doc["id"]),
        "name": str(info.get("name") or res.title),
        "severity": res.severity or None,
        "tags": tags_val,
        "category": res.category,
        "file": str(out) if out else None,
        "fofa_query": res.query or None,
        "api_truncated": False,
    })


def _ai_backfill_query(item: RawIntel, name: str, fingerprint: str) -> str:
    """P2：DeepSeek 兜底生成 FOFA 查询（未实现时返回空串）。"""
    try:
        from .ai_backfill import generate_query
        return generate_query(item, name, fingerprint)
    except Exception:
        return ""
