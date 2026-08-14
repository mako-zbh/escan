"""AI 兜底：DeepSeek 生成/补全 FOFA 查询。

两个用途：
1. backfill-fofa：为 nuclei-poc 中无 store 查询的模板批量生成查询；
2. 清洗管道 opts.backfill_ai=True 时兜底（默认关闭，人工 dry-run 抽查后开启）。

生成结果只回写 fofa_queries.yaml（不动模板文件）；查询仍会过
_normalize_fofa_query 清洗，且 dry-run 模式可先人工抽查质量。
"""

from __future__ import annotations

import re
import threading

from ..config import POC_DIR
from ..logging_config import get_logger

logger = get_logger("intel.ai_backfill")

# 同指纹结果缓存：避免批量回填重复调用 API（进程内）
_cache: dict[str, str] = {}
_lock = threading.Lock()

_SYSTEM = (
    "你是网络空间测绘引擎查询专家。根据漏洞/产品的名称与指纹，"
    "给出一条用于 FOFA 资产搜索引擎的精确查询语法。"
)

_USER_TMPL = """请为以下漏洞/产品生成 FOFA 查询语法。

产品/漏洞名称: {name}
系统指纹: {fingerprint}
漏洞描述: {description}
CVE: {cve}

要求：
1. 只输出查询语法本身，一行，不要引号包裹、不要解释、不要 markdown 代码块
2. 优先使用 app="应用名"（FOFA 指纹库收录的产品）；拿不准时用 title="页面标题" 或 body="页面特征"
3. 不要编造 app 名称：优先从名称/指纹推断常见写法，不确定的用 title/body 兜底
4. 查询必须简洁：单条语法，尽量不带 && 堆砌
5. 若信息不足以生成任何有效查询，输出 NONE
"""


def _extract_query(resp: str) -> str:
    """从模型回复中提取单行查询；'NONE' → 空串。"""
    resp = (resp or "").strip()
    if resp.upper() == "NONE":
        return ""
    # 去掉可能的 markdown 代码块包裹
    m = re.search(r"```(?:fofa|FOFA)?\s*(.+?)```", resp, re.DOTALL)
    if m:
        resp = m.group(1).strip()
    for line in resp.splitlines():
        line = line.strip()
        if not line or line.upper() in ("NONE", "FOFA", "查询语法"):
            continue
        # 只剥掉「整行被引号包裹」的情况（如模型输出的 "xxx"），
        # 不能剥 FOFA 语法自身的闭合引号（body="abc" 的尾引号必须保留）
        for q in ('"', "'", "`"):
            if len(line) >= 2 and line.startswith(q) and line.endswith(q):
                line = line[1:-1].strip()
                break
        if line:
            return line
    return ""


def generate_query(item=None, name: str = "", fingerprint: str = "",
                   description: str = "", cve: str = "") -> str:
    """调用 DeepSeek 生成 FOFA 查询；失败返回空串（不中断清洗）。"""
    if item is not None:
        name = name or item.title
        description = description or item.description
        cve = cve or item.cve

    cache_key = fingerprint or name
    with _lock:
        if cache_key in _cache:
            return _cache[cache_key]

    from ..agent.converter import call_deepseek

    user = _USER_TMPL.format(name=name or "", fingerprint=fingerprint or "",
                             description=(description or "")[:500],
                             cve=cve or "")
    try:
        resp = call_deepseek([
            {"role": "system", "content": _SYSTEM},
            {"role": "user", "content": user},
        ])
    except Exception as e:
        logger.warning("AI 生成 FOFA 查询失败 (%s): %s", name, e)
        return ""

    from ..utils.network import _normalize_fofa_query
    query = _normalize_fofa_query(_extract_query(resp)) or ""
    with _lock:
        _cache[cache_key] = query
    if query:
        logger.info("AI 补全查询: %s → %s", name, query)
    return query


def backfill_missing(limit: int | None = None, dry_run: bool = True,
                     generate_fn=None) -> dict:
    """扫描 nuclei-poc 中无 store 查询的模板，AI 生成查询并回填。

    Returns: {"total": 模板数, "missing": 缺查询数, "generated": 生成数,
              "items": [(template_id, query)]}
    """
    from pathlib import Path

    from ..agent.converter import _extract_fingerprint_from_yaml
    from ..utils.fofa_store import add_entry as _add_fofa_entry
    from ..utils.network import extract_tags_from_yaml, extract_yaml_id

    generate = generate_fn or generate_query
    files = sorted(Path(POC_DIR).glob("*.yaml"))
    missing = [f for f in files if not extract_tags_from_yaml(str(f))]
    true_missing = len(missing)
    if limit:
        missing = missing[:limit]

    items: list[tuple[str, str]] = []
    for f in missing:
        content = f.read_text(encoding="utf-8")
        tid = extract_yaml_id(str(f)) or f.stem
        fp = _extract_fingerprint_from_yaml(content, f.stem)
        name = ""
        cve = ""
        m = re.search(r"^\s*name:\s*(.+)$", content, re.MULTILINE)
        if m:
            name = m.group(1).strip().strip('"\'')
        m2 = re.search(r"CVE-\d{4}-\d{4,}", content)
        if m2:
            cve = m2.group(0)
        query = generate(name=name, fingerprint=fp,
                         description=(name or "")[:200], cve=cve)
        if not query:
            continue
        items.append((tid, query))
        if not dry_run:
            _add_fofa_entry(tid, fp, query)

    return {"total": len(files), "missing": true_missing,
            "generated": len(items), "items": items}
