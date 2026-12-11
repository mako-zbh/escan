"""模板清单同步：把 nuclei-poc 目录的 YAML 模板登记进 poc_templates 表。

背景：模板页（/api/templates）读的是 DB，而模板此前只在扫描流程中被
step2/step3 upsert——目录里有模板但从未扫描时页面为空。本模块提供
「仅登记、不扫描」的同步入口，供 Web 一键同步与 CLI 使用。
"""

from __future__ import annotations

from pathlib import Path

from .. import config  # escan 级：config.py 在包根，不在 pipeline 下
from ..logging_config import get_logger
from ..utils.network import extract_tags_from_yaml, extract_yaml_id

logger = get_logger("pipeline.template_sync")


def _parse_template_meta(path: Path) -> dict | None:
    """从模板 YAML 提取登记所需元数据；格式异常返回 None（与扫描容错一致）。"""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        logger.debug("读取模板失败 %s: %s", path, err)
        return None
    if not text.strip() or text.lstrip().startswith("```"):
        return None  # 空文件 / 被 markdown 代码块包裹的假 yaml

    import yaml as _yaml

    data: dict = {}
    try:
        loaded = _yaml.safe_load(text)
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        data = {}

    info = data.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    tid = data.get("id") or extract_yaml_id(str(path)) or path.stem
    name = info.get("name") or tid
    severity = info.get("severity") or None
    tags = info.get("tags")
    if tags is None:
        tags = extract_tags_from_yaml(str(path))
    if isinstance(tags, list):
        tags = ",".join(str(t) for t in tags)
    return {
        "id": str(tid),
        "name": str(name),
        "severity": severity,
        "tags": tags,
        "file": str(path),
    }


def sync_templates(poc_dir: str | None = None) -> dict:
    """扫描目录并 upsert 全部模板，返回 {total, added, updated, skipped, poc_dir}。

    DB 不可用（no-DB 模式）抛 RuntimeError，由调用方转换为 503/报错输出。
    """
    from ..database.connection import get_cursor
    from ..database.dao import upsert_poc_template

    root = Path(poc_dir) if poc_dir else Path(str(config.POC_DIR))
    if not root.is_dir():
        raise FileNotFoundError(f"模板目录不存在: {root}")

    files = sorted(
        p for p in root.rglob("*") if p.suffix.lower() in (".yaml", ".yml")
    )

    with get_cursor() as cur:
        if cur is None:
            raise RuntimeError("数据库不可用（no-DB 模式无法登记模板）")

        cur.execute("SELECT template_id FROM poc_templates")
        known = {row[0] for row in cur.fetchall()}

        total = added = updated = skipped = 0
        for path in files:
            total += 1
            meta = _parse_template_meta(path)
            if meta is None:
                skipped += 1
                continue
            upsert_poc_template(cur, meta)
            if meta["id"] in known:
                updated += 1
            else:
                added += 1
                known.add(meta["id"])

    return {
        "total": total,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "poc_dir": str(root),
    }
