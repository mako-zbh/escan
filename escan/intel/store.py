"""情报落库 — nuclei-poc 文件 + FOFA store + DB 记账（intel_entries/intel_sync_state）。"""

from __future__ import annotations

import os
from pathlib import Path

from ..config import POC_DIR
from ..logging_config import get_logger
from ..utils.fofa_store import add_entry as _add_fofa_entry

logger = get_logger("intel.store")


# --- intel_entries 记账 ---

def upsert_intel_entry(cursor, raw, status: str, *, title: str = "",
                       cve: str = "", fingerprint: str = "", query: str = "",
                       category: str = "", severity: str = "",
                       template_id: str = "", error: str = "") -> bool:
    """插入或更新情报条目；重复同步同 hash 不改变已有状态（幂等）。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO intel_entries
          (source, source_id, raw_hash, status, title, cve, fingerprint,
           fofa_query, category, severity, template_id, error)
        VALUES (%(source)s, %(source_id)s, %(raw_hash)s, %(status)s, %(title)s,
                %(cve)s, %(fingerprint)s, %(query)s, %(category)s, %(severity)s,
                %(template_id)s, %(error)s)
        ON CONFLICT (source, source_id) DO UPDATE SET
            raw_hash = EXCLUDED.raw_hash,
            status = EXCLUDED.status,
            title = COALESCE(EXCLUDED.title, intel_entries.title),
            cve = COALESCE(EXCLUDED.cve, intel_entries.cve),
            fingerprint = COALESCE(EXCLUDED.fingerprint, intel_entries.fingerprint),
            fofa_query = COALESCE(EXCLUDED.fofa_query, intel_entries.fofa_query),
            category = COALESCE(EXCLUDED.category, intel_entries.category),
            severity = COALESCE(EXCLUDED.severity, intel_entries.severity),
            template_id = COALESCE(EXCLUDED.template_id, intel_entries.template_id),
            error = EXCLUDED.error,
            imported_at = CASE WHEN %(status)s = 'imported' THEN NOW()
                               ELSE intel_entries.imported_at END
    """, {
        "source": raw.source, "source_id": raw.source_id,
        "raw_hash": raw.raw_hash, "status": status,
        "title": title or raw.title, "cve": cve, "fingerprint": fingerprint,
        "query": query, "category": category, "severity": severity,
        "template_id": template_id, "error": error,
    })
    return cursor.rowcount > 0


def get_intel_entry(cursor, source: str, source_id: str) -> dict | None:
    if cursor is None:
        return None
    cursor.execute(
        "SELECT source, source_id, raw_hash, status, template_id, title, error"
        " FROM intel_entries WHERE source = %s AND source_id = %s",
        (source, source_id),
    )
    row = cursor.fetchone()
    if not row:
        return None
    cols = ["source", "source_id", "raw_hash", "status", "template_id", "title", "error"]
    return dict(zip(cols, row))


def list_intel_entries(cursor, status: str = "", source: str = "",
                       limit: int = 50, offset: int = 0) -> tuple[list[dict], int]:
    if cursor is None:
        return [], 0
    where, params = [], []
    if status:
        where.append("status = %s")
        params.append(status)
    if source:
        where.append("source = %s")
        params.append(source)
    where_sql = f"WHERE {' AND '.join(where)}" if where else ""
    cursor.execute(
        f"SELECT COUNT(*) FROM intel_entries {where_sql}", params)
    total = cursor.fetchone()[0]
    cursor.execute(
        f"SELECT id, source, source_id, status, title, cve, fingerprint, fofa_query,"
        f" category, severity, template_id, error, created_at, imported_at"
        f" FROM intel_entries {where_sql}"
        f" ORDER BY id DESC LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    cols = ["id", "source", "source_id", "status", "title", "cve", "fingerprint",
            "fofa_query", "category", "severity", "template_id", "error",
            "created_at", "imported_at"]
    return [dict(zip(cols, r)) for r in cursor.fetchall()], total


# --- intel_sync_state 增量游标 ---

def get_intel_cursor(cursor, source: str) -> str | None:
    if cursor is None:
        return None
    cursor.execute(
        "SELECT cursor FROM intel_sync_state WHERE source = %s", (source,))
    row = cursor.fetchone()
    return row[0] if row else None


def set_intel_cursor(cursor, source: str, value: str | None) -> None:
    if cursor is None or value is None:
        return
    cursor.execute("""
        INSERT INTO intel_sync_state (source, cursor, updated_at)
        VALUES (%s, %s, NOW())
        ON CONFLICT (source) DO UPDATE SET cursor = EXCLUDED.cursor,
                                           updated_at = NOW()
    """, (source, value))


# --- 模板文件 + FOFA store 落库 ---

def save_template_file(template_id: str, yaml_content: str) -> Path:
    """原子写入 nuclei-poc/<id>.yaml，返回路径。"""
    target = Path(POC_DIR) / f"{template_id}.yaml"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".yaml.tmp")
    tmp.write_text(yaml_content.rstrip("\n") + "\n", encoding="utf-8")
    os.replace(tmp, target)
    return target


def save_fofa_entry(template_id: str, fingerprint: str, query: str) -> None:
    """写入 fofa_queries.yaml（query 为空则跳过）。"""
    if not query or not query.strip():
        return
    try:
        _add_fofa_entry(template_id, fingerprint, query)
    except Exception as e:
        logger.warning("写入 FOFA store 失败 (%s): %s", template_id, e)
