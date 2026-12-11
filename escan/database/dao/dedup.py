"""去重索引（dedup_index）数据访问。"""

import json
from typing import Any

from .common import _ok


def rebuild_dedup_index(cursor: Any, entries: list[dict]) -> int:
    """全量重建去重索引（先清空再插入）。"""
    if cursor is None:
        return 0
    cursor.execute("DELETE FROM dedup_index")
    for e in entries:
        cursor.execute("""
            INSERT INTO dedup_index
                (template_id, name, tags, cve_list, method, path, fofa_hash, path_hash, file_path)
            VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
        """, (
            e["id"], e["name"], e.get("tags"),
            json.dumps(e.get("cve_list", [])),
            e.get("method", "GET"), e.get("path"),
            e.get("fofa_hash"), e.get("path_hash"), e.get("file"),
        ))
    return len(entries)


def insert_dedup_entry(cursor: Any, entry: dict) -> bool:
    """插入单条去重索引。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO dedup_index
            (template_id, name, tags, cve_list, method, path, fofa_hash, path_hash, file_path)
        VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s)
        ON CONFLICT (template_id) DO UPDATE SET
            name = EXCLUDED.name,
            tags = EXCLUDED.tags,
            cve_list = EXCLUDED.cve_list,
            method = EXCLUDED.method,
            path = EXCLUDED.path,
            fofa_hash = EXCLUDED.fofa_hash,
            path_hash = EXCLUDED.path_hash,
            file_path = EXCLUDED.file_path,
            indexed_at = NOW()
    """, (
        entry["id"], entry["name"], entry.get("tags"),
        json.dumps(entry.get("cve_list", [])),
        entry.get("method", "GET"), entry.get("path"),
        entry.get("fofa_hash"), entry.get("path_hash"), entry.get("file"),
    ))
    return _ok(cursor.rowcount)


def load_dedup_index(cursor: Any) -> list[dict]:
    """从 DB 加载去重索引（供 DedupIndex 初始化）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT template_id, name, tags, cve_list, method, path, fofa_hash, path_hash, file_path
        FROM dedup_index
    """)
    return [dict(zip(
        ("id", "name", "tags", "cve_list", "method", "path", "fofa_hash", "path_hash", "file"), row
    )) for row in cursor.fetchall()]
