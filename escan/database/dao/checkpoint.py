"""断点快照（checkpoint_snapshots）数据访问。"""

import json
from typing import Any

from .common import _ok


def upsert_checkpoint(cursor: Any, task_id: str, output_dir: str,
                       scan_type: str, engine: str, state: dict) -> bool:
    """写入或更新扫描断点快照。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO checkpoint_snapshots
            (task_id, output_dir, scan_type, engine, state, created_at, updated_at)
        VALUES (%s, %s, %s, %s, %s::jsonb, NOW(), NOW())
        ON CONFLICT (task_id) DO UPDATE SET
            output_dir = EXCLUDED.output_dir,
            state = EXCLUDED.state,
            updated_at = NOW()
    """, (task_id, output_dir, scan_type, engine, json.dumps(state)))
    return _ok(cursor.rowcount)


def load_checkpoint_from_db(cursor: Any, task_id: str) -> dict | None:
    """从 DB 加载断点快照。"""
    if cursor is None:
        return None
    cursor.execute("""
        SELECT state FROM checkpoint_snapshots WHERE task_id = %s
    """, (task_id,))
    row = cursor.fetchone()
    if row:
        return row[0]  # psycopg2 自动解析 JSONB
    return None


def get_checkpoint_output_dir(cursor: Any, task_id: str) -> str | None:
    """读取断点快照记录的输出目录（无快照或无值返回 None）。"""
    if cursor is None:
        return None
    cursor.execute(
        "SELECT state->>'output_dir' FROM checkpoint_snapshots WHERE task_id = %s",
        (task_id,),
    )
    row = cursor.fetchone()
    return row[0] if row else None
