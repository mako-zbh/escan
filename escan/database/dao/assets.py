"""发现资产表（discovered_assets）数据访问。"""

import uuid
from typing import Any

from .common import _asset_row


def get_existing_asset_keys(cursor: Any, hosts: list[str]) -> set[tuple[str, str, int]]:
    """查询指定 hosts 在数据库中已存在的 (scheme, host, port) 组合。

    用于跨任务去重：入库前调用，过滤掉已存在的资产。
    返回空集当 cursor 为 None（兼容无数据库模式）。
    """
    if cursor is None or not hosts:
        return set()
    cursor.execute("""
        SELECT DISTINCT lower(scheme), lower(host), port
        FROM discovered_assets
        WHERE host = ANY(%s) AND host IS NOT NULL AND port IS NOT NULL
    """, (hosts,))
    return {(row[0], row[1], row[2]) for row in cursor.fetchall()}


def insert_discovered_assets(cursor: Any, task_id: str, template_id: str,
                              asset_records: list[dict], engine: str) -> int:
    """批量插入资产，跳过重复，同步写入全局 URL 注册表。"""
    if cursor is None or not asset_records:
        return 0
    from hashlib import md5

    from psycopg2.extras import execute_values

    rows = []
    for r in asset_records:
        url = r["url"]
        url_hash = md5(url.encode()).hexdigest()[:12]
        port = r.get("port")
        if not isinstance(port, int):
            port = None  # 防御：非 int 端口存 NULL，上游清洗应已确保类型正确
        # 组件指纹：防御清洗（去空、去重、升序；空集存 NULL = 无指纹证据）
        raw_components = r.get("components") or []
        components = sorted({c.strip() for c in raw_components
                             if isinstance(c, str) and c.strip()}) or None
        rows.append((
            str(uuid.uuid4()), task_id, template_id,
            url, r.get("host"), port, r.get("scheme", "http"),
            r.get("title"), engine, r.get("query_used"),
            url_hash, components,
        ))

    execute_values(cursor, """
        INSERT INTO discovered_assets
            (asset_id, task_id, template_id, url, host, port, scheme, title, engine, query_used, url_hash, components)
        VALUES %s
        ON CONFLICT (task_id, template_id, url) DO NOTHING
    """, rows, page_size=200)

    # 批量写入全局 URL 注册表（避免 N+1：逐条 execute → 单次 execute_values）
    registry_rows = [
        (md5(r["url"].encode()).hexdigest()[:12], r["url"], task_id)
        for r in asset_records
    ]
    if registry_rows:
        execute_values(cursor, """
            INSERT INTO global_url_registry (url_hash, canonical_url, first_seen_task)
            VALUES %s
            ON CONFLICT (url_hash) DO UPDATE SET
                template_count = global_url_registry.template_count + 1,
                last_seen_at = NOW()
        """, registry_rows, page_size=200)

    return cursor.rowcount


def get_assets_by_task(cursor: Any, task_id: str) -> list[dict]:
    if cursor is None:
        return []
    cursor.execute("""
        SELECT asset_id, template_id, url, host, port, scheme, title, engine, discovered_at
        FROM discovered_assets WHERE task_id = %s ORDER BY discovered_at
    """, (task_id,))
    return [_asset_row(r) for r in cursor.fetchall()]
