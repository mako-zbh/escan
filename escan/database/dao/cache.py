"""查询缓存（query_cache）数据访问。"""

import json
from typing import Any

from .common import _ok


def get_cached_assets(cursor: Any, query_hash: str, engine: str) -> list[str] | None:
    """获取未过期的缓存资产。返回 None 表示未命中。"""
    if cursor is None:
        return None
    cursor.execute("""
        SELECT assets FROM query_cache
        WHERE query_hash = %s AND engine = %s AND expires_at > NOW()
    """, (query_hash, engine))
    row = cursor.fetchone()
    if row:
        return row[0]  # psycopg2 自动解析 JSONB 为 Python list
    return None


def set_cached_assets(cursor: Any, query_hash: str, query_string: str,
                       assets: list[str], engine: str,
                       template_id: str | None = None,
                       result_count: int | None = None,
                       truncated: bool = False) -> bool:
    """写入缓存，24h 过期。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO query_cache (query_hash, query_string, engine, assets, template_id, result_count, truncated, created_at, expires_at)
        VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, NOW(), NOW() + INTERVAL '24 hours')
        ON CONFLICT (query_hash) DO UPDATE SET
            query_string = EXCLUDED.query_string,
            assets = EXCLUDED.assets,
            template_id = COALESCE(EXCLUDED.template_id, query_cache.template_id),
            result_count = COALESCE(EXCLUDED.result_count, query_cache.result_count),
            truncated = EXCLUDED.truncated,
            created_at = NOW(),
            expires_at = NOW() + INTERVAL '24 hours'
    """, (query_hash, query_string, json.dumps(assets), engine, template_id, result_count, truncated))
    return _ok(cursor.rowcount)


def clean_expired_cache(cursor: Any) -> int:
    """清理过期缓存。"""
    if cursor is None:
        return 0
    cursor.execute("DELETE FROM query_cache WHERE expires_at <= NOW()")
    return cursor.rowcount
