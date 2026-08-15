"""数据访问层 — 所有 CRUD 操作。

每个函数第一参数为 cursor，cursor 为 None 时安全返回默认值。
"""

import json
import uuid
from typing import Any

from ..logging_config import get_logger

logger = get_logger("database.dao")


def _ok(rowcount: int) -> bool:
    return rowcount > 0


# === poc_templates ===

def upsert_poc_template(cursor, data: dict) -> bool:
    """插入或更新 POC 模板。

    category 未显式传入时按指纹/名称自动分类；已存在的 category
    不被自动值覆盖（COALESCE 保留旧值），便于人工 UPDATE 修正。
    """
    if cursor is None:
        return False
    from ..utils.system_category import classify_template

    tags = data.get("tags")
    category = data.get("category") or classify_template(tags, data.get("name"))
    cursor.execute("""
        INSERT INTO poc_templates (template_id, name, severity, tags, category, file_path, fofa_query, api_truncated, created_at, updated_at)
        VALUES (%(template_id)s, %(name)s, %(severity)s, %(tags)s, %(category)s, %(file_path)s, %(fofa_query)s, %(api_truncated)s, NOW(), NOW())
        ON CONFLICT (template_id) DO UPDATE SET
            name = EXCLUDED.name,
            severity = EXCLUDED.severity,
            tags = EXCLUDED.tags,
            category = COALESCE(poc_templates.category, EXCLUDED.category),
            file_path = COALESCE(EXCLUDED.file_path, poc_templates.file_path),
            fofa_query = COALESCE(EXCLUDED.fofa_query, poc_templates.fofa_query),
            api_truncated = EXCLUDED.api_truncated,
            updated_at = NOW()
    """, {
        "template_id": data["id"],
        "name": data["name"],
        "severity": data.get("severity"),
        "tags": tags,
        "category": category,
        "file_path": data.get("file"),
        "fofa_query": data.get("fofa_query"),
        "api_truncated": data.get("api_truncated", False),
    })
    return _ok(cursor.rowcount)


def get_poc_template(cursor, template_id: str) -> dict | None:
    if cursor is None:
        return None
    cursor.execute(
        "SELECT template_id, name, severity, tags, created_at, updated_at "
        "FROM poc_templates WHERE template_id = %s",
        (template_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    return dict(zip(
        ("template_id", "name", "severity", "tags", "created_at", "updated_at"), row
    ))


# === scan_tasks ===

def create_scan_task(cursor, task_type: str, engine: str, output_dir: str) -> str | None:
    """创建扫描任务，返回 task_id UUID 字符串。"""
    if cursor is None:
        return None
    task_id = str(uuid.uuid4())
    cursor.execute("""
        INSERT INTO scan_tasks (task_id, task_type, engine, status, output_dir, started_at)
        VALUES (%s, %s, %s, 'running', %s, NOW())
    """, (task_id, task_type, engine, output_dir))
    logger.debug("创建扫描任务: %s (%s/%s)", task_id, task_type, engine)
    return task_id


def complete_scan_task(cursor, task_id: str, status: str, counts: dict, error: str | None = None):
    """标记扫描任务完成，写入各步计数。"""
    if cursor is None:
        return
    cursor.execute("""
        UPDATE scan_tasks
        SET status = %s,
            step1_assets = %s, step2_vulns = %s,
            step3_hosts = %s, step4_icp = %s,
            current_step = %s,
            error_message = %s,
            completed_at = NOW()
        WHERE task_id = %s
    """, (
        status,
        counts.get("step1", 0), counts.get("step2", 0),
        counts.get("step3", 0), counts.get("step4", 0),
        0,  # current_step cleared on completion
        error, task_id,
    ))


def reap_stale_tasks(cursor) -> int:
    """启动时清理僵死任务：将所有 status='running' 的任务标记为 'stopped'。

    服务重启会导致后台扫描线程丢失，这些任务会永久卡在 running。
    本函数在应用启动时调用，把它们修正为 stopped（带 error_message 标注）。
    返回受影响行数。
    """
    if cursor is None:
        return 0
    cursor.execute("""
        UPDATE scan_tasks
        SET status = 'stopped',
            error_message = COALESCE(error_message, '') || '服务重启，任务被中断',
            completed_at = NOW()
        WHERE status = 'running'
    """)
    affected = cursor.rowcount
    if affected > 0:
        logger.warning("启动时发现 %d 个僵死 running 任务，已修正为 stopped", affected)
    return affected


# === discovered_assets ===

def get_existing_asset_keys(cursor, hosts: list[str]) -> set[tuple[str, str, int]]:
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


def insert_discovered_assets(cursor, task_id: str, template_id: str,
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
        rows.append((
            str(uuid.uuid4()), task_id, template_id,
            url, r.get("host"), port, r.get("scheme", "http"),
            r.get("title"), engine, r.get("query_used"),
            url_hash,
        ))

    execute_values(cursor, """
        INSERT INTO discovered_assets
            (asset_id, task_id, template_id, url, host, port, scheme, title, engine, query_used, url_hash)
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


def get_assets_by_task(cursor, task_id: str) -> list[dict]:
    if cursor is None:
        return []
    cursor.execute("""
        SELECT asset_id, template_id, url, host, port, scheme, title, engine, discovered_at
        FROM discovered_assets WHERE task_id = %s ORDER BY discovered_at
    """, (task_id,))
    return [_asset_row(r) for r in cursor.fetchall()]


def _asset_row(row) -> dict:
    return dict(zip(
        ("asset_id", "template_id", "url", "host", "port", "scheme", "title", "engine", "discovered_at"), row
    ))


# === scan_results ===

def insert_scan_results(cursor, task_id: str, template_id: str,
                         lines: list[str]) -> int:
    """批量插入 nuclei 扫描结果。每行格式: [template] [proto] [severity] URL"""
    if cursor is None or not lines:
        return 0

    from psycopg2.extras import execute_values

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        # 解析: [template-name] [protocol] [severity] url
        parts = line.split(" ", 3)
        protocol = parts[1].strip("[]") if len(parts) > 1 else None
        severity = parts[2].strip("[]") if len(parts) > 2 else None
        matched_url = parts[3] if len(parts) > 3 else (parts[0] if len(parts) == 1 else line)
        rows.append((
            str(uuid.uuid4()), task_id, template_id,
            protocol, severity, matched_url, line,
        ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO scan_results
            (result_id, task_id, template_id, protocol, severity, matched_url, raw_line)
        VALUES %s
        ON CONFLICT (task_id, template_id, matched_url) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


def get_scan_results_by_task(cursor, task_id: str) -> list[dict]:
    if cursor is None:
        return []
    cursor.execute("""
        SELECT r.result_id, r.template_id, r.protocol, r.severity, r.matched_url, r.raw_line, r.scanned_at
        FROM scan_results r WHERE r.task_id = %s ORDER BY r.scanned_at
    """, (task_id,))
    return [dict(zip(
        ("result_id", "template_id", "protocol", "severity", "matched_url", "raw_line", "scanned_at"), row
    )) for row in cursor.fetchall()]


# === host_results ===

def insert_host_results(cursor, task_id: str, template_name: str,
                        hosts: list[str], template_id: str | None = None) -> int:
    """批量插入 host 提取结果，按 (task_id, template_name, host) 去重。"""
    if cursor is None or not hosts:
        return 0
    from psycopg2.extras import execute_values

    tid = template_id or template_name
    rows = [
        (str(uuid.uuid4()), task_id, template_name, h, tid, False)
        for h in hosts
    ]
    execute_values(cursor, """
        INSERT INTO host_results
            (host_result_id, task_id, template_name, host, template_id, is_ip)
        VALUES %s
        ON CONFLICT (task_id, template_name, host) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


# === icp_results ===

def insert_icp_results(cursor, task_id: str, icp_list: list[dict],
                        template_id: str | None = None,
                        ip_asset_map: dict[str, str] | None = None) -> int:
    """批量插入 ICP 备案结果。只写入有备案数据（icp_api 或 icp_number）的记录。

    template_id: 关联的 POC 模板 ID
    ip_asset_map: IP → asset_id 映射，用于关联到 discovered_assets
    """
    if cursor is None or not icp_list:
        return 0
    from psycopg2.extras import execute_values

    from ..utils.system_category import province_from_icp

    asset_map = ip_asset_map or {}
    rows = []
    for entry in icp_list:
        ip = entry.get("ip", "")
        asset_id = asset_map.get(ip)
        for r in entry.get("results", []):
            icp_number = r.get("icp")
            icp_api = r.get("icp_api")
            if not icp_number and not icp_api:
                continue
            rows.append((
                str(uuid.uuid4()), task_id, ip,
                r.get("domain"), icp_number, r.get("source", "aizhan"),
                json.dumps(icp_api) if icp_api else None,
                template_id,
                asset_id,
                province_from_icp(icp_number),
            ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO icp_results
            (icp_result_id, task_id, ip_address, domain, icp_number, source, icp_api,
             template_id, asset_id, icp_province)
        VALUES %s
        ON CONFLICT (task_id, ip_address, domain) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


# === query_cache ===

def get_cached_assets(cursor, query_hash: str, engine: str) -> list[str] | None:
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


def set_cached_assets(cursor, query_hash: str, query_string: str,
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


def clean_expired_cache(cursor) -> int:
    """清理过期缓存。"""
    if cursor is None:
        return 0
    cursor.execute("DELETE FROM query_cache WHERE expires_at <= NOW()")
    return cursor.rowcount


# === dedup_index ===

def rebuild_dedup_index(cursor, entries: list[dict]) -> int:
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


def insert_dedup_entry(cursor, entry: dict) -> bool:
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


def load_dedup_index(cursor) -> list[dict]:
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


# === checkpoint ===

def upsert_checkpoint(cursor, task_id: str, output_dir: str,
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


def load_checkpoint_from_db(cursor, task_id: str) -> dict | None:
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


# === template_scan_coverage ===

def upsert_template_coverage(cursor, task_id: str, template_id: str,
                              data: dict) -> bool:
    """写入或更新模板扫描覆盖状态。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO template_scan_coverage
            (coverage_id, task_id, template_id, has_assets, asset_count,
             was_scanned, hits_found, hosts_extracted, icp_queried)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (task_id, template_id) DO UPDATE SET
            has_assets = COALESCE(EXCLUDED.has_assets, template_scan_coverage.has_assets),
            asset_count = COALESCE(EXCLUDED.asset_count, template_scan_coverage.asset_count),
            was_scanned = COALESCE(EXCLUDED.was_scanned, template_scan_coverage.was_scanned),
            hits_found = COALESCE(EXCLUDED.hits_found, template_scan_coverage.hits_found),
            hosts_extracted = COALESCE(EXCLUDED.hosts_extracted, template_scan_coverage.hosts_extracted),
            icp_queried = COALESCE(EXCLUDED.icp_queried, template_scan_coverage.icp_queried)
    """, (
        str(uuid.uuid4()), task_id, template_id,
        data.get("has_assets", False),
        data.get("asset_count", 0),
        data.get("was_scanned", False),
        data.get("hits_found", 0),
        data.get("hosts_extracted", 0),
        data.get("icp_queried", False),
    ))
    return _ok(cursor.rowcount)


# === template_icp_stats ===

def upsert_template_icp_stats(cursor, task_id: str, template_id: str,
                               data: dict) -> bool:
    """写入或更新模板 ICP 统计。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO template_icp_stats
            (icp_stats_id, task_id, template_id, ips_queried, ips_with_data,
             domains_found, domains_with_icp, icp_api_supplement)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (task_id, template_id) DO UPDATE SET
            ips_queried = EXCLUDED.ips_queried,
            ips_with_data = EXCLUDED.ips_with_data,
            domains_found = EXCLUDED.domains_found,
            domains_with_icp = EXCLUDED.domains_with_icp,
            icp_api_supplement = EXCLUDED.icp_api_supplement
    """, (
        str(uuid.uuid4()), task_id, template_id,
        data.get("ips_queried", 0),
        data.get("ips_with_data", 0),
        data.get("domains_found", 0),
        data.get("domains_with_icp", 0),
        data.get("icp_api_supplement", 0),
    ))
    return _ok(cursor.rowcount)


# === scan_logs ===

def insert_scan_log(cursor, task_id: str, step: int | None, level: str, message: str) -> bool:
    """写入一条扫描日志。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO scan_logs (task_id, step, level, message)
        VALUES (%s, %s, %s, %s)
    """, (task_id, step, level, message))
    return _ok(cursor.rowcount)


def get_scan_logs(cursor, task_id: str, limit: int = 100, offset: int = 0) -> list[dict]:
    """查询扫描日志（最新在前）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT id, task_id, step, level, message, created_at
        FROM scan_logs WHERE task_id = %s
        ORDER BY created_at DESC
        LIMIT %s OFFSET %s
    """, (task_id, limit, offset))
    return [dict(zip(
        ("id", "task_id", "step", "level", "message", "created_at"), row
    )) for row in cursor.fetchall()]


def get_scan_logs_since(cursor, task_id: str, since_id: int = 0) -> list[dict]:
    """查询指定 ID 之后的新日志（用于增量轮询）。"""
    if cursor is None:
        return []
    cursor.execute("""
        SELECT id, task_id, step, level, message, created_at
        FROM scan_logs WHERE task_id = %s AND id > %s
        ORDER BY created_at
        LIMIT 200
    """, (task_id, since_id))
    return [dict(zip(
        ("id", "task_id", "step", "level", "message", "created_at"), row
    )) for row in cursor.fetchall()]


def update_task_current_step(cursor, task_id: str, step: int) -> bool:
    """更新扫描任务的当前步骤。"""
    if cursor is None:
        return False
    cursor.execute("""
        UPDATE scan_tasks SET current_step = %s WHERE task_id = %s
    """, (step, task_id))
    return _ok(cursor.rowcount)


def delete_scan_logs(cursor, task_id: str) -> int:
    """删除指定任务的所有扫描日志，返回删除条数。"""
    if cursor is None:
        return 0
    cursor.execute("DELETE FROM scan_logs WHERE task_id = %s", (task_id,))
    return cursor.rowcount


def prune_old_scan_logs(cursor, retain_days: int = 30) -> int:
    """删除超过 retain_days 天的扫描日志，返回删除条数。

    scan_logs 高频写入（每次命中一行），是表膨胀主因。
    保留近期日志供前端回放，旧日志定期清理。
    """
    if cursor is None or retain_days <= 0:
        return 0
    cursor.execute(
        "DELETE FROM scan_logs WHERE created_at < NOW() - (%s || ' days')::interval",
        (str(retain_days),),
    )
    return cursor.rowcount


def delete_scan_task(cursor, task_id: str) -> dict:
    """级联删除扫描任务及其所有关联数据。返回各表删除条数。"""
    if cursor is None:
        return {}
    stats = {}

    cursor.execute("DELETE FROM scan_logs WHERE task_id = %s", (task_id,))
    stats["scan_logs"] = cursor.rowcount

    cursor.execute("DELETE FROM discovered_assets WHERE task_id = %s", (task_id,))
    stats["discovered_assets"] = cursor.rowcount

    cursor.execute("DELETE FROM scan_results WHERE task_id = %s", (task_id,))
    stats["scan_results"] = cursor.rowcount

    cursor.execute("DELETE FROM host_results WHERE task_id = %s", (task_id,))
    stats["host_results"] = cursor.rowcount

    cursor.execute("DELETE FROM icp_results WHERE task_id = %s", (task_id,))
    stats["icp_results"] = cursor.rowcount

    cursor.execute("DELETE FROM template_scan_coverage WHERE task_id = %s", (task_id,))
    stats["template_scan_coverage"] = cursor.rowcount

    cursor.execute("DELETE FROM template_icp_stats WHERE task_id = %s", (task_id,))
    stats["template_icp_stats"] = cursor.rowcount

    cursor.execute("DELETE FROM checkpoint_snapshots WHERE task_id = %s", (task_id,))
    stats["checkpoint_snapshots"] = cursor.rowcount

    cursor.execute("DELETE FROM scan_tasks WHERE task_id = %s", (task_id,))
    stats["scan_tasks"] = cursor.rowcount

    return stats


# === materialized views ===
# 三个物化视图已在迁移 v10 删除（无消费方且连接爆炸），此处不再刷新。

def get_db_stats(cursor) -> dict:
    """获取数据库统计概览。"""
    if cursor is None:
        return {}
    stats: dict[str, Any] = {"schema_version": 0}

    cursor.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version")
    stats["schema_version"] = cursor.fetchone()[0]

    for label, table in [
        ("template_count", "poc_templates"),
        ("task_count", "scan_tasks"),
        ("asset_count", "discovered_assets"),
        ("vuln_count", "scan_results"),
        ("host_count", "host_results"),
        ("icp_count", "icp_results"),
    ]:
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        stats[label] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM query_cache")
    stats["cache_count"] = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM query_cache WHERE expires_at > NOW()")
    stats["active_cache_count"] = cursor.fetchone()[0]

    # 漏洞按严重级别分布
    cursor.execute("""
        SELECT severity, COUNT(*) FROM scan_results
        WHERE severity IS NOT NULL GROUP BY severity ORDER BY COUNT(*) DESC
    """)
    stats["severity_dist"] = dict(cursor.fetchall())

    # 最近任务
    cursor.execute("""
        SELECT task_id, task_type, engine, status, step2_vulns, started_at
        FROM scan_tasks ORDER BY started_at DESC LIMIT 5
    """)
    stats["recent_tasks"] = [dict(zip(
        ("task_id", "task_type", "engine", "status", "vulns", "started_at"), row
    )) for row in cursor.fetchall()]

    return stats

# === asset_library（资产库） ===

_ASSET_LIB_COLUMNS = (
    "host", "port", "scheme", "title", "fingerprints", "category", "engines",
    "icp_number", "icp_company", "icp_province", "icp_nature",
    "template_count", "url_count", "task_count", "vuln_count", "severity_max",
    "first_seen_at", "last_seen_at", "icp_checked_at",
)


def refresh_asset_library(cursor) -> int:
    """全量刷新资产库（服务级资产 host+port+scheme 聚合）。

    聚合来源：discovered_assets（URL/标题/指纹/类别/引擎/计数/时间），
    icp_results（备案号/主体/省份/性质，按 IP 或域名关联），
    host_results×scan_results（主机漏洞数与最高危等级）。

    返回资产库行数。
    """
    if cursor is None:
        return 0

    # 1) 资产主聚合
    cursor.execute("""
        WITH asset_agg AS (
            SELECT lower(da.host) AS host, da.port, lower(da.scheme) AS scheme,
                   MAX(da.title) FILTER (WHERE da.title IS NOT NULL AND da.title <> '') AS title,
                   ARRAY_AGG(DISTINCT pt.tags ORDER BY pt.tags)
                       FILTER (WHERE pt.tags IS NOT NULL AND pt.tags <> '') AS fingerprints,
                   COUNT(DISTINCT da.template_id) AS template_count,
                   COUNT(DISTINCT da.url) AS url_count,
                   COUNT(DISTINCT da.task_id) AS task_count,
                   ARRAY_AGG(DISTINCT da.engine ORDER BY da.engine) AS engines,
                   MIN(da.discovered_at) AS first_seen_at,
                   MAX(da.discovered_at) AS last_seen_at
            FROM discovered_assets da
            LEFT JOIN poc_templates pt ON pt.template_id = da.template_id
            WHERE da.host IS NOT NULL
            GROUP BY 1, 2, 3
        ),
        cat_agg AS (
            SELECT host, port, scheme, category FROM (
                SELECT lower(da.host) AS host, da.port, lower(da.scheme) AS scheme,
                       pt.category,
                       ROW_NUMBER() OVER (
                           PARTITION BY lower(da.host), da.port, lower(da.scheme)
                           ORDER BY COUNT(*) DESC
                       ) AS rn
                FROM discovered_assets da
                JOIN poc_templates pt ON pt.template_id = da.template_id
                WHERE pt.category IS NOT NULL
                GROUP BY 1, 2, 3, 4
            ) t WHERE rn = 1
        ),
        icp_agg AS (
            SELECT lower(x.host) AS host,
                   x.icp_number,
                   x.icp_api ->> 'company_name' AS icp_company,
                   x.icp_province,
                   COALESCE(x.icp_api ->> 'nature_name', x.icp_api ->> 'company_type') AS icp_nature,
                   x.queried_at
            FROM (
                SELECT ip_address AS host, icp_number, icp_api, icp_province, queried_at
                FROM icp_results WHERE ip_address IS NOT NULL
                UNION ALL
                SELECT domain AS host, icp_number, icp_api, icp_province, queried_at
                FROM icp_results WHERE domain IS NOT NULL
            ) x
            WHERE (x.icp_number IS NOT NULL OR x.icp_api IS NOT NULL)
        ),
        icp_dedup AS (
            SELECT DISTINCT ON (host) host, icp_number, icp_company, icp_province,
                   icp_nature, queried_at
            FROM icp_agg
            WHERE icp_number IS NOT NULL OR icp_company IS NOT NULL
            -- 优先有备案号的行，其次有主体名的（MIIT 信息更全），同质量下取最新
            ORDER BY host, (icp_number IS NULL) ASC,
                     (icp_company IS NULL OR icp_company = '') ASC, queried_at DESC
        ),
        vuln_agg AS (
            SELECT lower(hr.host) AS host, COUNT(*) AS vuln_count, MAX(sr.severity) AS severity_max
            FROM host_results hr
            JOIN scan_results sr
              ON sr.task_id = hr.task_id AND sr.template_id = hr.template_id
             AND lower((regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]) = lower(hr.host)
            GROUP BY 1
        )
        INSERT INTO asset_library
            (host, port, scheme, title, fingerprints, category, engines,
             icp_number, icp_company, icp_province, icp_nature,
             template_count, url_count, task_count, vuln_count, severity_max,
             first_seen_at, last_seen_at)
        SELECT a.host, a.port, a.scheme, a.title,
               COALESCE(a.fingerprints, '{}'), c.category, COALESCE(a.engines, '{}'),
               i.icp_number, i.icp_company, i.icp_province, i.icp_nature,
               a.template_count, a.url_count, a.task_count,
               COALESCE(v.vuln_count, 0), v.severity_max,
               a.first_seen_at, a.last_seen_at
        FROM asset_agg a
        LEFT JOIN cat_agg c
               ON c.host = a.host AND c.port = a.port AND c.scheme = a.scheme
        LEFT JOIN LATERAL (
            SELECT i.* FROM icp_dedup i
            WHERE i.host = a.host OR a.host LIKE '%.' || i.host
            -- 优先有备案号的行，其次有主体名，再取更具体（更长）域名，最后最新
            ORDER BY (i.icp_number IS NULL) ASC,
                     (i.icp_company IS NULL OR i.icp_company = '') ASC,
                     length(i.host) DESC,
                     i.queried_at DESC
            LIMIT 1
        ) i ON true
        LEFT JOIN vuln_agg v ON v.host = a.host
        ON CONFLICT (host, port, scheme) DO UPDATE SET
            title = EXCLUDED.title,
            fingerprints = EXCLUDED.fingerprints,
            category = EXCLUDED.category,
            engines = EXCLUDED.engines,
            icp_number = EXCLUDED.icp_number,
            icp_company = EXCLUDED.icp_company,
            icp_province = EXCLUDED.icp_province,
            icp_nature = EXCLUDED.icp_nature,
            template_count = EXCLUDED.template_count,
            url_count = EXCLUDED.url_count,
            task_count = EXCLUDED.task_count,
            vuln_count = EXCLUDED.vuln_count,
            severity_max = EXCLUDED.severity_max,
            first_seen_at = EXCLUDED.first_seen_at,
            last_seen_at = EXCLUDED.last_seen_at,
            -- 查询完成标记不在聚合里产生，刷新时保留既有值（不冲掉已查记录）
            icp_checked_at = asset_library.icp_checked_at
    """)

    # 2) 清理已不存在于 discovered_assets 的过期资产行
    cursor.execute("""
        DELETE FROM asset_library al
        WHERE NOT EXISTS (
            SELECT 1 FROM discovered_assets da
            WHERE lower(da.host) = al.host AND da.port = al.port
              AND lower(da.scheme) = al.scheme
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM asset_library")
    return cursor.fetchone()[0]


def _row_to_asset(row) -> dict:
    return dict(zip(_ASSET_LIB_COLUMNS, row))


def list_asset_library(cursor, limit: int = 50, offset: int = 0,
                       category: str = "", icp_province: str = "",
                       has_icp: str = "", engine: str = "",
                       vuln_only: bool = False, q: str = "") -> tuple[list[dict], int]:
    """资产库列表（筛选 + 搜索 + 分页），返回 (items, total)。"""
    if cursor is None:
        return [], 0

    where: list[str] = []
    params: list = []
    if category:
        where.append("category = %s")
        params.append(category)
    if icp_province:
        where.append("icp_province = %s")
        params.append(icp_province)
    if has_icp == "1":
        where.append("icp_number IS NOT NULL")
    elif has_icp == "0":
        where.append("icp_number IS NULL")
    elif has_icp == "checked":
        # 已查过备案但无备案号（区别于从未查询）
        where.append("icp_checked_at IS NOT NULL AND icp_number IS NULL")
    if engine:
        where.append("%s = ANY(engines)")
        params.append(engine)
    if vuln_only:
        where.append("vuln_count > 0")
    if q:
        like = f"%{q}%"
        where.append(
            "(host ILIKE %s OR title ILIKE %s OR icp_company ILIKE %s "
            "OR icp_number ILIKE %s OR %s = ANY(fingerprints))"
        )
        params.extend([like, like, like, like, q])

    where_clause = ("WHERE " + " AND ".join(where)) if where else ""
    cols = ", ".join(_ASSET_LIB_COLUMNS)

    cursor.execute(
        f"SELECT COUNT(*) FROM asset_library {where_clause}", params,
    )
    total = cursor.fetchone()[0]

    cursor.execute(
        f"SELECT {cols} FROM asset_library {where_clause} "
        "ORDER BY last_seen_at DESC NULLS LAST, host "
        "LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    return [_row_to_asset(r) for r in cursor.fetchall()], total


def get_asset_library_stats(cursor) -> dict:
    """资产库聚类统计（总量 + 各分类维度分布）。"""
    if cursor is None:
        return {}
    stats: dict = {}

    cursor.execute("""
        SELECT COUNT(*),
               COUNT(*) FILTER (WHERE icp_number IS NOT NULL),
               COUNT(*) FILTER (WHERE vuln_count > 0),
               COUNT(DISTINCT category) FILTER (WHERE category IS NOT NULL),
               COUNT(DISTINCT icp_province) FILTER (WHERE icp_province IS NOT NULL),
               COUNT(*) FILTER (WHERE icp_checked_at IS NOT NULL AND icp_number IS NULL)
        FROM asset_library
    """)
    total, with_icp, with_vuln, cat_count, prov_count, checked_no_icp = cursor.fetchone()
    stats.update({
        "total": total, "with_icp": with_icp, "with_vuln": with_vuln,
        "category_count": cat_count, "province_count": prov_count,
        "checked_no_icp": checked_no_icp,
    })

    cursor.execute("""
        SELECT category, COUNT(*) AS cnt,
               COUNT(*) FILTER (WHERE icp_number IS NOT NULL) AS with_icp
        FROM asset_library WHERE category IS NOT NULL
        GROUP BY category ORDER BY cnt DESC
    """)
    stats["by_category"] = [dict(zip(("category", "count", "with_icp"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT icp_province, COUNT(*) AS cnt
        FROM asset_library WHERE icp_province IS NOT NULL
        GROUP BY icp_province ORDER BY cnt DESC LIMIT 15
    """)
    stats["top_provinces"] = [dict(zip(("province", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT f, COUNT(*) AS cnt FROM asset_library, unnest(fingerprints) AS f
        WHERE f IS NOT NULL AND f <> ''
        GROUP BY f ORDER BY cnt DESC LIMIT 15
    """)
    stats["top_fingerprints"] = [dict(zip(("fingerprint", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT icp_company, COUNT(*) AS cnt
        FROM asset_library WHERE icp_company IS NOT NULL AND icp_company <> ''
        GROUP BY icp_company ORDER BY cnt DESC LIMIT 10
    """)
    stats["top_companies"] = [dict(zip(("company", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT severity_max, COUNT(*) AS cnt
        FROM asset_library WHERE severity_max IS NOT NULL
        GROUP BY severity_max ORDER BY cnt DESC
    """)
    stats["severity_dist"] = dict(cursor.fetchall())

    cursor.execute("""
        SELECT e, COUNT(*) AS cnt FROM asset_library, unnest(engines) AS e
        GROUP BY e ORDER BY cnt DESC
    """)
    stats["engine_dist"] = dict(cursor.fetchall())

    return stats


def list_asset_host_ports(cursor, host: str) -> list[dict]:
    """同主机的全部端口资产行（端口概览展开用）。"""
    if cursor is None:
        return []
    cols = ", ".join(_ASSET_LIB_COLUMNS)
    cursor.execute(
        f"SELECT {cols} FROM asset_library WHERE host = %s ORDER BY port",
        (host.strip().lower(),),
    )
    return [_row_to_asset(r) for r in cursor.fetchall()]


def get_asset_library_detail(cursor, host: str, port: int, scheme: str) -> dict | None:
    """资产详情画像：基础行 + URL 明细 + 指纹/类别 + ICP + 漏洞命中 + 任务时间线。"""
    if cursor is None:
        return None
    host = host.strip().lower()
    cols = ", ".join(_ASSET_LIB_COLUMNS)
    cursor.execute(
        f"SELECT {cols} FROM asset_library "
        "WHERE host = %s AND port = %s AND scheme = %s",
        (host, port, scheme),
    )
    row = cursor.fetchone()
    if not row:
        return None
    detail = _row_to_asset(row)

    # URL 明细（去重）
    cursor.execute("""
        SELECT DISTINCT ON (url) url, title, template_id, engine, discovered_at
        FROM discovered_assets
        WHERE lower(host) = %s AND port = %s AND lower(scheme) = %s
        ORDER BY url, discovered_at DESC
        LIMIT 200
    """, (host, port, scheme))
    detail["urls"] = [dict(zip(("url", "title", "template_id", "engine", "discovered_at"), r))
                      for r in cursor.fetchall()]

    # 指纹与类别
    cursor.execute("""
        SELECT DISTINCT pt.tags, pt.category, COUNT(*) AS cnt
        FROM discovered_assets da JOIN poc_templates pt ON pt.template_id = da.template_id
        WHERE lower(da.host) = %s AND da.port = %s AND lower(da.scheme) = %s
          AND pt.tags IS NOT NULL AND pt.tags <> ''
        GROUP BY pt.tags, pt.category ORDER BY cnt DESC
    """, (host, port, scheme))
    detail["fingerprint_rows"] = [dict(zip(("fingerprint", "category", "count"), r))
                                  for r in cursor.fetchall()]

    # ICP 明细（IP 或域名关联）
    cursor.execute("""
        SELECT ip_address, domain, icp_number, source, icp_province,
               icp_api ->> 'company_name' AS company,
               COALESCE(icp_api ->> 'nature_name', icp_api ->> 'company_type') AS nature
        FROM icp_results
        WHERE lower(ip_address) = %s OR lower(domain) = %s
           OR %s LIKE '%%.' || lower(domain)
        ORDER BY queried_at DESC LIMIT 20
    """, (host, host, host))
    detail["icp_rows"] = [dict(zip(
        ("ip", "domain", "icp_number", "source", "province", "company", "nature"), r
    )) for r in cursor.fetchall()]

    # 漏洞命中（主机级）
    cursor.execute("""
        SELECT sr.matched_url, sr.severity, pt.name, sr.scanned_at
        FROM host_results hr
        JOIN scan_results sr
          ON sr.task_id = hr.task_id AND sr.template_id = hr.template_id
         AND lower((regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]) = lower(hr.host)
        JOIN poc_templates pt ON pt.template_id = sr.template_id
        WHERE lower(hr.host) = %s
        ORDER BY sr.scanned_at DESC LIMIT 50
    """, (host,))
    detail["vulns"] = [dict(zip(("url", "severity", "template_name", "scanned_at"), r))
                       for r in cursor.fetchall()]

    # 任务时间线
    cursor.execute("""
        SELECT st.task_id, st.task_type, st.status, st.started_at, st.completed_at
        FROM scan_tasks st
        JOIN discovered_assets da ON da.task_id = st.task_id
        WHERE lower(da.host) = %s AND da.port = %s AND lower(da.scheme) = %s
        GROUP BY st.task_id, st.task_type, st.status, st.started_at, st.completed_at
        ORDER BY st.started_at DESC LIMIT 20
    """, (host, port, scheme))
    detail["tasks"] = [dict(zip(
        ("task_id", "task_type", "status", "started_at", "completed_at"), r
    )) for r in cursor.fetchall()]

    return detail


def insert_icp_enrich_results(cursor, task_id: str, entries: list[dict]) -> int:
    """ICP 补全结果入库（同 run 内同 (ip, domain) 覆盖更新）。

    entries: [{"ip": str|None, "domain": str|None, "icp_number": str|None,
               "icp_api": dict|None, "source": str}]
    至少 icp_number 或 icp_api 之一非空才写入；icp_province 自动推导。
    """
    if cursor is None or not entries:
        return 0
    from psycopg2.extras import execute_values

    from ..utils.system_category import province_from_icp

    rows = []
    for e in entries:
        icp_number = e.get("icp_number") or None
        icp_api = e.get("icp_api") or None
        if not icp_number and not icp_api:
            continue
        rows.append((
            str(uuid.uuid4()), task_id,
            e.get("ip") or None,
            e.get("domain") or "",
            icp_number,
            e.get("source", "aizhan"),
            json.dumps(icp_api) if icp_api else None,
            province_from_icp(icp_number),
        ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO icp_results
            (icp_result_id, task_id, ip_address, domain, icp_number, source, icp_api, icp_province)
        VALUES %s
        ON CONFLICT (task_id, ip_address, domain) DO UPDATE SET
            icp_number = EXCLUDED.icp_number,
            icp_api = EXCLUDED.icp_api,
            icp_province = EXCLUDED.icp_province,
            queried_at = NOW()
    """, rows, page_size=200)
    return cursor.rowcount


def mark_assets_icp_checked(cursor, hosts: list[str]) -> int:
    """标记一批主机「ICP 已查询过」（无论是否查到备案号）。

    供 ICP 补全在主机查询完成后调用；下次补全（only_missing）据此过滤。
    """
    if cursor is None or not hosts:
        return 0
    cursor.execute(
        "UPDATE asset_library SET icp_checked_at = NOW() WHERE host = ANY(%s)",
        (list(hosts),),
    )
    return cursor.rowcount


def list_asset_library_hosts(cursor, only_missing: bool = True,
                             vuln_only: bool = False, category: str = "",
                             province: str = "", limit: int | None = None,
                             exclude_hosts: set[str] | None = None) -> list[str]:
    """资产库待查 ICP 的唯一主机列表（host 级去重，避免同 IP 多端口重复查询）。

    vuln_only=True 时仅取有漏洞命中的主机（默认补全范围：有漏洞且无备案）。
    """
    if cursor is None:
        return []
    where: list[str] = []
    params: list = []
    where.append("host <> '0.0.0.0'")  # 无效解析产物，跳过
    if only_missing:
        # 无备案且未查过（查过但无备案的主机带 icp_checked_at 标记，不再反复查询）
        where.append("icp_number IS NULL AND icp_checked_at IS NULL")
    if vuln_only:
        where.append("vuln_count > 0")
    if category:
        where.append("category = %s")
        params.append(category)
    if province:
        where.append("icp_province = %s")
        params.append(province)
    if exclude_hosts:
        where.append("host != ALL(%s)")
        params.append(sorted(exclude_hosts))
    where_clause = ("WHERE " + " AND ".join(where)) if where else ""
    sql = (
        f"SELECT DISTINCT host FROM asset_library {where_clause} "
        "ORDER BY host"
    )
    if limit:
        sql += " LIMIT %s"
        params.append(limit)
    cursor.execute(sql, params)
    return [r[0] for r in cursor.fetchall()]
