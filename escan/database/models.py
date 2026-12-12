"""数据库 DDL — 建表 + 迁移系统。

用法:
    from ..database.connection import get_cursor
    with get_cursor() as cur:
        init_db(cur)    # 创建所有表
        migrate(cur)    # 增量迁移
"""

from ..logging_config import get_logger

logger = get_logger("database.models")

# --- 迁移列表: (version, description, sql) ---

MIGRATIONS = [
    (1, "Initial schema: 8 tables", """
-- 1. POC 模板（精简：仅 id + name + severity）
CREATE TABLE IF NOT EXISTS poc_templates (
    template_id  TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    severity     TEXT,
    tags         TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_poc_severity ON poc_templates(severity);
CREATE INDEX IF NOT EXISTS idx_poc_created  ON poc_templates(created_at DESC);

-- 2. 扫描任务
CREATE TABLE IF NOT EXISTS scan_tasks (
    task_id       UUID PRIMARY KEY,
    task_type     TEXT NOT NULL,
    engine        TEXT NOT NULL DEFAULT 'fofa',
    status        TEXT NOT NULL DEFAULT 'running',
    step1_assets  INTEGER DEFAULT 0,
    step2_vulns   INTEGER DEFAULT 0,
    step3_hosts   INTEGER DEFAULT 0,
    step4_icp     INTEGER DEFAULT 0,
    output_dir    TEXT,
    error_message TEXT,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_tasks_type    ON scan_tasks(task_type);
CREATE INDEX IF NOT EXISTS idx_tasks_status  ON scan_tasks(status);
CREATE INDEX IF NOT EXISTS idx_tasks_started ON scan_tasks(started_at DESC);

-- 3. 发现资产
CREATE TABLE IF NOT EXISTS discovered_assets (
    asset_id      UUID PRIMARY KEY,
    task_id       UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    template_id   TEXT NOT NULL REFERENCES poc_templates(template_id) ON DELETE CASCADE,
    url           TEXT NOT NULL,
    host          TEXT,
    port          INTEGER,
    scheme        TEXT DEFAULT 'http',
    title         TEXT,
    engine        TEXT NOT NULL DEFAULT 'fofa',
    query_used    TEXT,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(task_id, template_id, url)
);
CREATE INDEX IF NOT EXISTS idx_assets_task     ON discovered_assets(task_id);
CREATE INDEX IF NOT EXISTS idx_assets_template ON discovered_assets(template_id);
CREATE INDEX IF NOT EXISTS idx_assets_host     ON discovered_assets(host);
CREATE INDEX IF NOT EXISTS idx_assets_url      ON discovered_assets(url);
CREATE INDEX IF NOT EXISTS idx_assets_engine   ON discovered_assets(engine);

-- 4. 扫描结果
CREATE TABLE IF NOT EXISTS scan_results (
    result_id    UUID PRIMARY KEY,
    task_id      UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    template_id  TEXT NOT NULL REFERENCES poc_templates(template_id) ON DELETE CASCADE,
    asset_id     UUID REFERENCES discovered_assets(asset_id) ON DELETE SET NULL,
    protocol     TEXT,
    severity     TEXT,
    matched_url  TEXT NOT NULL,
    raw_line     TEXT,
    scanned_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_results_task     ON scan_results(task_id);
CREATE INDEX IF NOT EXISTS idx_results_template ON scan_results(template_id);
CREATE INDEX IF NOT EXISTS idx_results_asset    ON scan_results(asset_id);
CREATE INDEX IF NOT EXISTS idx_results_severity ON scan_results(severity);
CREATE INDEX IF NOT EXISTS idx_results_scanned  ON scan_results(scanned_at DESC);

-- 5. ICP 备案
CREATE TABLE IF NOT EXISTS icp_results (
    icp_result_id UUID PRIMARY KEY,
    task_id       UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    ip_address    TEXT,
    domain        TEXT,
    icp_number    TEXT,
    source        TEXT NOT NULL DEFAULT 'aizhan',
    icp_api       JSONB,
    queried_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_icp_task      ON icp_results(task_id);
CREATE INDEX IF NOT EXISTS idx_icp_ip        ON icp_results(ip_address);
CREATE INDEX IF NOT EXISTS idx_icp_domain    ON icp_results(domain);
CREATE INDEX IF NOT EXISTS idx_icp_number    ON icp_results(icp_number);

-- 6. 查询缓存
CREATE TABLE IF NOT EXISTS query_cache (
    query_hash   TEXT PRIMARY KEY,
    query_string TEXT NOT NULL,
    engine       TEXT NOT NULL DEFAULT 'fofa',
    assets       JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cache_expires ON query_cache(expires_at);
CREATE INDEX IF NOT EXISTS idx_cache_engine  ON query_cache(engine);

-- 7. 去重索引
CREATE TABLE IF NOT EXISTS dedup_index (
    template_id TEXT PRIMARY KEY REFERENCES poc_templates(template_id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    tags        TEXT,
    cve_list    JSONB DEFAULT '[]'::jsonb,
    method      TEXT DEFAULT 'GET',
    path        TEXT,
    fofa_hash   TEXT,
    path_hash   TEXT,
    file_path   TEXT,
    indexed_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_dedup_cve       ON dedup_index USING gin(cve_list);
CREATE INDEX IF NOT EXISTS idx_dedup_fofa_hash ON dedup_index(fofa_hash);
CREATE INDEX IF NOT EXISTS idx_dedup_path_hash ON dedup_index(path_hash);

-- 8. 迁移版本
CREATE TABLE IF NOT EXISTS schema_version (
    version     INTEGER PRIMARY KEY,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    description TEXT
);
"""),

(2, "Add dedup constraints + host_results table", """
-- scan_results 去重：同一任务同一模板同一 URL 不重复
CREATE UNIQUE INDEX IF NOT EXISTS idx_results_dedup
    ON scan_results(task_id, template_id, matched_url);

-- Step 3 主机提取结果表
CREATE TABLE IF NOT EXISTS host_results (
    host_result_id UUID PRIMARY KEY,
    task_id        UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    template_name  TEXT NOT NULL,
    host           TEXT NOT NULL,
    is_ip          BOOLEAN DEFAULT false,
    extracted_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE(task_id, template_name, host)
);
CREATE INDEX IF NOT EXISTS idx_host_results_task     ON host_results(task_id);
CREATE INDEX IF NOT EXISTS idx_host_results_template ON host_results(template_name);
CREATE INDEX IF NOT EXISTS idx_host_results_host     ON host_results(host);

-- icp_results 去重：同一任务同一 IP+域名 不重复
CREATE UNIQUE INDEX IF NOT EXISTS idx_icp_dedup
    ON icp_results(task_id, ip_address, domain);
"""),

(3, "Add checkpoint_snapshots for scan resume", """
CREATE TABLE IF NOT EXISTS checkpoint_snapshots (
    task_id      UUID PRIMARY KEY REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    output_dir   TEXT NOT NULL,
    scan_type    TEXT NOT NULL,
    engine       TEXT NOT NULL DEFAULT 'fofa',
    state        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""),

(4, "Schema refinement: coverage, ICP stats, URL registry, FOFA linking, materialized views", """
-- === Part 1: ALTER existing tables ===

ALTER TABLE poc_templates
    ADD COLUMN IF NOT EXISTS file_path TEXT,
    ADD COLUMN IF NOT EXISTS fofa_query TEXT,
    ADD COLUMN IF NOT EXISTS api_truncated BOOLEAN DEFAULT FALSE;

ALTER TABLE scan_tasks
    ADD COLUMN IF NOT EXISTS total_templates INTEGER DEFAULT 0,
    ADD COLUMN IF NOT EXISTS templates_with_hits INTEGER DEFAULT 0;

ALTER TABLE discovered_assets
    ADD COLUMN IF NOT EXISTS url_hash TEXT,
    ADD COLUMN IF NOT EXISTS response_status INTEGER;

ALTER TABLE host_results
    ADD COLUMN IF NOT EXISTS template_id TEXT;

ALTER TABLE query_cache
    ADD COLUMN IF NOT EXISTS template_id TEXT,
    ADD COLUMN IF NOT EXISTS result_count INTEGER,
    ADD COLUMN IF NOT EXISTS truncated BOOLEAN DEFAULT FALSE;

-- === Part 2: New tables ===

CREATE TABLE IF NOT EXISTS template_scan_coverage (
    coverage_id      UUID PRIMARY KEY,
    task_id          UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    template_id      TEXT NOT NULL REFERENCES poc_templates(template_id) ON DELETE CASCADE,
    has_assets       BOOLEAN NOT NULL DEFAULT FALSE,
    asset_count      INTEGER NOT NULL DEFAULT 0,
    was_scanned      BOOLEAN NOT NULL DEFAULT FALSE,
    hits_found       INTEGER NOT NULL DEFAULT 0,
    hosts_extracted  INTEGER NOT NULL DEFAULT 0,
    icp_queried      BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE(task_id, template_id)
);
CREATE INDEX IF NOT EXISTS idx_coverage_task ON template_scan_coverage(task_id);
CREATE INDEX IF NOT EXISTS idx_coverage_template ON template_scan_coverage(template_id);
CREATE INDEX IF NOT EXISTS idx_coverage_was_scanned ON template_scan_coverage(was_scanned);

CREATE TABLE IF NOT EXISTS template_icp_stats (
    icp_stats_id         UUID PRIMARY KEY,
    task_id              UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    template_id          TEXT NOT NULL REFERENCES poc_templates(template_id) ON DELETE CASCADE,
    ips_queried          INTEGER NOT NULL DEFAULT 0,
    ips_with_data        INTEGER NOT NULL DEFAULT 0,
    domains_found        INTEGER NOT NULL DEFAULT 0,
    domains_with_icp     INTEGER NOT NULL DEFAULT 0,
    icp_api_supplement   INTEGER NOT NULL DEFAULT 0,
    UNIQUE(task_id, template_id)
);
CREATE INDEX IF NOT EXISTS idx_icp_stats_task ON template_icp_stats(task_id);
CREATE INDEX IF NOT EXISTS idx_icp_stats_template ON template_icp_stats(template_id);

CREATE TABLE IF NOT EXISTS global_url_registry (
    url_hash        TEXT PRIMARY KEY,
    canonical_url   TEXT NOT NULL,
    first_seen_task UUID REFERENCES scan_tasks(task_id) ON DELETE SET NULL,
    first_seen_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    template_count  INTEGER NOT NULL DEFAULT 1,
    last_seen_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_url_registry_first_task ON global_url_registry(first_seen_task);
CREATE INDEX IF NOT EXISTS idx_url_registry_template_count ON global_url_registry(template_count DESC);

-- === Part 3: New indexes on modified columns ===

CREATE INDEX IF NOT EXISTS idx_poc_fofa_query ON poc_templates(fofa_query);
CREATE INDEX IF NOT EXISTS idx_assets_url_hash ON discovered_assets(url_hash);
CREATE INDEX IF NOT EXISTS idx_host_results_template_id ON host_results(template_id);
CREATE INDEX IF NOT EXISTS idx_cache_template ON query_cache(template_id);
CREATE INDEX IF NOT EXISTS idx_cache_truncated ON query_cache(truncated);

-- === Part 4: Materialized views ===

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_task_summary AS
SELECT
    t.task_id, t.task_type, t.engine, t.status, t.started_at, t.completed_at,
    t.total_templates, t.templates_with_hits,
    COUNT(DISTINCT da.template_id) FILTER (WHERE da.asset_id IS NOT NULL) AS templates_with_assets,
    COUNT(DISTINCT da.asset_id) AS total_assets,
    COUNT(DISTINCT da.url_hash) AS unique_urls,
    COUNT(DISTINCT sr.result_id) AS total_vulnerabilities,
    COUNT(DISTINCT hr.host) AS unique_hosts,
    COUNT(DISTINCT icp.icp_result_id) AS total_icp_entries,
    COUNT(DISTINCT tsc.template_id) FILTER (WHERE tsc.was_scanned AND tsc.hits_found = 0) AS templates_scanned_no_hits,
    COUNT(DISTINCT tsc.template_id) FILTER (WHERE NOT tsc.was_scanned AND tsc.has_assets) AS templates_with_assets_not_scanned
FROM scan_tasks t
LEFT JOIN discovered_assets da ON da.task_id = t.task_id
LEFT JOIN scan_results sr ON sr.task_id = t.task_id
LEFT JOIN host_results hr ON hr.task_id = t.task_id
LEFT JOIN icp_results icp ON icp.task_id = t.task_id
LEFT JOIN template_scan_coverage tsc ON tsc.task_id = t.task_id
GROUP BY t.task_id;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_template_effectiveness AS
SELECT
    pt.template_id, pt.name, pt.severity, pt.fofa_query,
    COUNT(DISTINCT tsc.task_id) AS tasks_scanned,
    SUM(tsc.asset_count) AS total_assets_found,
    SUM(tsc.hits_found) AS total_hits,
    CASE WHEN SUM(tsc.asset_count) > 0
         THEN ROUND(SUM(tsc.hits_found)::NUMERIC / SUM(tsc.asset_count) * 100, 1)
         ELSE 0
    END AS hit_rate_pct
FROM poc_templates pt
LEFT JOIN template_scan_coverage tsc ON tsc.template_id = pt.template_id
GROUP BY pt.template_id, pt.name, pt.severity, pt.fofa_query
ORDER BY total_hits DESC;

CREATE MATERIALIZED VIEW IF NOT EXISTS mv_cross_template_urls AS
SELECT
    gur.url_hash, gur.canonical_url, gur.template_count,
    gur.first_seen_at, gur.last_seen_at,
    array_agg(DISTINCT da.template_id ORDER BY da.template_id) AS template_ids
FROM global_url_registry gur
JOIN discovered_assets da ON da.url_hash = gur.url_hash
WHERE gur.template_count > 1
GROUP BY gur.url_hash, gur.canonical_url, gur.template_count, gur.first_seen_at, gur.last_seen_at
ORDER BY gur.template_count DESC;
"""),

(5, "Add scan_logs table + current_step on scan_tasks", """
CREATE TABLE IF NOT EXISTS scan_logs (
    id          BIGSERIAL PRIMARY KEY,
    task_id     UUID NOT NULL REFERENCES scan_tasks(task_id) ON DELETE CASCADE,
    step        INTEGER,
    level       TEXT NOT NULL DEFAULT 'INFO',
    message     TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scan_logs_task ON scan_logs(task_id, created_at);

ALTER TABLE scan_tasks
    ADD COLUMN IF NOT EXISTS current_step INTEGER DEFAULT 0;
"""),

(6, "Add template_id + asset_id to icp_results for direct linkage", """
ALTER TABLE icp_results
    ADD COLUMN IF NOT EXISTS template_id TEXT,
    ADD COLUMN IF NOT EXISTS asset_id UUID REFERENCES discovered_assets(asset_id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_icp_template_id ON icp_results(template_id);
CREATE INDEX IF NOT EXISTS idx_icp_asset_id ON icp_results(asset_id);
"""),

(7, "Add dedup query index on discovered_assets", """
CREATE INDEX IF NOT EXISTS idx_assets_dedup_key
    ON discovered_assets(lower(host), port, lower(scheme));
"""),

(8, "Composite indexes for hot query paths", """
-- host_results: 漏洞列表的 EXISTS/LATERAL 子查询高频走 (task_id, template_id, host)
-- 原 idx_host_results_task/template/host 为单列索引，EXISTS 关联查询无法高效走索引
CREATE INDEX IF NOT EXISTS idx_host_results_task_tpl_host
    ON host_results(task_id, template_id, host);

-- scan_logs: prune_old_scan_logs 按 created_at 时间清理，原 (task_id, created_at) 复合索引
-- 对纯时间过滤无效，需单列 created_at 索引
CREATE INDEX IF NOT EXISTS idx_scan_logs_created
    ON scan_logs(created_at);

-- scan_results: 漏洞列表 ORDER BY scanned_at DESC LIMIT 分页
-- 配合 task_id 过滤走 (task_id, scanned_at DESC) 复合索引
CREATE INDEX IF NOT EXISTS idx_results_task_scanned
    ON scan_results(task_id, scanned_at DESC);
"""),

(9, "Asset library classification (category / icp_province / asset_library)", """
-- 模板系统类型（由 info.tags 指纹按规则自动分类，可人工 UPDATE 修正）
ALTER TABLE poc_templates ADD COLUMN IF NOT EXISTS category TEXT;
CREATE INDEX IF NOT EXISTS idx_poc_category ON poc_templates(category);

-- ICP 省份（由 icp_number 首字符推导）
ALTER TABLE icp_results ADD COLUMN IF NOT EXISTS icp_province TEXT;
CREATE INDEX IF NOT EXISTS idx_icp_province ON icp_results(icp_province);

-- 资产库：服务级资产（host+port+scheme），跨任务聚合 + 分类维度
CREATE TABLE IF NOT EXISTS asset_library (
    host            TEXT NOT NULL,
    port            INTEGER NOT NULL,
    scheme          TEXT NOT NULL DEFAULT 'http',
    title           TEXT,
    fingerprints    TEXT[] NOT NULL DEFAULT '{}',
    category        TEXT,
    engines         TEXT[] NOT NULL DEFAULT '{}',
    icp_number      TEXT,
    icp_company     TEXT,
    icp_province    TEXT,
    icp_nature      TEXT,
    template_count  INTEGER NOT NULL DEFAULT 0,
    url_count       INTEGER NOT NULL DEFAULT 0,
    task_count      INTEGER NOT NULL DEFAULT 0,
    vuln_count      INTEGER NOT NULL DEFAULT 0,
    severity_max    TEXT,
    first_seen_at   TIMESTAMPTZ,
    last_seen_at    TIMESTAMPTZ,
    PRIMARY KEY (host, port, scheme)
);
CREATE INDEX IF NOT EXISTS idx_asset_lib_category ON asset_library(category);
CREATE INDEX IF NOT EXISTS idx_asset_lib_province ON asset_library(icp_province);
CREATE INDEX IF NOT EXISTS idx_asset_lib_fingerprints ON asset_library USING gin(fingerprints);
CREATE INDEX IF NOT EXISTS idx_asset_lib_vulns ON asset_library(vuln_count DESC);
"""),

(10, "Drop unused materialized views (join explosion on large tables)", """
-- mv_task_summary 等三个物化视图无任何查询消费（仅被维护循环刷新），
-- 其六表 LEFT JOIN + COUNT(DISTINCT) 在资产量大时产生指数级中间结果，
-- 导致 REFRESH 失控（数分钟 CPU + 巨量临时文件，曾触发磁盘占满）。
-- 数据聚合已由 get_db_stats / asset_library 直接查询承担，故删除。
DROP MATERIALIZED VIEW IF EXISTS mv_task_summary;
DROP MATERIALIZED VIEW IF EXISTS mv_template_effectiveness;
DROP MATERIALIZED VIEW IF EXISTS mv_cross_template_urls;
"""),

(11, "Intel ingestion: intel_entries + intel_sync_state", """
-- 漏洞情报统一接入记账：每条来源条目一行，(source, source_id) 唯一，
-- 支撑增量同步（raw_hash 比对）、幂等重跑与人工审阅队列。
CREATE TABLE IF NOT EXISTS intel_entries (
  id SERIAL PRIMARY KEY,
  source TEXT NOT NULL,
  source_id TEXT NOT NULL,
  raw_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  title TEXT,
  cve TEXT,
  fingerprint TEXT,
  fofa_query TEXT,
  category TEXT,
  severity TEXT,
  template_id TEXT,
  error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  imported_at TIMESTAMPTZ,
  UNIQUE (source, source_id)
);
CREATE INDEX IF NOT EXISTS idx_intel_status ON intel_entries(status);
CREATE INDEX IF NOT EXISTS idx_intel_source ON intel_entries(source);

-- 各来源的增量游标（如 GitHub 最新 commit sha）
CREATE TABLE IF NOT EXISTS intel_sync_state (
  source TEXT PRIMARY KEY,
  cursor TEXT,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""),

(12, "ICP 查询完成标记：asset_library.icp_checked_at", """
-- 记录「备案已查询过」的时间（无论是否查到备案号）。
-- ICP 补全默认范围据此过滤：查过但无备案的资产不再反复查询。
ALTER TABLE asset_library ADD COLUMN IF NOT EXISTS icp_checked_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS idx_asset_lib_icp_checked ON asset_library(icp_checked_at);

-- 存量回填：已有备案记录的资产视为已查过
UPDATE asset_library SET icp_checked_at = NOW()
WHERE icp_number IS NOT NULL AND icp_number <> ''
  AND icp_checked_at IS NULL;
"""),

(13, "pg_trgm 扩展 + ILIKE 加速索引", """
-- 漏洞列表搜索 / 模板名搜索走 ILIKE '%x%'，大表上无法走 btree。
-- pg_trgm gin 索引可将其加速为索引扫描；扩展不可用（如托管 PG 未授权）时
-- 整体容错跳过（NOTICE 不中断迁移），模糊搜索回退顺序扫描。
DO $$
BEGIN
  CREATE EXTENSION IF NOT EXISTS pg_trgm;
  CREATE INDEX IF NOT EXISTS idx_scan_results_matched_url_trgm
    ON scan_results USING gin (matched_url gin_trgm_ops);
  CREATE INDEX IF NOT EXISTS idx_poc_templates_name_trgm
    ON poc_templates USING gin (name gin_trgm_ops);
EXCEPTION
  WHEN OTHERS THEN
    RAISE NOTICE 'pg_trgm 或 trigram 索引不可用，跳过: %', SQLERRM;
END
$$;
"""),

    (14, "回填 scan_results.severity：旧文本格式行 severity 恒空，按模板声明补齐", """
-- 背景：历史文本格式结果（resume/缓存重放）入库时 severity 为空，
-- 严重度筛选/统计对其不可见。nuclei 的观测严重度即模板声明严重度，
-- 从 poc_templates.severity 补齐（幂等：仅补 NULL 行）。
UPDATE scan_results sr
SET severity = pt.severity
FROM poc_templates pt
WHERE sr.template_id = pt.template_id
  AND sr.severity IS NULL
  AND pt.severity IS NOT NULL
"""),

(15, "资产指纹列：discovered_assets/asset_library 增加 components（技术组件）", """
-- 背景：资产按「实体×指纹」查重（同一 IP/主域下，指纹确凿相同才算同一资产），
-- 而 title 是唯一指纹证据且大量为空。hunter 官方 API 的 component 字段
-- （技术组件名列表）此前在解析时被丢弃——入库后随新扫描积累真实指纹。
-- 存量行为 NULL（历史数据指纹补不回来，仅靠 title 生效）。
ALTER TABLE discovered_assets ADD COLUMN IF NOT EXISTS components TEXT[] DEFAULT NULL;
ALTER TABLE asset_library ADD COLUMN IF NOT EXISTS components TEXT[] DEFAULT NULL;
"""),

]


def get_current_version(cursor) -> int:
    try:
        cursor.execute("SELECT COALESCE(MAX(version), 0) FROM schema_version")
        row = cursor.fetchone()
        return row[0] if row else 0
    except Exception:
        return 0


def init_db(cursor):
    """创建所有表（IF NOT EXISTS 安全重复执行）。"""
    for _v, _desc, sql in MIGRATIONS:
        cursor.execute(sql)
    logger.info("数据库表初始化完成")


def migrate(cursor):
    """增量迁移：只执行新版本。"""
    current = get_current_version(cursor)
    applied = 0
    for version, description, sql in MIGRATIONS:
        if version > current:
            cursor.execute(sql)
            cursor.execute(
                "INSERT INTO schema_version (version, description) VALUES (%s, %s)",
                (version, description),
            )
            logger.info("迁移 v%d: %s", version, description)
            applied += 1
    if applied == 0:
        logger.info("数据库已是最新版本 (v%d)", current)
