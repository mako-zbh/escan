# Phase 03: 性能收尾 - Context

**Gathered:** 2026-12-11
**Source:** 审计 notes/project-optimization-audit.md 剩余 P-H4 与 P-M 级项（Phase01/02 已闭环 P-H1/2/3 与 P-M4）

<domain>
## Phase Boundary

高频路径的性能修复：asset_library 全量重建、数据保留策略、stats 缓存、FOFA 连接复用、导出内存上限、trigram 索引。不改 API 响应形状（前端零改动）。

不做：keyset 分页（改 API 契约）、文件缓存重构（DB 已是主路径）、intel sync 批量 commit（有意为之）。

</domain>

<decisions>
## Implementation Decisions

### P-H4 refresh_asset_library（唯一剩余 HIGH）
- **D1:** 扫描完成路径不再默认触发全量正则 join 重建；改为配置开关 `ASSET_LIB_REFRESH_ON_SCAN`（默认 false）。每小时 maintenance 定时刷新保留（页面数据最多延迟 1 小时）。
- **D2:** 不重写聚合 SQL 本身（行为风险大于收益）；仅当开关打开时才走扫描完成触发。

### 数据保留
- **D3:** 新增 `DATA_RETENTION_DAYS`（默认 0 = 关闭）。>0 时 maintenance 每小时执行 `prune_old_scan_data`：按 scan_tasks.started_at 识别过期任务，先删子表（scan_results/discovered_assets/host_results/icp_results/template_scan_coverage/scan_logs by task_id）再删 scan_tasks。保守默认关闭。

### stats 与导出
- **D4:** `/api/stats` 加 30s 进程内 TTL 缓存（time.monotonic，无锁单飞可简化为双检）。
- **D5:** 漏洞导出加行数上限 `EXPORT_MAX_ROWS`（默认 50000），并在 CSV 首行加注释提示截断；不做流式改造（上限已消除内存风险，改动最小）。

### FOFA 连接复用
- **D6:** fofa.py 官方 API 与代理路径改用模块级 `requests.Session()`（连接池复用）；proxy_guard 用法与超时/重试不变。

### 索引
- **D7:** 追加一条 migration：`CREATE EXTENSION IF NOT EXISTS pg_trgm` + `scan_results.matched_url` 与 `poc_templates.name` 的 trgm gin 索引（ILIKE '%x%' 加速）。pg_trgm 不可用时迁移要容错（DO 块捕获）。

</decisions>

<canonical_refs>
## Canonical References

- `escan/database/dao/asset_library.py` — refresh_asset_library 现状
- `escan/web/routes/stats.py`、`escan/web/routes/vulnerabilities.py` — stats/export
- `escan/pipeline/fofa.py` — requests 调用点
- `escan/database/models.py` — MIGRATIONS 追加规范（schema v10 之后）
- `escan/pipeline/maintenance.py` — 定时清理现状
</canonical_refs>

<deferred>
## Deferred Ideas

- keyset 分页 + 前端适配
- refresh_asset_library 增量化（按触碰 host 重建）
</deferred>
