---
phase: 03-perf-cleanup
plan: 01
wave: 1
depends_on: []
files_modified:
  - escan/database/dao/asset_library.py（调用方）/ orchestrator 完成路径
  - escan/pipeline/maintenance.py
  - escan/web/routes/stats.py / vulnerabilities.py
  - escan/pipeline/fofa.py
  - escan/database/models.py
autonomous: true
---

# Plan 01：性能收尾（P-H4 + P-M1/3/5/7/2 部分）

## 任务

### t1 扫描完成不再默认全量重建资产库（P-H4）
- 找到扫描完成触发 `refresh_asset_library` 的调用点（原 orchestrator.py:1339-1352 迁移后位置，grep `refresh_asset_library`）
- 改为：`config.getbool("ASSET_LIB_REFRESH_ON_SCAN", "false")` 为 true 才触发；每小时 maintenance 调用保留不动
- settings_fields 加开关字段（bool 类型按现有字段样式）

### t2 数据保留策略（P-M1）
- `maintenance.py` 新增 `prune_old_scan_data(cursor, retain_days)`：过期任务（started_at < now-retain_days）先删子表 by task_id（scan_results/discovered_assets/host_results/icp_results/template_scan_coverage/checkpoint_snapshots/scan_logs），再删 scan_tasks；返回删除任务数
- 每小时 maintenance 中在 `DATA_RETENTION_DAYS > 0` 时执行（默认 0 关闭）
- dao/tasks.py 或 maintenance 内实现均可（SQL 形状加进 test_dao 锚点旁的新测试）
- settings_fields 加 int 字段

### t3 /api/stats 30s TTL 缓存（P-M3）
- routes/stats.py 模块级 `_stats_cache: tuple[float, dict] | None`，命中未过期直接返回；无 DB/空结果不缓存

### t4 漏洞导出行数上限（P-M2）
- routes/vulnerabilities.py export：SQL 加 LIMIT `config.getint("EXPORT_MAX_ROWS", "50000")`；CSV 末尾若被截断加一行说明注释行

### t5 FOFA Session 复用（P-M7）
- fofa.py 模块级 `_SESSION = requests.Session()`；官方 API 与代理 `requests.get` 全部替换 `_SESSION.get`；proxies/timeout 参数不变

### t6 trigram 索引 migration（P-M5 索引部分）
- models.py MIGRATIONS 追加 `(11, "pg_trgm 扩展 + ILIKE 加速索引", ...)`：
  - DO 块容错创建 `CREATE EXTENSION IF NOT EXISTS pg_trgm`（不可用时 NOTICE 不中断）
  - `scan_results.matched_url`、`poc_templates.name` 建 `gin (col gin_trgm_ops)`（IF NOT EXISTS）

## 验收
- `uv run pytest tests/ -q` 全绿（321 基线 + 新增：retention SQL 锚点、stats 缓存行为、export 截断、migration 版本号推进断言可并入现有迁移测试如有）
- ruff/mypy 干净
- 前端零改动（API 响应形状不变）
