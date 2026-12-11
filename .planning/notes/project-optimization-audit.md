---
title: 全项目优化方向调研（三维度审计归档）
date: 2026-12-11
context: 三个并行调研 agent 的完整发现：性能与规模 / 代码可维护性 / 工程质量。所有 file:line 证据在此归档，后续重构与排期以此为依据。
---

# eScan 全项目优化方向调研

调研方式：3 个并行 Explore agent，分别覆盖性能、可维护性、工程质量。交叉结论：三线焦点汇聚于 `orchestrator.py` 与 `dao.py`。

## 优先级总览

```
快赢批(独立) → 测试防线 → 核心解耦重构 → 管线并行化 → mypy 严格化
                    └─ 拆 1450 行前必须先有测试；并行化依赖拆分后的干净接口
```

---

## 一、性能与规模

### HIGH

**P-H1. 连接池耗尽被当作池死掉 → 全局 10s 黑障 + 静默丢数据**
- `escan/database/connection.py:137-152` — `get_connection()` 捕获*任何* `getconn()` 异常并调用 `mark_pool_failed()`。psycopg2 `ThreadedConnectionPool` 在 maxconn=20 耗尽时立即抛 `PoolError`（connection.py:73），并发突发（SSE 日志流 + 逐条日志写 + API handler）会把整池打入 10s 退避（`_RETRY_INTERVAL`，connection.py:31），期间所有 `get_cursor()` yield `None` → 日志/结果静默丢弃。
- 修法：区分 `PoolError` 与 `OperationalError`；加有界 checkout 等待和 `statement_timeout`。

**P-H2. 异步 SSE 生成器内做同步 DB I/O，饿死 event loop**
- `escan/web/sse.py:205-220` — `sse_log_generator` 在 async 生成器内同步执行 `get_cursor()` + `get_scan_logs()`，阻塞唯一 uvicorn event loop（所有 SSE 客户端 + async 路由）整个 connect+query 时长。
- 修法：历史查询走 `run_in_executor`/threadpool。

**P-H3. 管线全串行**
- Step 1: `orchestrator.py:204` `for filepath in yaml_files:` — 逐模板查 FOFA/Hunter；每查询 `FOFA_DELAY=2.5s`+抖动（fofa.py:41-56）+ 3s 间隔 sleep（fofa.py:468-471）+ 180s 超时×3 重试（fofa.py:389, utils/retry.py:36）+ 300s 熔断冷却（fofa.py:65-100）。数百模板 ⇒ 纯等待数小时到数天。
- Step 2: `orchestrator.py:412` — 每 template 一个 nuclei 子进程，串行；墙钟 = Σ(单模板扫描)。
- Step 4: `orchestrator.py:~700` — 模板串行；MIIT batch 被全局 `_miit_lock` 串行化（miit_icp.py:44-48），ip138 池仅 `ICP_THREADS=2`。
- 修法：Step 1/2/4 用有界 ThreadPoolExecutor 跨模板并行（nuclei 自身已有 `-c 20` 内部并发）。

**P-H4. `refresh_asset_library` 全表正则 join，每次扫描完成 + 每小时执行**
- `dao.py:862-880`（`vuln_agg`: 每个 `scan_results` 行 × `host_results` 做 `regexp_match`），在每次扫描完成（orchestrator.py:1339-1352）和每小时（app.py:29-31,83-93, maintenance.py:57）执行。大库上 O(N·M) CPU — 与已移除的 MV 同类故障（models.py migration v10）。
- 修法：增量刷新（仅触碰的 host）或仅定时执行。

### MEDIUM

- **P-M1 表无保留策略** — `maintenance.py:57-59` 只清 `query_cache`+`scan_logs`(30d)。`discovered_assets`/`scan_results`/`icp_results`/`host_results`/`global_url_registry`/`intel_entries` 无限增长。→ TTL/按任务数修剪。
- **P-M2 内存无界累积** — `orchestrator.py:417` `all_lines`（全部漏洞行）、`orchestrator.py:1287-1295` 全量资产集；`vulnerabilities.py:67-104` 导出整个结果集进 CSV 字符串无 LIMIT。→ 流式写/导出。
- **P-M3 `/api/stats` = 6 个全表 `COUNT(*)` + severity GROUP BY**（dao.py:920-945, stats.py:38-42）— 百万行表顺序扫描。→ 缓存计数或 `pg_class.reltuples` 估算。
- **P-M4 逐条日志一次 DB 往返** — `orchestrator.py:54-66` 每条日志新开池连接+commit；nuclei 每行 stderr 触发（orchestrator.py:467-470, nuclei.py:99-108）；命中事件也触发。→ 日志批量/单写线程。
- **P-M5 漏洞列表 COUNT 带 `ILIKE '%…%'` + 全表 ICP EXISTS**（routes/_common.py:96-118, vulnerabilities.py:39-45）— 无 trigram/表达式索引；OFFSET 可到 100000。→ pg_trgm 索引 + keyset 分页。
- **P-M6 文件缓存每模板重写整个 `scanned.json`**（cache.py:43-49,82-97）— 增量扫描时 O(N) 读改写每查询。→ 按 key 分文件或仅 DB。
- **P-M7 FOFA 官方 API 裸 `requests.get` 无 Session，timeout=180**（fofa.py:333-343）— 无连接复用；叠加重试/限速最坏 ≈14 分钟/查询。

### LOW

- `scans.py:330-345` `resume_scan` 未设 `_thread_kinds` → 绕过 `_check_concurrency`；registry 字典无锁（_common.py:14-17）。
- `checkpoint.py:113-121` + `orchestrator.py:~826` — step4 每模板完成标记 = 文件 load+save **和** DB（2 往返/模板）。
- `ai_backfill.py:96-110` 串行 DeepSeek 调用，180s×4 超时 — 慢但有限速；`_cache` dict 无界但小。
- intel sync 逐条 commit（sync.py:60-70）是有意为之（避免长事务）— 可接受。
- 前端 `queries.ts:78-87`（5s 任务轮询）、`:117-124`（2s intel 轮询）；列表均服务端分页，无无界渲染。

---

## 二、代码可维护性

### HIGH

**M-H1. `orchestrator.py`（1450 行）混 6 种职责**
- Step 业务体（`run_categorized_step1-4` L370–926）、DB 进度 + SSE/日志上报（`_log_scan_event` L48, `_update_task_step` L928）、断点续扫状态机（`_resolve_resume_or_new` L1009, `_count_existing_*` L962–998）、引擎分发（`_resolve_query_fn` L105）、查询/资产构造（`_build_region_clause` L91, `_collect_categorized_assets` L209）、停止信号处理（L80–88）。
- 代价：改任何 step 都要重审 1450 行；上报逻辑与业务流纠缠。
- 拆法：`pipeline/steps/{step1..step4}.py` + `pipeline/resume.py` + `pipeline/reporting.py` + `pipeline/engines.py`。

**M-H2. ICP 子系统散乱 + 命名冲突式重复**
- `icp.py`(428 行) 与 `miit_icp.py` 均定义 `format_output`/`batch_query_icp`/`enrich_icp_with_api`（icp.py L285/320/350 vs miit_icp.py L163/211/216）— 两套平行结果管线。
- `icp_enrich.py` 重抄了 fofa.py 的熔断器（`_throttle/_note_failure/_wait_cooldown/_note_success` L44–83 ≈ fofa.py L34–97），并 import icp.py 私有 `_build_session`（L29）。
- `icp_query/` 为 vendored 三方代码，flat imports（`from mlog import logger`, ymicp.py L15）靠 `sys.path` 注入接入（miit_icp.py L28–33），且向包内写 `logs/`+`model_data/`。
- 拆法：统一 `pipeline/icp/` 包 — `sources.py`（ip138/aizhan/api）、`miit.py` 包 vendored 适配器、共享 `ratelimit.py`、单一 facade。

**M-H3. 路由裸 SQL 绕过 dao + pipeline↔web 循环依赖**
- 路由内 `cur.execute`：`templates.py`×13、`scans.py`×7、`vulnerabilities.py`×3、`tasks.py`/`intel.py`/`_common.py`/`stats.py`；`_common.py:137` 甚至 UPDATE `scan_tasks`。
- pipeline 反向 import `web.sse`（orchestrator.py:71, icp_enrich.py:96）靠 lazy import 躲循环。
- 拆法：路由 SQL 移入 `database/dao/`；引入中立 `events.py` 总线，pipeline 不再 import web。

### MEDIUM

- **M-M1 `dao.py` 单文件 12 个领域**（templates L21, tasks L76, assets L151, results L216, icp L288, cache L336, dedup L383, checkpoint L444, coverage L476, logs L536, stats L649, asset library L703+）→ 拆 `dao/` 包按领域镜像。
- **M-M2 过期 config 快照** — `fofa.py:18` 模块级 import `FOFA_OFFICIAL_API` 且运行时读取（L530）— 热重载不生效，违反 config.get() 契约。其余模块级 import（`POC_DIR`/`OUTPUT_DIR`/`ROOT_DIR`，约 15 个文件）为稳定路径 — 文档标注允许。
- **M-M3 路由样板重复** — 分页 Query 三元组复制（templates.py:23-24, assets.py:23-24, tasks.py:22-23）；线程注册样板（`_scan_threads`/`_thread_kinds` + `threading.Thread`，scans.py:35-38,201-206，intel.py 镜像）。→ 抽分页 dependency + `_common.py` task-runner。
- **M-M4 print vs logger** — 94 处 `print()`；`intel/sync.py:19` 定义 print 版 logger 绕过 `logging_config`；`miit_icp.py:17` print 管线输出。

### LOW

- `intel/clean.py:54` 跨子系统 import agent 私有 `_extract_fingerprint_from_yaml` → YAML 指纹解析移 `utils/`。
- `cli.py`(575 行) 11 个 `cmd_*` 挤一个文件 → 按命令组拆。
- 前端基本合规（页面无裸 fetch，走 queries.ts hooks，Intel.tsx 经 `useIntelSyncStatus` 轮询）；仅 `types/index.ts`（387 行单文件）和 `Proxy.tsx`（453 行）可拆。

---

## 三、工程质量

### 测试覆盖（后端 24 文件 / ~232 测试 / ~450 断言）
- 覆盖良好：`agent/converter.py`(24 测试)、`utils/`(20/56)、FOFA 栈(store/throttle/proxy_auth/dedup)、intel(sources/store/clean/backfill)、`web/auth.py`(6)、API 路由含 scans/SSE(test_api 18, test_sse 7)、db 池热切换、checkpoint、proxy、安全修复。多为真实行为测试。
- **零覆盖**：`pipeline/orchestrator.py`(1450 行)、`database/dao.py`(1152 行)、`web/routes/{intel,templates,settings,stats,assets,config,public}.py`、`intel/{sync,review}.py`(部分)、`cli.py`。
- 前端：仅 `useSSEStream.test.tsx`；11 个页面/组件、`services/api.ts`、其余 3 个 SSE hook 均无测试。

### CI/CD 与工具链
- `.github/workflows/ci.yml` 存在且扎实：uv lock 检查、requirements.txt 漂移 diff、ruff、mypy、pytest、前端 lint+build。无 pre-commit。
- ruff 已配置（E4/E7/E9/F/I/UP/B），但忽略 E501/BLE001/S110/S112（盲捕获宽免 — 有意为之）。
- mypy `files=["escan"]` 但无 `disallow_untyped_defs` → 未注解函数不受检。
- 前端 `strict: true` + noUnusedLocals/Parameters + eslint 10；src 内 **0 处** `@ts-ignore`/`as any` — 优秀。

### 部署/运维
- `docker-entrypoint.sh`：`set -e` + PG 等待循环(30 次)，fail-fast 良好。Dockerfile 无 `HEALTHCHECK`（compose 仅对 DB pg_isready）。
- 迁移：`database/models.py` MIGRATIONS **仅前进**无回滚路径；`init_db.py` 用 print()；全项目无备份/恢复方案。

### 错误处理与日志
- 111 处 `except Exception`（除 vendored icp_query）；bare `except:` 仅在 vendored 内；未发现无日志的 `except Exception: pass`。322 处 logger vs **93 处 print()**（集中在 cli.py 71、web/launcher.py 12、intel/clean.py 4）。
- `logging_config.py`：RotatingFileHandler 5MB×5 — 足够。

### 依赖与类型
- 后端：pyproject 有少量浮动 pin，但 uv.lock + 导出精确 pin 的 requirements.txt + CI 漂移检查 — 良好。前端全 `^` 浮动，依赖较新（React 19.2, eslint 10）。
- 类型注解比例：`dao.py` 31/41(~76%)、`routes/scans.py` 11/13(~85%)、`orchestrator.py` 14/24(~58%)。mypy 不强制剩余部分。

### 工程质量 Top3
1. 给 orchestrator + dao 补测试（2600 行无测试核心）。
2. 迁移回滚 + 应用 HEALTHCHECK + 备份方案。
3. 按模块开启 `disallow_untyped_defs` 让既有类型注解生效。

---

## 建议动工顺序

1. **快赢批**（独立、可立即修）：池错误区分 / SSE 移出 event loop / 日志批量写 / fofa 配置契约 / resume 并发漏洞
2. **测试防线**：orchestrator+dao 集成测试 harness（fake PG）
3. **核心解耦**：orchestrator 拆 steps/resume/reporting/engines + 事件总线 + dao 领域化
4. **管线并行化**（seed）：有界线程池跨模板并行 Step 1/2/4
5. **mypy 严格化**：按模块渐进 disallow_untyped_defs
