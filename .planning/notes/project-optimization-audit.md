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

---

## 2026-12-11 复核（重构落地后，含当日 4 次提交）

同日晚些时候逐项核对当前代码（a6595a6 / 85f1f13 / 97af137 / 82880f9），上表 HIGH 项已全部落地，残留与新增见下。

### 已落地（原 HIGH 全清 + 部分 MEDIUM）

| 原编号 | 状态 | 证据 |
|---|---|---|
| P-H1 池耗尽误判 | ✅ | connection.py:142-167 区分 PoolError（有界等待）/ OperationalError（熔断）；:238 失效连接回收 |
| P-H2 SSE 同步 IO | ✅ | sse.py:206 `await asyncio.to_thread(_fetch_history)` |
| P-H3 管线串行 | ✅ | step1.py:179 / step2.py:245 / step4.py:51,261 / icp/sources.py:333 有界线程池；test_pipeline_parallel.py |
| P-H4 资产库全表刷新 | ✅ | a6595a6 增量刷新（host 触碰集）+ 增量带参执行崩溃修复（psycopg2 裸 %） |
| M-H1 orchestrator 巨石 | ✅ | steps/{step1..4}.py + resume/reporting/engines/checkpoint/cache + events 总线 |
| M-H2 ICP 散乱 | ✅ | pipeline/icp/ 包（sources/miit）；vendored icp_query 隔离 |
| M-H3 路由裸 SQL | ✅ | routes/*.py 0 处 `.execute(`（收拢进 dao/） |
| M-M2 FOFA 热重载 | ✅ | fofa.py:516 运行时读取 |
| P-M5 ILIKE 无索引 | ✅ | pg_trgm：idx_scan_results_matched_url_trgm / idx_poc_templates_name_trgm |
| 工程质量 Top3 | ✅ | test_orchestrator(462 行) 等测试防线；Dockerfile:84 HEALTHCHECK；mypy 按模块 disallow_untyped_defs |
| LOW resume 并发绕过 | ✅ | _common.py:41-42 统一 task-runner 注册 _scan_threads+_thread_kinds |

### 残留（复核确认仍悬空）

| 原编号 | 现状 | 备注 |
|---|---|---|
| P-M4 日志逐条落库 | ✅（复核修正） | pipeline 路径早已批量写（reporting.py:31-80 有界队列+后台单写线程，复核初版误判）；web/log_handler.py 为零引用死代码，整改时删除 |
| P-M1 数据保留 | 🔶 | 机制已有：maintenance.py:64 `DATA_RETENTION_DAYS`（prune_old_scan_data 按任务级联清理），**默认 0 关闭，生产未启用** |
| P-M3 stats 全表 COUNT | ✅ | dao/stats.py 30s TTL 缓存 + severity SQL 收敛单处（get_db_stats / get_severity_distribution 共用） |
| P-M2 step2 内存累积 | ✅ | steps/step2.py 合并结果流式落盘（O(全部命中) → O(1)），且合并文件改 JSONL（见整改记录） |
| P-M6 缓存整文件重写 | ✅ | pipeline/cache.py 文件副本仅在 DB 不可用时写入——DB 正常路径不再 O(N) 重写 scanned.json |
| 备份/恢复 | ✅ | scripts/backup_db.sh（pg_dump gzip + 过期清理）+ README 备份/恢复/cron 文档 |

### 新发现（复核补充）

**N-1（HIGH，修复成本≈0）：setuptools 子包白名单缺 6 个 → wheel 不可用**
- pyproject.toml `packages` 显式列表只含 7 个顶层包，`escan.database.dao` / `escan.pipeline.steps` / `escan.pipeline.icp` / `escan.web.routes` / `escan.intel` / `escan.intel.sources` 全部缺席。
- 实测 `uv build`：wheel 内二级子包只有 `escan/pipeline/icp_query/` —— pip 装 wheel 直接 ImportError。
- 未爆雷仅因 Dockerfile COPY 源码树运行；换部署方式 / 发 wheel 即崩。CI 从不测构建产物。
- 修法：改 `[tool.setuptools.packages.find] include=["escan*"]`，CI 加 `uv build` + wheel 内 import 冒烟。

**N-2（MEDIUM，规模预案不急动）：漏洞概览查询的规模路径**
- dao/results.py 列表/计数/导出 = 每请求全量 `scan_results × poc_templates` JOIN + 每行 `regexp_match` 提 host/主域 + 每行 ICP LATERAL（`OR ip/domain/RIGHT()` 三条件，后缀匹配不可索引）。
- st 生产实测：scan_results=28、icp_results=2、discovered_assets=6591、asset_library=2669 —— 当前完全无感；10万+ 行前无需动。
- 预案：ICP 关联物化映射表（增量刷新，复用 asset_library 模式）或 root_domain 写入时落列；动之前先留 EXPLAIN 基线。

**N-3（LOW）：依赖瘦身** —— numpy/pillow/ujson/aiohttp 仅 vendored icp_query（ymicp/ipv6_pool）使用，可挪 optional extra；`model_data/*.onnx` 打包但源码无 onnxruntime import（疑似遗留，待确认）。

**N-4（LOW→已破案，2026-12-11 晚）：icp_results 生产仅 2 行的根因链**
- 实测三源全部健康：ip138 反查 47.94.20.217 → 含 hellopp.cn；MIIT 单查 hellopp.cn 秒回 京ICP备13046262号（滑块 26ms 破解）；爱站兜底 3/4 命中。
- 根因 = **step4 的 MIIT 批查对 14 个域名连续破解验证码触发限流，静默返回空**（无 pacing、无报错，日志显示「已备案 0」）；而 enrich 逐主机路径带 `_throttle/_wait_cooldown` + 爱站兜底所以能命中。
- 次因 = enrich `hit_count += len(entries)` 把无备案数据的空条目（爱站仅命中域名）也算进「写入 N 条备案」——日志计数与库行数不一致（3 vs 1）。
- 修复：① step4 批查全空时回退逐主机路径（≤20 IP 有界 + 1.5s 间隔，复用 enrich 机制）；② enrich 计数改用 insert 行数。

**N-5（信息，无需行动）**：安全核查通过——JWT_SECRET 未配置时启动随机生成（auth.py:7 文档明确）、auth 有测试；FOFA 限速有 _rate_lock（fofa.py:34）并行安全，step1 并行收益受 FOFA 服务端限速约束（防封是故意的）。另：仓库根 `_run_icp_task0871a435.py`、`nuclei-poc.zip`、已删除的 LICENSE 为未跟踪杂物，可顺手清理。

### 更新后建议顺序

1. **N-1 打包修复**（5 分钟）+ CI 构建产物冒烟
2. **P-M4 日志批量写**（内存队列 + 后台线程 + execute_values，按条数/时间双阈值 flush）
3. **P-M3 stats 缓存**（30s TTL 或 reltuples 估算）+ 重复 SQL 合并
4. **P-M1 生产启用 DATA_RETENTION_DAYS**（建议 90 天）+ README 补 env 文档
5. **N-2 记录 EXPLAIN 基线**，规模触发后再物化
6. P-M2 / P-M6 / N-3 / 备份方案 择机

---

## 2026-12-11 晚 · 整改执行记录

用户指令「全部开始整改；主力引擎是 hunter 不是 fofa」+ 追加「结果改用 JSON 文件」。全部落地，门禁 ruff/mypy/pytest 381 通过、前端 lint/vitest/build 通过。

| 项 | 状态 | 内容 |
|---|---|---|
| N-1 打包 | ✅ | pyproject 改 `packages.find include=["escan*"]`；CI 加 `uv build` + wheel 内 import 冒烟（本机已实测命令可跑） |
| Hunter 主力化 | ✅（新增） | 默认引擎翻转五处（web API / config SEARCH_ENGINE / cli ×5 / Scan.tsx）；hunter.py 加 `_SESSION` 连接复用 + `_throttle_hunter()` 全局最小间隔（与 fofa 同型，HUNTER_DELAY 运行时读取修复热重载）+ 429 重试延迟热重载 + 重复代码清理 |
| P-M3 | ✅ | stats 30s TTL 缓存（`reset_stats_cache()` 供测试/手动失效）+ `_SEVERITY_DIST_SQL` 收敛单处 |
| P-M2 + JSON 结果 | ✅ | step2 合并结果流式写 `nuclei_results.jsonl`（每行 `{"template","template_id","raw"}`，替代 `[模板] 行前缀` 文本格式）；step4 优先读 jsonl、旧目录回退 txt（`--step 4` 恢复历史输出不受影响）；host 提取对两格式统一（行内找 http 前缀子串） |
| P-M4 | ✅ | 复核修正：批量写早已在 reporting.py 落地；死代码 web/log_handler.py 删除 |
| P-M6 | ✅ | cache 文件副本仅 no-DB 回退时写；正常路径零文件 IO |
| 备份 | ✅ | scripts/backup_db.sh + README「数据备份」节（手动/cron/恢复一行命令） |
| 文档 | ✅ | README：HUNTER_DELAY/HUNTER_RETRY_DELAY/DATA_RETENTION_DAYS 行 + SEARCH_ENGINE 默认 hunter |
| N-3 | 部分留置 | `model_data/*.onnx` 确认死重（源码无 onnxruntime import）暂不删；重依赖不挪 optional extra（会破坏 `uv sync` 契约，收益不足）——如需镜像瘦身再议 |
| P-M1 / N-2 | ✅ 部署完成 | st 已启用 DATA_RETENTION_DAYS=90（.env.local，compose 挂载注入）；EXPLAIN 基线已采集（见下）；备份脚本已实测（cron 行待用户确认安装） |

### N-2 EXPLAIN 基线（2026-12-11，st 生产）

表规模：scan_results=28 / poc_templates=989 / icp_results=2。

- 计数查询（DISTINCT 主域×漏洞×备案号）：**6.3ms**，91 buffers 全命中
- 分页分组查询：**5.2ms**，14 组
- 计划形态：`Seq Scan scan_results → Hash Join poc_templates(989 全量) → Nested Loop Left Join`
  其中 **LATERAL 对 icp_results 每行顺序扫描（loops=28）** + 每行多次 `regexp_match` 提 host/主域。

**触发阈值（满足其一即启动 N-2 物化改造）**：scan_results > 10 万行，或列表接口 p95 > 500ms。
物化方向（审计 N-2 原案）：ICP 关联映射表增量刷新（复用 asset_library 模式）+ root_domain 写入时落列。

测试新增：test_stats_cache.py（4 用例）、cache DB 路径跳过文件用例、step4 JSONL 读取用例；test_pipeline_parallel / test_orchestrator 断言迁移到 JSONL。test_security_fixes 的 txt 夹具成为旧格式回退路径的活测试。


## 整改执行记录 · 第二批（2026-12-12 部署验证完毕）

用户指令「全部开始」（第二批全量：ICP 覆盖率 / severity 回填 / 恢复演练 / 治理可见性 / 警告清理 / 死重清理 / 前端测试）。本地门禁 pytest 382 通过 0 警告、ruff/mypy 干净、前端 vitest 12 + lint + build 通过。st 经 git bundle（32dbb03..616040e）更新并 `docker compose up -d --build` 重建，健康检查通过。

### ICP 备案覆盖率根因（N-4，闭环）

生产 icp_results 仅 2 行（资产 6591）的根因链：step4 对 14 个域名连续跑 MIIT 批查（无节流）触发限流 → **静默返回空** → step4_icp=0；icp_enrich 的 per-host 路径（有节流 + aizhan 兜底）正常但 hit_count 把空条目也计入（日志「写入 3 条」实际入库 1）。三数据源本体经实测均健康（ip138 反查 / MIIT 单查滑块 26ms 过 / aizhan 3/4 命中）。

修复：① step4 批查全空时回退 per-host 路径（≤20 IP、1.5s 间隔、节流复用 `_throttle`/`_wait_cooldown`、支持 stop_event）；② enrich 计数改 rowcount 口径。下个扫描任务观察 icp_count 是否应声涨。

### 部署后 st 实测（2026-12-12）

| 验证项 | 结果 |
|---|---|
| schema_version | **14**（v14 迁移启动时自动执行） |
| scan_results.severity IS NULL | **0**（原 28/28 全空） |
| severity_dist（/api/stats） | `{'critical': 28}` — 28/28 按 poc_templates 声明回填 |
| /api/stats.maintenance_errors | 字段存在，`[]`（治理失败可见性已上线） |
| 备份恢复演练 | **PASS**：escan-20261211-152638.sql.gz 重建入临时 postgres:16-alpine，0 ERROR，四表计数与生产逐一相符（28/6591/2669/2） |
| 备份 cron | 已装（每日 03:10，`backups/backup.log` 留痕） |
| onnx 死重 | 已删（-98MB；CI wheel 冒烟步验证包完整性） |

### JWT_SECRET 轮换

2026-12-12 验证发现 st `.env.local` 中 JWT_SECRET 仍为 23 字节（低于 RFC 7518 32 字节下限，pyjwt 发 InsecureKeyLengthWarning；2026-12-11 是否曾写入过 64 字节值已无从考证）。当日重新轮换为 64 字节 token_urlsafe（值不回显），复读文件 + 重启后确认警告消失、stats 接口正常。**所有会话凭据已失效，需重新登录。** 教训：改密钥后必须复读文件验证落盘，不能只信一次写入。

### 有意不做（防复发记录）

keyset 分页（等 N-2 阈值触发）、checkpoint 双写、cli print→logger、前端页面拆分、pre-commit、numpy/pillow/ujson/aiohttp 挪 extras（破坏 uv sync 契约）、前端整页测试套件。理由均已在本档上文。

## 模板孪生 + severity 回归诊断（2026-12-12，用户报告「模板重复、漏洞目标重复」）

### 诊断结论（全部实证）

**A. 模板孪生（用户主诉）**
- 最新任务（5b9bb3b1）：235 个 URL 中 **155 个被同一漏洞的两个模板各打一次**（66% 行冗余）；列表 64 行里 zwccx/print/海康威视明显成对。
- 全库普查（容器内解析 990 个 YAML）：**110 组同 method+path 指纹、182 个冗余模板（18%）**。
- 根因：`sync_templates` 只按 template_id 查重；`DedupIndex` 早有 method+path 指纹但只服务 MD→模板生成链路，`dedup_index` 表在 st 上 0 行（从未同步）。07:22 一笔事务批量登记 100+ dongsheng 模板，变体全数入库。模板文件不入 git（被 ignore），来源是手动放置目录后网页同步。
- 名字不可靠：print 孪生 name 肉眼相同但逐字节不同（35 vs 39 字符，含不可见差异）——名字不能当合并键。

**B. severity 双重回归（顺带发现）**
- B1 `nuclei.py:163`：stdout 是 `-j` JSONL（含 severity/protocol/matched-at），落盘只写裸 URL → `sr.severity` 永远 NULL（新任务 390/418 行），列表 critical 全靠老数据回填。
- B2 `step2.py:153/280` upsert 只带 {id,name} + dao `severity = EXCLUDED.severity` → **每次扫描把已登记的 severity 抹成 NULL**（70 个模板受害，含 20 个 dongsheng）。
- v14 回填只补启动时存量，新行继续 NULL。

### 修复方案（分层）

1. 登记拦截：sync_templates 加 method+path 指纹查重（批内 + 对库内），重复跳过并计数返回；泛路径（如 GET:/）只警告不拦截。
2. B1：结果文件改写 JSONL 原始行（insert 已支持 JSONL 解析；旧裸 URL 文件按文本格式回退兼容）。
3. B2：dao upsert severity 改 `COALESCE(EXCLUDED.severity, poc_templates.severity)`。
4. 展示兜底：列表合并键 name → 去空白归一化。
5. 存量清理（需批准）：脚本按指纹分组 → 保留 canonical → `scan_results.template_id` 改指（不丢行）→ 删冗余模板行（级联）→ YAML 移入隔离目录（不删文件）；泛路径组只报告不动；dry-run → 批准 → apply。

## 模板孪生 + severity 整改执行记录（2026-12-12，全部落地并部署验证）

用户问「同一指纹下如果有不同漏洞或者更新的漏洞出现怎么办」→ 闸门升级为 CVE 三档判定（双方无 CVE / 有交集 → 拦截；不相交或一方有 → 放行），另加 force 逃生舱、{{变量}} 路径归泛路径、被拦清单可见。

### 部署与清理结果（st 实测）

| 指标 | 整改前 | 整改后 |
|---|---|---|
| 模板总数 | 990（DB 989） | **820**（合并 183 个冗余，删 fofa_queries 伪模板） |
| 同指纹组 | 110 组 / 182 冗余 | 0 组（剩 5 组确认不同漏洞人工保留） |
| 漏洞列表行数 | 64 | **49**（孪生全折叠） |
| scan_results | 418 行（390 行 severity NULL） | 255 行、**NULL=0**（冲突行删、独有行改指，一行不丢；ZWCCX 92 命中全保留） |
| 模板 severity NULL | 70 | **0**（坏 YAML 正则兜底 + COALESCE 防再抹） |
| 隔离文件 | — | 168 个 YAML → /app/nuclei-poc-duplicates/（未删除，可人工恢复） |

### 过程中连环挖出并修复的 6 个缺陷（各一提交）

1. `nuclei.py:163` 落盘丢 JSON：`-j` stdout 只写裸 URL → sr.severity/protocol 永远 NULL；改写完整 JSONL 行（旧文件文本格式回退兼容）。
2. dao upsert `severity = EXCLUDED.severity`：扫描流程 upsert 只带 {id,name} → **每次扫描抹掉已登记 severity**（70 模板受害）；改 COALESCE（severity/tags），api_truncated 改不可回退。
3. 指纹只读 `requests:` 根键：nuclei 标准是 `http:` → 全部标准模板无指纹（print 对漏合并根因）。
4. 泛路径判据过宽：无扩展名一律当泛路径 → 路由式路径（/CommMng/Print/GetPrintInfo）孪生全漏；收窄为根/单段短入口。
5. dedup_index 来源指纹不带 cve_list + 参数化路径（GET:/{{filepath}}）配对误判 → 误拦真不同漏洞；补读 cve_list、{{变量}} 路径归泛路径。
6. 坏 YAML（safe_load 失败，14 个文件未转义引号）severity/指纹全空 → 正则兜底；fofa_queries.yaml 数据文件不再登记为伪模板。

### 残留与说明

- 5 组「同路径疑似不同漏洞」人工保留（wordpress admin-ajax ×4、phpbb/一起云、pt3upd 穿越/注入、dataease/datagear、easycvr 双 info-leak）——CVE 判定判定不相交，合并需人工逐个确认。
- 本地仓库 nuclei-poc/ 仍有孪生文件副本（git-ignore，不影响 st）；如本地也需清理可跑同款脚本（本地库独立）。
- 列表展示名取组内最新模板名（array_agg 代表），合并键为去空白归一化名 + 主域 + 备案号。

## 第三轮：资产实体×指纹严格查重（2026-12-12）

### 需求与口径（用户决策）

- 原话：「资产要严格查重，同一主域下的子域不同指纹才能算不同资产」。
- st 普查：资产库 3118 行 = IP 实体 2454 个（2972 行，95%）+ 域名实体 ~135 个（146 行，**title 全空**）。
- AskUserQuestion 两项决策：**实体×指纹统一规则**（IP 与主域同规则，误合并风险最低）；
  **空指纹保持独立行**（无确凿证据不判异，只有指纹确凿相同才合并）。

### 实现（读取层分组 + 写入层补指纹，存量数据零变更）

| 层 | 文件 | 内容 |
|---|---|---|
| 迁移 v15 | models.py | discovered_assets/asset_library 加 components TEXT[]（历史 NULL，新扫描积累） |
| 写入 | hunter.py / fofa.py / steps/common.py / dao/assets.py | hunter 官方 API component 解析（去版本、升序去重）→ FofaAsset.components → 入库清洗 |
| 派生 | dao/asset_library.py refresh | comp_agg 按 (host,port,scheme) 合并组件并集；**修复 MAX(severity) 文本序 bug**（'medium' 会盖过 'critical'）→ 权重排序取顶 |
| 读取 | dao/asset_library.py list/export + stats.logical_total | 实体（IP 或主域，与漏洞列表 root_domain 同源表达式）×指纹（非通用 title 优先、其次组件集）分组；指纹空/通用标题（用户登录/index/404 等 17 词黑名单）→ 行自身键独立行；成员全保留（member_hosts/member_ports），计数 SUM、severity 权重取顶，代表成员（host 最短/最低端口）可进详情 |
| 前端 | AssetLibrary.tsx / types | 合并行显示「N 入口」徽标（tooltip 列成员）；资产总数卡片改 logical_total 口径 |

### 验证

- 本地临时 PG（initdb :15433，用完即删）端到端 27 项断言 **ALL PASS**：同 IP 同 title 合并+SUM+critical 权重、乱序组件集归一合并、通用 title 独立、跨实体不合并、无证据独立、q/vuln_only 筛选组级生效、refresh 聚合。
- 过程修 SQL 结构错误 ×2：PG 无嵌套数组（array_agg(text[]) 二维后 unnest 吐标量）→ 数组去重拆独立 CTE 一维展平再 JOIN；count 漏分组 → COUNT(DISTINCT group_key)。
- 关卡：pytest 412 passed（新增 test_asset_library_grouping.py 21 项，含迁移锚定改 v15）、ruff、mypy、前端 lint/build/vitest 全绿。
- **st 验证待部署后做**（本轮未触碰生产；热补丁被权限正确拦截，走 bundle+rebuild 正规通道）。

### 预期与残留

- 现库存合并效果有限（域名侧 title 全空、IP 大组多为通用「用户登录」）——规则与指纹通道建好后，component/title 随新扫描积累，合并逐步生效。
- 通用标题黑名单是前缀匹配（"LEAN MES - 用户登录" 不受影响）；黑名单词表与 Python 判定同源常量。
- 同 IP 上不同端口真正不同服务（43.134.107.84: 5672 RabbitMQ vs :1234）在无 title/组件时保持独立行，指纹到位后自动归组。
