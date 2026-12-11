# Phase 01: 核心可测试性 + orchestrator 解耦 - Context

**Gathered:** 2026-12-11
**Status:** Ready for planning
**Source:** /gsd:explore 全项目优化调研（依据 notes/project-optimization-audit.md）+ 快赢批实施（652a5a6）

<domain>
## Phase Boundary

为 2600 行零测试核心（`orchestrator.py` 1450 行 + `dao.py` 1152 行）建立测试防线，然后以行为不变为前提完成核心解耦：拆分 orchestrator、事件总线解除 pipeline→web 循环依赖、路由裸 SQL 收拢进 dao、ICP 子系统收敛。完成后解锁管线并行化 seed。

不做：管线并行化、前端重构、mypy 全量严格化、性能调优（P-M 系列）。

</domain>

<decisions>
## Implementation Decisions

### 测试策略
- **D-01:** 测试 harness 用进程内 fake（FakeCursor/FakePool + monkeypatch 模块属性），**不引入 testcontainers / 真实 PG**。理由：CI（`.github/workflows/ci.yml`）无 Docker 无 PG 服务，`uv run pytest tests/ -q` 必须无 DB 可跑；现有 `test_db_pool_hotswap.py` 已确立 fake pool 模式。
- **D-02:** 可选真 PG 集成测试用 `pytest.mark.skipif`（检测 `DB_HOST` 为空则跳过），本地有 PG 时才跑，CI 恒跳过。归入 Claude's Discretion，非必须。
- **D-03:** dao 函数已是一等测试缝（均以 `cursor` 为首参）——测试直接传 FakeCursor 断言 SQL 形状与参数；orchestrator 的模块级导入（`query_fofa`/`nuclei_scan_fn` 等）用 monkeypatch 替换，函数内 lazy import 的 dao 函数 monkeypatch `escan.database.dao` 命名空间。

### orchestrator 拆分（行为不变重构）
- **D-04:** 拆分目标结构：`pipeline/steps/{step1,step2,step3,step4}.py`（step 业务体）、`pipeline/resume.py`（断点续扫状态机 `_resolve_resume_or_new`/`_count_existing_*`）、`pipeline/reporting.py`（`_log_scan_event`/`_update_task_step`/日志批量写队列）、`pipeline/engines.py`（`_resolve_query_fn`/`_resolve_single_query_fn`）。`orchestrator.py` 保留为门面（re-export 公共入口 `run_categorized*`/`get_status`），主文件降至 <400 行。
- **D-05:** 测试先行：先建立行为锚点测试（针对现有 orchestrator 公共入口），拆分过程锚点测试不改断言，只改导入路径。

### 事件总线
- **D-06:** 新建中立 `pipeline/events.py`（或 `escan/events.py`）：发布侧提供 `publish_log_event(task_id, step, level, message)` 等；订阅侧 web 层在 app 启动时订阅并转发到 `sse_manager`。pipeline 不再出现 `from ..web.sse import`（现 orchestrator.py 与 icp_enrich.py 的 lazy import）。
- **D-07:** 事件总线为进程内同步队列语义（与现 `sse_manager.publish_sync` 行为一致），不引入外部消息中间件。

### 数据层收拢
- **D-08:** 路由内裸 SQL（templates.py×13、scans.py×7、vulnerabilities.py×3、tasks/intel/_common/stats 等）迁入 `database/dao/`；`dao.py` 按领域拆包（templates/tasks/assets/results/icp/cache/dedup/checkpoint/coverage/logs/stats/asset_library），`database/dao.py` 保留为兼容 re-export 门面，旧导入路径不破坏。
- **D-09:** 迁移期间路由改从 dao 包导入新函数；已收拢的 SQL 从路由删除，不允许双份存在。

### ICP 收敛
- **D-10:** 统一 `pipeline/icp/` 包：`sources.py`（ip138/aizhan/api 查询）、`miit.py`（包 vendored `icp_query/` 为适配器，隔离 sys.path 注入与包内写文件的副作用）、`ratelimit.py`（合并 icp_enrich.py 与 fofa.py 重复的熔断器）、`facade`（原 `icp.py` 对外函数签名保持兼容：`format_output`/`batch_query_icp`/`enrich_icp_with_api` 等调用方不改）。
- **D-11:** vendored `icp_query/` 代码本体不改逻辑，只改接入方式（适配器包装）。

### 执行顺序
- **D-12:** 严格分波：Wave1 测试防线 → Wave2 拆 orchestrator+事件总线 → Wave3 dao 收拢 → Wave4 ICP 收敛。每波结束：全套测试绿 + ruff/mypy 干净 + 独立 commit。

### Claude's Discretion
- FakeCursor/FakePool 的具体实现细节与断言组织方式
- 测试文件拆分粒度（test_dao.py 单文件 vs 按领域）
- 可选真 PG 集成测试的实现与范围
- steps 包内函数命名与私有辅助函数归属
- 事件总线的内部实现（SimpleQueue / 回调列表）

</decisions>

<canonical_refs>
## Canonical References

**Downstream agents MUST read these before planning or implementing.**

### 调研与依据
- `.planning/notes/project-optimization-audit.md` — 全部 file:line 证据（§二 M-H1/H2/H3 为本 phase 范围来源）
- `.planning/ROADMAP.md` — Phase 提案与完成标准

### 项目契约（AGENTS.md 提炼）
- `escan/config.py` — 运行时读配置必须 `config.get()`，勿 import 快照常量
- `escan/database/models.py` — MIGRATIONS 只前进不改旧迁移
- `escan/web/routes/_common.py` — 线程注册表/并发控制共享层
- `tests/test_db_pool_hotswap.py` — fake pool 既有模式（D-01 依据）
</canonical_refs>

<specifics>
## Specific Ideas

- 锚点测试优先覆盖：step 函数 happy path / StopScanException 中断 / dao CRUD SQL 形状 / `_resolve_resume_or_new` 状态机分支
- 拆分时保持 `orchestrator.py` 顶部公共导入（`run_categorized`、`run_categorized_step1-4`、`get_status`、`StopScanException`）可从原路径 import——`cli.py`、`web/routes/*`、checkpoint 等调用方零改动
- 日志批量写队列（652a5a6 刚实施）迁到 reporting.py 时整体平移，测试已有覆盖

</specifics>

<deferred>
## Deferred Ideas

- 管线并行化（seed：`.planning/seeds/pipeline-parallelization.md`，本 phase 完成后解锁）
- mypy `disallow_untyped_defs` 分模块推进
- P-M 系列性能项（asset_library 增量刷新、保留策略、stats 缓存等）
</deferred>

---

*Phase: 01-core-testability-decouple*
*Context gathered: 2026-12-11*
