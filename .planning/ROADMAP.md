# ROADMAP

> 由 `/gsd:explore 全项目优化方向调研` 产出（2026-12-11）。依据：`.planning/notes/project-optimization-audit.md`。

## 进度

- [x] 快赢批：稳定性修复 — ✅ 已完成（commit 652a5a6，2026-12-11）
- [x] **Phase 01「核心可测试性 + orchestrator 解耦」— ✅ 已完成（2026-12-11，VERIFICATION: passed）**
  - Wave1 测试防线 `38d19fe` / Wave2 拆分+事件总线 `57800d2` / Wave3 dao 收拢 `608f4f5` / Wave4 ICP 收敛 `f371a1f`
  - 详见 `.planning/phases/01-core-testability-decouple/01-VERIFICATION.md`
- [x] **Phase 02「管线并行化」— ✅ 已完成（2026-12-11，commit 15d6c63，VERIFICATION: passed）**
  - Step1/2/4 跨模板有界并行（worker 数 settings 页可调，默认 3/2/2，<=1 串行逃生舱）
  - 墙钟收益待真实扫描实测（清单见 02-VERIFICATION.md）；机制已由 321 测试验证
  - 剩余可选优化：nuclei 批量模式、FOFA Session 复用（见 phase 目录 deferred）

## Phase 提案（已执行完毕，留档）

### Phase：核心可测试性 + orchestrator 解耦

**为什么是独立 phase**：`orchestrator.py`(1450 行) + `dao.py`(1152 行) = 2600 行零测试核心；三维度审计（性能/可维护性/质量）焦点均汇聚于此。没有测试防线不敢拆，不拆干净接口无法并行化。

**范围（建议顺序）**：
1. **测试 harness** — fake PG / 测试容器，orchestrator happy-path 与失败路径集成测试，dao 关键路径单测
2. **拆 orchestrator** — `pipeline/steps/{step1..4}.py`、`pipeline/resume.py`、`pipeline/reporting.py`、`pipeline/engines.py`（行为不变重构）
3. **事件总线** — 中立 `events.py`，pipeline 经总线发进度/日志，移除 pipeline→`web.sse` lazy import 循环依赖
4. **数据层收拢** — 路由内 20+ 处裸 SQL 移入 `database/dao/`；`dao.py` 按领域拆包
5. **ICP 子系统收敛** — 统一 `pipeline/icp/` 包：sources / miit 适配器 / 共享 ratelimit / 单一 facade

**不做**：管线并行化（独立 seed，等本 phase 完成）、前端重构、mypy 全量严格化（后续渐进）。

**完成标准**：行为不变（现有 232 测试全绿 + 新增 harness 覆盖 step 级 happy/failure 路径）；orchestrator 主文件降至 <400 行；pipeline 不再 import web；路由零裸 SQL。

**解锁**：`pipeline-parallelization` seed（管线并行化的前置条件）。
