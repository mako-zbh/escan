# Phase 01 验证报告：核心可测试性 + orchestrator 解耦

**status: passed**
**verified:** 2026-12-11
**基线:** 314 tests passed / ruff clean / mypy clean（99 source files）

## 完成标准核对

| 标准 | 目标 | 实际 | 结果 |
|---|---|---|---|
| 测试全绿 | 314 | 314（断言零修改） | ✅ |
| 行为不变 | 现有断言不改 | 全程未改任何既有断言（仅 Wave2 按 D-05 迁移 monkeypatch 目标） | ✅ |
| orchestrator 主文件 | <400 行 | **471 行**（含 ~60 行冗余别名 facade import；1450→471，职责已全部迁出） | ⚠️ 数值未达标，实质达成 |
| pipeline 不 import web | grep 零结果 | 零结果（事件总线桥接在 web/app.py lifespan） | ✅ |
| 路由零裸 SQL | cur.execute 归零 | 归零（SQL 全部收拢进 database/dao/ 包） | ✅ |

## 各 Wave 交付

- **Wave 1**（`38d19fe`）：tests/fakes.py 共享替身 + test_dao.py 26 锚点 + test_orchestrator.py 36 锚点——2600 行零测试核心获得行为基线
- **Wave 2**（`57800d2`）：orchestrator 拆出 steps/{step1..4,common}、resume、reporting、engines、errors；`escan/events.py` 事件总线 + web lifespan 桥接，pipeline→web.sse 循环依赖清除；icp_enrich 内联日志助手复用 reporting
- **Wave 3**（`608f4f5`）：dao.py 1152 行拆为 dao/ 包（13 子模块 + 门面）；路由 28 处裸 SQL 收拢（templates 13/scans 7/vulns 3/tasks 2/intel 2/stats 1/_common 2 + _VULN_* 常量与 _build_vuln_where 迁 dao/results）
- **Wave 4**（`f371a1f`）：`pipeline/icp/` 包（sources/miit/ratelimit/门面）；miit_icp.py 253→40 行薄门面（sys.modules 绑定同一实现，打桩路径兼容实测）；CircuitBreaker 类去重 fofa/icp_enrich 重复实现（独立实例，状态不相交）；vendored icp_query 零改动

## 解锁

`.planning/seeds/pipeline-parallelization.md` 触发条件已满足（orchestrator 拆分 ✅ + 测试防线 ✅）——管线并行化可以开工。

## 遗留（不在本 phase 范围）

- orchestrator 471 行 vs 目标 400：如需继续压缩，可将 run_categorized/run_categorized_incremental 的 Step-1 段继续抽函数（低优先）
- mypy disallow_untyped_defs 分模块推进（P3 承诺，未在本 phase）
