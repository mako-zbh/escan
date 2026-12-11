# Phase 01: 核心可测试性 + orchestrator 解耦 - Research

**Researched:** 2026-12-11
**Status:** Complete（调研主体来自全项目审计，本文只记录规划所需的技术事实）

> 完整审计证据见 `.planning/notes/project-optimization-audit.md`（本 phase 范围 = 其 §二 M-H1/H2/H3 + §三测试缺口）。

## Validation Architecture

**测试环境约束（决策依据）：**
- CI（.github/workflows/ci.yml）backend job：`uv sync --dev` → ruff → mypy → `uv run pytest tests/ -q`。**无 Docker、无 PostgreSQL 服务容器。**
- 本地开发有 PG（scripts/init_db.py），但测试不可依赖。
- 现有模式：`tests/test_db_pool_hotswap.py` 用 `_FakePool` + monkeypatch，全套 252 测试无 DB 全绿 —— 证明进程内 fake 模式在本项目成立。

**可测缝清单（代码事实）：**

| 缝 | 位置 | 打法 |
|---|---|---|
| dao 全部函数 | `escan/database/dao.py`（均 `cursor` 首参） | FakeCursor 记录 SQL+params，断言形状 |
| 漏洞查询 WHERE 构造 | `web/routes/_common.py::_build_vuln_where` | 纯函数直接测 |
| 引擎分发 | `orchestrator._resolve_query_fn` / `_resolve_single_query_fn` | monkeypatch `orchestrator.query_fofa_multiple` 等模块属性 |
| step1-4 业务体 | `orchestrator.run_categorized_step1-4` | monkeypatch 模块属性 + lazy import 的 `escan.database.dao.*`；tmp_path 造 yaml/out_dir fixture |
| 断点续扫状态机 | `orchestrator._resolve_resume_or_new` / `_count_existing_*` | tmp_path + FakeCursor |
| 停止信号 | `_check_stop` / `StopScanException` | 直接测 |
| pipeline→web 依赖点 | `orchestrator.py:71`、`icp_enrich.py:96` lazy import `web.sse` | 事件总线后改为 `pipeline.events`，测试断言 pipeline 包内无 `from ..web` |

**关键依赖事实：**
- `orchestrator.py` 模块级导入：`query_fofa`/`query_fofa_multiple`（fofa.py）、`reverse_lookup_ip`（icp.py）、`nuclei_scan_fn`（nuclei.py）——这些是 monkeypatch 缝。
- dao 内 lazy import（`from ..database.dao import upsert_poc_template` 在函数体内）→ monkeypatch `escan.database.dao` 命名空间即可拦截。
- `_log_scan_event` 已有队列缝（`_LOG_QUEUE`/`_enqueue_scan_log`，652a5a6），reporting.py 迁移时测试可平移。
- icp 命名冲突：`icp.py` L285/320/350 与 `miit_icp.py` L163/211/216 同名函数 `format_output`/`batch_query_icp`/`enrich_icp_with_api` —— 收敛时调用方（scans/icp 路由、orchestrator）按现导入路径保持兼容。

## RESEARCH COMPLETE
