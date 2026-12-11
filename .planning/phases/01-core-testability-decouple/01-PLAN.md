---
phase: 01-core-testability-decouple
plan: 01
wave: 1
depends_on: []
files_modified:
  - tests/fakes.py
  - tests/test_dao.py
  - tests/test_orchestrator.py
autonomous: true
requirements:
  - 为 dao 与 orchestrator 建立行为锚点测试（2600 行零测试核心）
---

# Plan 01：测试防线（Wave 1）

<task id="t1-fakes">
<name>共享测试替身 tests/fakes.py</name>
<read_first>
- tests/test_db_pool_hotswap.py（既有 fake pool 模式，风格对齐）
- escan/database/connection.py（get_cursor 上下文语义：yield cur / None；commit/rollback）
- escan/database/dao.py（cursor 用法：execute/fetchone/fetchall/rowcount）
</read_first>
<action>
新建 tests/fakes.py，提供：
1. `FakeCursor`：实现 execute(sql, params)（记录到 self.executed: list[tuple[str, tuple]]）、fetchone/fetchall（从构造时传入的 canned rows 或按 SQL 关键词路由的 result_map 返回）、rowcount 属性（可设）、上下文协议（__enter__ 返回 self）。提供 `last_sql`、`calls` 便捷属性。
2. `fake_cursor_ctx(records=None)`：contextmanager 模拟 `get_cursor()`，yield FakeCursor；提供 `cur` 引用供断言。
3. `FakePool`：对齐 test_db_pool_hotswap.py 的 _FakePool（getconn/putconn/closeall），可复用或从该文件泛化后让旧文件继续用本地定义（不强制迁移旧测试）。
4. `make_yaml(tmp_path, tid, name, tags)` 辅助：写一个最小 Nuclei 模板 yaml 供 orchestrator 测试使用。
不引入任何新依赖（stdlib only）。
</action>
<acceptance_criteria>
- tests/fakes.py 存在且 `uv run pytest tests/ -q` 收集无导入错误
- FakeCursor.executed 能记录 (sql, params) 二元组；fetchone/fetchall 返回构造数据
- 文件含 `import sys; sys.path.insert(0, ...)` 或依赖 tests/__init__.py 包语义（与现有测试一致即可）
</acceptance_criteria>
</task>

<task id="t2-dao-tests">
<name>dao 关键路径锚点测试 tests/test_dao.py</name>
<read_first>
- tests/fakes.py
- escan/database/dao.py（被测函数签名与 SQL）
- escan/web/routes/_common.py（_build_vuln_where 纯函数）
</read_first>
<action>
新建 tests/test_dao.py，用 FakeCursor 覆盖 dao 的高价值路径（断言 SQL 形状含关键片段 + 参数正确，不断言具体 SQL 全文以免脆裂）：
1. 任务：create_scan_task / complete_scan_task / update_task_step 对应函数（INSERT scan_tasks / UPDATE 状态与计数字段）
2. 日志：insert_scan_log / get_scan_logs（limit/offset 传参）
3. 资产：db_insert_assets（批量 INSERT 行数与 engine 传参）
4. 覆盖：upsert_poc_template / upsert_template_coverage（INSERT ... ON CONFLICT 形状）
5. 缓存/断点：get/set cached assets、checkpoint get/set（JSON 序列化往返：dict 进 → json.dumps 参数出）
6. 路由纯函数：_build_vuln_where 的 severity/search/has_icp 三分支组合（severity+search+has_icp=1 时 WHERE 含 ILIKE 与 EXISTS 片段；空入参返回空串）
7. 统计：get_scan_stats 类 COUNT 查询的 SQL 形状
测试类按领域分组（TestTaskDao/TestLogDao/TestAssetDao/...），无需真 DB。
</action>
<acceptance_criteria>
- `uv run pytest tests/test_dao.py -v` 全绿
- 覆盖上述至少 6 组函数族，每组 ≥1 断言 SQL 片段或参数
- 全套 `uv run pytest tests/ -q` 仍全绿（新测试不污染全局状态：FakeCursor 不落盘、monkeypatch 用 pytest 固件回收）
</acceptance_criteria>
</task>

<task id="t3-orch-tests">
<name>orchestrator 行为锚点测试 tests/test_orchestrator.py</name>
<read_first>
- tests/fakes.py
- escan/pipeline/orchestrator.py（_build_region_clause/_resolve_query_fn/_check_stop/_match_template_by_filter/_asset_record/_count_existing_*/_resolve_resume_or_new/run_categorized_step1/run_categorized_step2）
- escan/pipeline/cache.py（step 函数对缓存键的读写）
</read_first>
<action>
新建 tests/test_orchestrator.py：
1. 纯函数直测：_build_region_clause（"US"→country、"广东"→region、""→空串）；_resolve_query_fn/_resolve_single_query_fn（engine=hunter→hunter 函数、默认→fofa 函数）；_check_stop（Event set→StopScanException）
2. `_match_template_by_filter`：tmp_path 写 yaml（make_yaml），keywords 空→True；fofa_queries 命中→True；均不命中→False
3. `_count_existing_assets/results/hosts` 与 `_count_icp_entries`：tmp_path 造对应产物文件/目录结构，断言计数
4. `_resolve_resume_or_new`：monkeypatch escan.database.dao 相关函数 + FakeCursor，覆盖「全新任务」「部分完成续跑（跳过已完成 step）」「全部完成短路」三分支
5. `run_categorized_step1` happy path：monkeypatch `orchestrator.extract_tags_from_yaml` 或真实 make_yaml、monkeypatch `orchestrator.query_fofa_multiple`（或 query_fofa）返回 2 个 FofaAsset 假对象、monkeypatch `escan.database.dao.get_existing_asset_keys`→set() 与 `db_insert_assets`（记录调用）、get_cursor→fake（None 即 no-DB 路径也要过：cur is None 分支必须正常跳过入库）→ 断言返回 categorized dict 且 tmp_path 下生成 categorized_assets.json
6. `run_categorized_step1` 无模板路径：空 poc 目录 → 返回空 dict，不触发查询（query fn 未被调用）
7. `run_categorized_step2` 最小 happy path：monkeypatch `orchestrator.nuclei_scan_fn` 返回固定结果行、造 step1 产物文件 → 断言结果文件写出且 nuclei 按模板调用
禁止启动真实网络/子进程：所有 FOFA/nuclei/icp 出口必须被 monkeypatch。
</action>
<acceptance_criteria>
- `uv run pytest tests/test_orchestrator.py -v` 全绿
- 至少覆盖：region 纯函数、引擎分发、stop 信号、resume 状态机三分支、step1 happy（含 no-DB 分支）、step1 空模板、step2 happy
- 全套 `uv run pytest tests/ -q` 全绿；ruff/mypy 干净
</acceptance_criteria>
</task>

## 后续 Wave（每个启动时再写独立 PLAN.md，本文件不展开）

- **Plan 02（Wave 2）**：拆 orchestrator → steps/resume/reporting/engines + `pipeline/events.py` 事件总线，移除 pipeline→web.sse（D-04/D-06/D-07）；锚点测试改导入路径不改断言
- **Plan 03（Wave 3）**：路由裸 SQL 收拢 + dao 按领域拆包，`database/dao.py` 门面 re-export（D-08/D-09）
- **Plan 04（Wave 4）**：ICP 收敛 `pipeline/icp/` 包（sources/miit/ratelift→ratelimit/facade 兼容）（D-10/D-11）

## Verification

每波完成标准（全 phase 共用）：
- `uv run pytest tests/ -q` 全绿
- `uv run ruff check escan/ tests/` + `uv run mypy` 干净
- 行为不变：现有 252 测试断言零修改（Wave2 起仅允许改导入路径）
- 最终（Wave4 后）：orchestrator 主文件 <400 行；`grep -rn "from ..web" escan/pipeline/` 零结果；路由无裸 SQL（白名单：icp_query vendored）
