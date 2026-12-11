---
phase: 01-core-testability-decouple
plan: 04
wave: 4
depends_on: [plan-03]
files_modified:
  - escan/pipeline/icp.py → escan/pipeline/icp/ 包
  - escan/pipeline/miit_icp.py → escan/pipeline/icp/miit.py + 兼容门面
  - escan/pipeline/icp_enrich.py（熔断器去重）
  - escan/pipeline/fofa.py（熔断器去重）
autonomous: true
---

# Plan 04：ICP 子系统收敛（Wave 4）

## 现状（审计 §二 M-H2）
- `icp.py`(428 行) 与 `miit_icp.py` 同名函数两套平行流水线：`format_output`/`batch_query_icp`/`enrich_icp_with_api`
- `icp_enrich.py` L44-83 抄袭 fofa.py L34-97 的熔断器（`_throttle/_note_failure/_wait_cooldown/_note_success`）
- `icp_query/` vendored 三方代码靠 `miit_icp.py` L28-33 的 `sys.path` 注入接入，flat imports（`from mlog import logger`），且向包内写 `logs/`+`model_data/`

## 任务

### t1 建 `pipeline/icp/` 包（函数体逐字迁出）
- `icp/__init__.py` — 门面：re-export 原 `icp.py` 全部公共名（`query_ip`/`format_output`/`batch_query_icp`/`enrich_icp_with_api` 等），冗余别名形式（ruff F401 坑）
- `icp/sources.py` — 原 icp.py 的 ip138/aizhan/api 查询实现
- `icp/miit.py` — 原 miit_icp.py 逻辑，含 vendored `icp_query/` 的 sys.path 注入**收拢到包内一处**
- `pipeline/icp.py` 与 `pipeline/miit_icp.py` → 改为兼容门面（re-export 自 icp 包），调用方零改动：
  - `steps/step4.py` lazy `from ..miit_icp import format_output/query_icp_batch` — **测试打桩点** `escan.pipeline.miit_icp.query_icp_batch` 必须继续生效（门面 re-export + step4 保持 call-time lazy import 即可）
  - 其他 `from .icp import` / `from .miit_icp import` 的调用方（grep 找全）全部零改动

### t2 熔断器去重
- 新建 `pipeline/icp/ratelimit.py`：`CircuitBreaker` 类（实例级状态，非全局），签名与行为对齐现有实现（冷却时长、连续失败阈值、日志文案）
- `fofa.py` 与 `icp_enrich.py` 各自实例化**独立实例**（两套监控端点，状态绝不能共享！）
- 对外模块级函数名（`_throttle`/`_note_failure`/`_wait_cooldown`/`_note_success` 或现有名称）保留为绑定到实例的兼容别名，调用方与测试零改动

### 边界（D-11）
- vendored `icp_query/` 代码本体一行不改；只改接入方式
- `_run_icp_task*.py`（根目录杂物）不动

## 验收
- `uv run pytest tests/ -q` 全绿（314 基线，断言零修改——尤其 test_miit_deadlock / test_icp_checked / test_fofa_throttle）
- `uv run ruff check escan/ tests/` + `uv run mypy` 干净
- `from escan.pipeline.icp import query_ip`、`from escan.pipeline.miit_icp import query_icp_batch` 旧路径均可用
- 熔断器逻辑只存在一处实现（grep 确认 fofa/icp_enrich 无重复 `_wait_cooldown` 函数体）
