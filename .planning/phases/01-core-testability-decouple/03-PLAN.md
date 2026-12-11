---
phase: 01-core-testability-decouple
plan: 03
wave: 3
depends_on: [plan-02]
files_modified:
  - escan/database/dao.py → escan/database/dao/（包）
  - escan/web/routes/{templates,scans,vulnerabilities,tasks,intel,_common,stats,public}.py
autonomous: true
---

# Plan 03：数据层收拢（Wave 3）

## 任务

### t1 dao 按领域拆包
`escan/database/dao.py`（1152 行，12 个领域）→ `escan/database/dao/` 包：
- 按现有分节注释拆：`templates.py` / `tasks.py` / `assets.py` / `results.py` / `icp.py` / `cache.py` / `dedup.py` / `checkpoint.py` / `coverage.py` / `logs.py` / `stats.py` / `asset_library.py`（+ 共享 `_ok`/`_asset_row` 等放 `common.py`）
- 函数体**逐字迁出**，只调 import 层级（包内 `from .common import _ok`）
- `dao/__init__.py` 全量 re-export：**必须用冗余别名形式** `from .tasks import create_scan_task as create_scan_task`（ruff 会把裸 re-export 当 F401 删掉——Wave 2 已踩过此坑）
- `uv run python -c "from escan.database.dao import create_scan_task, get_db_stats"` 通过 = 旧导入路径兼容

### t2 路由裸 SQL 收拢
路由内 `cur.execute` 全部移入 dao 新函数（SQL **逐字**搬移，函数名见名知义 + 中文 docstring）：
- `web/routes/templates.py` ×13、`scans.py` ×7、`vulnerabilities.py` ×3、`tasks.py`、`intel.py`、`stats.py`、`public.py`（如有）、`_common.py:137`（UPDATE scan_tasks output_dir 回写）
- `_common.py` 的 `_VULN_*` SQL 常量与 `_build_vuln_where` 一并迁入 dao（vuln 查询域），routes 只 import
- 已收拢的 SQL 从路由删除，不允许双份（D-09）
- pipeline/steps/step4.py 内联 SQL（DISTINCT ON asset_map）**不在本波范围**，不动

## 验收
- `uv run pytest tests/ -q` 全绿（314 基线，断言零修改）
- `uv run ruff check escan/ tests/` + `uv run mypy` 干净
- `grep -rn "cur.execute" escan/web/routes/` 仅剩零星白名单（若有无法收拢的动态 SQL，留 noqa + 注释说明）
- 旧导入路径兼容：`from escan.database.dao import <任意原函数>` 可用
