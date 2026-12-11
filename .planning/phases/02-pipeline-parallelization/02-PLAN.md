---
phase: 02-pipeline-parallelization
plan: 01
wave: 1
depends_on: []
files_modified:
  - escan/pipeline/checkpoint.py
  - escan/pipeline/steps/step1.py
  - escan/pipeline/steps/step2.py
  - escan/pipeline/steps/step4.py
  - escan/web/settings_fields.py
  - .env
  - tests/test_pipeline_parallel.py
autonomous: true
---

# Plan 01：Step 1/2/4 跨模板有界并行

## 任务

### t1 并发锁补缺（先做）
- `checkpoint.py`：模块级 `_checkpoint_lock`，`mark_step4_template_done` 的 load→append→save 全程持锁
- 确认 cache.py `_cache_lock`、icp/miit.py `_miit_lock` 现状已覆盖（不重做）

### t2 step1 并行化
- 抽 `_process_one_template(filepath, ...) -> tuple | None`（filter 跳过/无 tags → None；正常 → (filename, real_id, assets)）
- `workers = config.getint("SCAN_STEP1_WORKERS", "3")`；<=1 原串行循环（逐字保留）；>1 用 `ThreadPoolExecutor(max_workers=workers)`，`as_completed` 收集，主线程合并 dict
- stop：worker 内 `check_stop`；主线程捕获 StopScanException → `shutdown(cancel_futures=True)` → 重抛

### t3 step2 并行化
- 抽单模板扫描 helper（含格式检查/恢复跳过/资产读/nuclei 调用/DB 写）返回 (name, lines, coverage_entry, hits)
- `SCAN_STEP2_WORKERS` 默认 2；合并 all_lines（按提交顺序加 `[name] ` 前缀）/coverage/total_hits
- rc==130 的 StopScanException 同 t2 传播方式

### t4 step4 并行化
- 抽单模板 ICP helper（ip138 反查 + MIIT + miit_format 组装）返回 (template_name, output_line, found_ips)
- `SCAN_STEP4_WORKERS` 默认 2；`icp_results.txt` 追加持模块级 `_icp_out_lock`；DB 写（icp_results/icp_stats/coverage）留 worker（池连接线程安全）；found_total/total_ips 主线程合并
- MIIT 侧 `_miit_lock` 天然保留配额语义

### t5 配置暴露
- `settings_fields.py`「运行」组加三个 int 字段（含描述：并行度与账号限速的关系）
- `.env` 模板加注释行（默认值说明）

### t6 并行行为测试
`tests/test_pipeline_parallel.py`：
- step1 双模板（workers 默认 3）→ 产物文件/JSON/返回值与串行语义一致、每模板恰好查询一次
- step1 停止传播：stop_event 在运行中 set → StopScanException 冒泡
- step1 workers=1 串行逃生舱路径
- step2 双模板并行 → nuclei_results.txt 合并正确
- checkpoint 并发标记：两线程各标记不同模板 → 两个都落盘（锁生效）
- 全部使用 monkeypatch 假查询/假 nuclei（禁止真实网络/子进程）

## 验收
- `uv run pytest tests/ -q`：314 + 新增测试全绿
- ruff/mypy 干净
- 默认 worker 值下现有 314 锚点测试通过 = 并行路径行为等价（D7）
