# Phase 02 验证报告：管线并行化

**status: passed（机制验证）；墙钟收益待真实扫描实测**
**verified:** 2026-12-11
**基线:** 321 tests passed（314 锚点零修改 + 7 新增并行行为测试）/ ruff clean / mypy clean

## 完成标准核对

| 标准 | 结果 |
|---|---|
| 314 锚点测试在默认并行值下全绿（行为等价，D7） | ✅ |
| 并行行为专项测试（t6：等价/停止/逃生舱/checkpoint 并发/配置暴露） | ✅ 7 个 |
| FOFA 节流与 MIIT 配额逻辑不改（D2/D3） | ✅ 一行未动 |
| 共享状态收拢主线程 + 锁补缺（D4/D5） | ✅ checkpoint 锁 + icp_out 追加锁 |
| workers<=1 串行逃生舱 | ✅ 有专项测试 |
| 配置可视化（settings 页「运行」组）+ .env 模板注释 | ✅ |

## 交付（commit 15d6c63）

- `steps/step1.py`：`_process_one_template` + ThreadPoolExecutor（SCAN_STEP1_WORKERS 默认 3）
- `steps/step2.py`：`_scan_one_template` + 并行 nuclei 子进程（默认 2）
- `steps/step4.py`：`_process_one_template_icp` + `_icp_out_lock`（默认 2；MIIT `_miit_lock` 配额保留）
- `checkpoint.py`：`_checkpoint_lock` 保护 load→append→save
- `tests/test_pipeline_parallel.py`：7 个测试
- worker 数在 settings 页可调，改 `.env.local` 下次扫描生效

## 性能预期与实测清单（诚实记录）

机制上墙钟来源重叠：Step1 查询起点仍受 FOFA_DELAY 全局串行化（不可绕过的账号限速），收益 = RTT/处理/重试退避的重叠，模板数百级时预计显著；Step2 收益最直接（ nuclei 子进程并行）。

**待实测**（需真实 FOFA key + 目标模板集，本环境无网络凭据无法执行）：
1. 选一个有历史记录的任务目录 `--resume` 对照，或记录新任务墙钟
2. 建议先 `SCAN_STEP2_WORKERS=1` 跑基线，再默认值跑同规模任务
3. 若 MIIT 阶段耗时占比高：收益受限（`_miit_lock` 全局串行是有意保留的账号配额）

## 已知语义变化（有意为之）

- step2 合并文件 `nuclei_results.txt` 行顺序 = 完成顺序（并行下不确定；逐行解析方不受影响）
- step4 `icp_results.txt` 模板段顺序 = 完成顺序（resume 按「模板: 」前缀解析，顺序无语义）
- step4 全局进度日志改为「每模板完成时」输出（worker 内只输出模板内局部进度）
