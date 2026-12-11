# Phase 02: 管线并行化 - Context

**Gathered:** 2026-12-11
**Status:** Ready for planning
**Source:** seed `.planning/seeds/pipeline-parallelization.md`（触发条件已满足：Phase 01 VERIFICATION passed）

<domain>
## Phase Boundary

Step 1/2/4 三个步骤各自引入有界 ThreadPoolExecutor 跨模板并行，把数百模板的墙钟从小时/天级压缩。行为语义（产物文件、checkpoint、resume、stop）不变。不改 FOFA 节流与 MIIT 配额逻辑。

不做：单进程多模板的 nuclei 批量模式（后续可选）、Step3（本就是单遍文件处理，无并行价值）、nuclei 内部并发调整。

</domain>

<decisions>
## Implementation Decisions

### 并行度
- **D1:** worker 数运行时 `config.getint` 读取（改 .env.local 下次扫描生效）：`SCAN_STEP1_WORKERS` 默认 3、`SCAN_STEP2_WORKERS` 默认 2、`SCAN_STEP4_WORKERS` 默认 2；**<=1 走原串行代码路径**（逃生舱，也便于对照排查）。
- **D2:** FOFA 账号级限速不可绕过——`fofa.py` 进程级节流（`_rate_lock` + FOFA_DELAY + 抖动）是线程安全的，多 worker 下查询起点仍被全局串行化；并行只重叠 HTTP RTT / 处理 / 重试退避时间。节流逻辑一行不改。
- **D3:** MIIT 全局 `_miit_lock`（账号配额）语义保留；step4 只放开跨模板的 ip138 反查与结果组装并行。

### 并发安全
- **D4:** 共享可变状态收拢主线程：worker 返回结果、主线程合并（step1 categorized/template_id_map、step2 all_lines/coverage、step4 found_total/total_ips）。每模板独立文件（`*_assets.txt`/`*_results.txt`/`*_targets.tmp`）写留 worker——天然无竞争。
- **D5:** 需补的锁（现状核查结论）：`checkpoint.mark_step4_template_done` 的 load-modify-save 加模块级锁（唯一缺口）；`cache.py` 文件缓存已有 `_cache_lock`；MIIT 锁已有；`_log_scan_event` 已是队列批量写。`icp_results.txt` 追加加锁（多 worker 各自 open-append-行）。
- **D6:** 停止语义不变：worker 内 `check_stop` 抛 StopScanException → 主线程 `shutdown(cancel_futures=True)` 后重抛（运行中的模板自然完成，同现状）。

### 验证策略
- **D7:** 默认并行值下跑全部 314 锚点测试 = 并行路径行为等价的验证（锚点覆盖 step1 happy/fail/skip/stop/region、step2 全部分支）；workers=1 串行路径留专项测试覆盖。
- **D8:** 新增 `tests/test_pipeline_parallel.py`：多模板并行结果与串行一致、stop 传播、串行逃生舱、checkpoint 并发标记 smoke。

### Claude's Discretion
- worker helper 的函数签名与拆分粒度
- icp_results.txt 追加锁的实现位置（step4 模块级锁）
- settings_fields 字段文案

</decisions>

<canonical_refs>
## Canonical References

- `.planning/seeds/pipeline-parallelization.md` — 原始方向与外部约束
- `escan/pipeline/fofa.py` — `_throttle_fofa`/`_wait_circuit`（不可改语义）
- `escan/pipeline/icp/miit.py` — `_miit_lock`（不可改语义）
- `.planning/phases/01-core-testability-decouple/01-VERIFICATION.md` — 测试基线
</canonical_refs>

<deferred>
## Deferred Ideas

- nuclei 单进程多模板批量模式
- FOFA 官方 API Session 连接复用（P-M7）
</deferred>
