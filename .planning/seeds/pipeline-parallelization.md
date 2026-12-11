---
status: unlocked
unlocked_date: 2026-12-11
unlock_evidence: Phase01 VERIFICATION passed（.planning/phases/01-core-testability-decouple/01-VERIFICATION.md）
---
title: 管线并行化（Step 1/2/4 跨模板有界并行）
date: 2026-12-11
trigger_condition: orchestrator.py 拆分（steps/resume/reporting/engines）完成 + orchestrator/dao 测试防线就位后启动。并行化必须建立在可测试的干净 step 接口之上。
planted_date: 2026-12-11
context: 性能最大杠杆。当前 4 步全串行，数百模板 ⇒ 墙钟数小时到数天。详见 notes/project-optimization-audit.md §一 P-H3。
---

# Seed：管线并行化

## 现状证据
- Step 1: `orchestrator.py:204` 逐模板查 FOFA/Hunter；每查询 2.5s 限速+抖动（fofa.py:41-56）+ 3s 间隔（fofa.py:468-471）+ 180s×3 重试 + 300s 熔断冷却 ⇒ 纯等待占大头。
- Step 2: `orchestrator.py:412` 每 template 一个 nuclei 子进程串行（nuclei 自身已有 `-c 20`）。
- Step 4: `orchestrator.py:~700` 模板串行；MIIT 全局 `_miit_lock`（miit_icp.py:44-48）；ip138 仅 `ICP_THREADS=2`。

## 方向
- 三个 step 各自引入有界 ThreadPoolExecutor（可配置 worker 数，默认保守如 3-4）跨模板并行。
- 并行前必须解决的外部约束：
  - 检查点/缓存按模板 key 写入是否并发安全（cache.py、checkpoint.py 目前假设单线程）
  - `_log_scan_event` 逐条 DB 写会随并发放大池竞争（快赢批 #3 批量写是其前置）
  - FOFA/Hunter 账号级限速：并行度不能绕过远端 QPS 限制，需按 source 分别限速（信号量/令牌桶）
  - MIIT 全局锁的语义（账号级配额）需保留，仅放开跨模板并行
- 验收：同规模任务墙钟下降可量化（记录改造前后基线）；失败模板隔离不拖垮整批；`--resume` 语义不变。

## 关联
- 依赖：orchestrator 拆分（见 audit §二 M-H1）、快赢批日志批量写。
- 后续可选：Step 2 nuclei 批量模式（单进程多模板）替代每模板一子进程。
