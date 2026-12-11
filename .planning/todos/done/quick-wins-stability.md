---
title: 稳定性快赢批（5 项独立修复）
date: 2026-12-11
priority: high
status: done
completed: 2026-12-11
commit: 652a5a6
context: 来自全项目优化调研（见 notes/project-optimization-audit.md），全部独立可修、不依赖重构，目标是消除静默丢数据与并发失控隐患。
---

# 稳定性快赢批

> ✅ **已完成**（commit 652a5a6）：5 项全部落地，新增 4 个回归测试，全套 252 测试绿 + ruff/mypy 干净。

## 1. 连接池耗尽 ≠ 池死掉 ⭐ 最高优先
- **位置**：`escan/database/connection.py:137-152`
- **问题**：`get_connection()` 捕获任何 `getconn()` 异常即 `mark_pool_failed()`。psycopg2 在 maxconn=20 耗尽时立即抛 `PoolError`，并发突发把整池打入 10s 退避，`get_cursor()` 全部 yield None → 扫描日志/结果静默丢失。
- **修法**：
  - 区分 `PoolError`（池耗尽 → 短暂重试/等待，不 mark_pool_failed）与 `OperationalError`（真连不上 → 走现有退避自愈）。
  - 加有界 checkout 等待；考虑 `statement_timeout`。

## 2. SSE 历史查询移出 event loop
- **位置**：`escan/web/sse.py:205-220`
- **问题**：`sse_log_generator` 在 async 生成器内同步 `get_cursor()`+`get_scan_logs()`，阻塞唯一 uvicorn event loop。
- **修法**：历史查询经 `run_in_executor`/threadpool 执行。

## 3. 日志批量写入
- **位置**：`escan/orchestrator.py:54-66`（`_log_scan_event`）
- **问题**：每条日志新开池连接+commit；nuclei 每行 stderr 触发（orchestrator.py:467-470, nuclei.py:99-108），加剧池竞争（与 #1 叠加）。
- **修法**：日志入队 + 后台单写线程批量 flush（或最小去抖）。

## 4. fofa.py 违反 config.get() 热重载契约
- **位置**：`escan/pipeline/fofa.py:18`（模块级 import `FOFA_OFFICIAL_API`，运行时读取 L530）
- **问题**：改 `.env.local` 后 FOFA 官方 API 地址不生效。
- **修法**：改为运行时 `config.get("FOFA_OFFICIAL_API")`。

## 5. resume_scan 绕过并发检查
- **位置**：`escan/web/routes/scans.py:330-345`
- **问题**：`resume_scan` 未把线程登记进 `_thread_kinds`，绕过 `_check_concurrency`；registry 字典亦无锁（`routes/_common.py:14-17`）。
- **修法**：resume 与新扫描走同一线程注册路径；registry 访问加锁。

## 验收
- `uv run pytest tests/ -v` 全绿；每项修复附对应回归测试（至少 #1、#5）。
