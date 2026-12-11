"""routes 包共享层：公共导入、共享状态（后台线程注册表/并发控制/登录限流）与辅助函数。"""

from __future__ import annotations

import threading

from fastapi import HTTPException

from ... import config  # 运行时配置（并发上限等热生效读取）
from ...database.dao import (  # 漏洞查询 SQL 已收拢进 dao（D-09）；此处仅为旧导入路径兼容 re-export
    _VULN_HOST_EXPR as _VULN_HOST_EXPR,
)
from ...database.dao import (
    _VULN_ICP_EXISTS_SQL as _VULN_ICP_EXISTS_SQL,
)
from ...database.dao import (
    _VULN_ICP_LATERAL as _VULN_ICP_LATERAL,
)
from ...database.dao import (
    _VULN_ICP_NOT_EXISTS_SQL as _VULN_ICP_NOT_EXISTS_SQL,
)
from ...database.dao import (
    _build_vuln_where as _build_vuln_where,
)
from ...logging_config import get_logger

logger = get_logger("web.routes")

# 后台扫描管理（共享注册表：所有域模块经 _common 访问，勿在域模块内重建）
_scan_threads: dict[str, threading.Thread] = {}
_scan_stop_events: dict[str, threading.Event] = {}
# 线程种类登记（并发上限用）：task_id → "scan"（nuclei 扫描）| "intel"（ICP 补全/情报同步）
_thread_kinds: dict[str, str] = {}
# 注册表写锁：登记是一对写（threads+kinds），并发登记/清理时防 check-then-act 竞态
_registry_lock = threading.Lock()


def register_thread(task_id: str, thread: threading.Thread, kind: str) -> None:
    """登记后台线程及种类（_check_concurrency 依赖 kind 完整，勿分开写）。"""
    with _registry_lock:
        _scan_threads[task_id] = thread
        _thread_kinds[task_id] = kind

def _alive_count(kind: str) -> int:
    """统计指定种类的存活后台线程数，顺带清理死线程登记。"""
    dead = [tid for tid, t in _scan_threads.items() if not t.is_alive()]
    for tid in dead:
        _scan_threads.pop(tid, None)
        _scan_stop_events.pop(tid, None)
        _thread_kinds.pop(tid, None)
    return sum(
        1 for tid, k in _thread_kinds.items()
        if k == kind and _scan_threads.get(tid) is not None
        and _scan_threads[tid].is_alive()
    )


def _check_concurrency(kind: str) -> None:
    """超并发上限 → 429 拒绝（不做排队：队列引入等待语义，复杂度高收益低）。"""
    limit_key = "SCAN_MAX_CONCURRENT" if kind == "scan" else "INTEL_MAX_CONCURRENT"
    limit = config.getint(limit_key, "2" if kind == "scan" else "1")
    running = _alive_count(kind)
    if running >= limit:
        raise HTTPException(
            status_code=429,
            detail=f"并发任务已达上限（{running} 个运行中），请停止后再试")

# 登录失败限流（防暴力破解）：client_ip → (失败次数, 窗口起始单调时间)
_login_failures: dict[str, tuple[int, float]] = {}
_login_lock = threading.Lock()
_LOGIN_MAX_FAILURES = 10
_LOGIN_WINDOW_SECONDS = 300.0

# --- 辅助函数 ---

def _serialize(obj):
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_serialize(v) for v in obj]
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    return obj


def _sync_output_dir_from_checkpoint(cur, task_id: str):
    """从断点快照回写 output_dir。"""
    from pathlib import Path as _P

    from ...database.dao import get_checkpoint_output_dir, update_scan_task_output_dir

    output_dir = get_checkpoint_output_dir(cur, task_id)
    if output_dir and _P(output_dir).is_dir():
        update_scan_task_output_dir(cur, output_dir, task_id)
