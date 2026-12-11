"""pipeline 共享控制流异常与停止信号。"""

from __future__ import annotations

import threading


class StopScanException(Exception):
    """扫描被用户主动停止。"""
    pass


def check_stop(stop_event: threading.Event | None) -> None:
    """检查停止标志，若被设置则抛出 StopScanException。"""
    if stop_event and stop_event.is_set():
        raise StopScanException("扫描已停止")
