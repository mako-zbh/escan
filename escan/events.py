"""进程内事件总线 — pipeline 与 web 解耦的发布/订阅层。

pipeline 只依赖本模块发布事件，绝不 import web；
web 在应用启动时订阅（web/routes → web/sse 桥接），转发到 SSE。
同步分发（与原 sse_manager.publish_sync 语义一致）；
handler 异常吞掉记 debug，绝不阻断发布方（扫描线程）。
"""

from __future__ import annotations

import threading
from collections.abc import Callable

from .logging_config import get_logger

logger = get_logger("events")

WILDCARD = "*"

_lock = threading.Lock()
_handlers: dict[str, list] = {}  # topic → [handler(topic, event, data)]


def subscribe(topic: str, handler: Callable[[str, str, dict], None]) -> None:
    """订阅指定 topic（或 WILDCARD）。handler 签名: (topic, event, data) -> None。"""
    with _lock:
        _handlers.setdefault(topic, []).append(handler)


def unsubscribe(topic: str, handler: Callable[[str, str, dict], None]) -> None:
    """取消订阅（幂等）。"""
    with _lock:
        lst = _handlers.get(topic)
        if lst and handler in lst:
            lst.remove(handler)


def publish(topic: str, event: str, data: dict) -> None:
    """同步分发事件到该 topic 与 WILDCARD 的全部订阅者。无订阅者时为 no-op。"""
    with _lock:
        targets = [*(h for h in _handlers.get(topic, ())),
                   *(h for h in _handlers.get(WILDCARD, ()))]
    for handler in targets:
        try:
            handler(topic, event, data)
        except Exception as e:
            logger.debug("事件处理失败 (topic=%s event=%s): %s", topic, event, e,
                         exc_info=True)


def publish_log(task_id: str | None, step: int | None, level: str,
                message: str) -> None:
    """发布扫描日志事件（SSE 端格式与原 publish_sync 一致）。"""
    if task_id is None:
        return
    publish(f"{task_id}:logs", "log", {
        "id": None, "step": step, "level": level,
        "message": message, "created_at": None,
    })
