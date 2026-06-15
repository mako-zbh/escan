"""SSE 事件流管理器 — 实时推送扫描进度和日志。"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import defaultdict

from ..logging_config import get_logger

logger = get_logger("web.sse")


class SSEManager:
    """管理每个 task_id 的 SSE 消息队列，支持 publish/subscribe 模型。

    同时提供 async publish() 和线程安全 publish_sync() 两种发布方式。
    队列满时丢弃最旧消息（drop-oldest）而非静默丢弃新消息，并累计丢弃计数。
    """

    def __init__(self):
        self._queues: dict[str, list[asyncio.Queue]] = defaultdict(list)
        self._lock = asyncio.Lock()
        self._sync_lock = threading.Lock()  # 线程安全锁
        self._dropped: dict[str, int] = defaultdict(int)  # task_id → 累计丢弃数

    def _put_dropping_oldest(self, task_id: str, q: asyncio.Queue, payload: dict) -> None:
        """入队；满时丢弃最旧消息并累计计数，保证新消息不丢。"""
        try:
            q.put_nowait(payload)
        except asyncio.QueueFull:
            try:
                q.get_nowait()  # 丢弃最旧
            except asyncio.QueueEmpty:
                pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass  # 极端情况（并发）仍放弃
            self._dropped[task_id] += 1
            # 每 100 次丢弃告警一次，避免刷屏
            if self._dropped[task_id] % 100 == 0:
                logger.warning(
                    "SSE 队列 %s 已丢弃 %d 条旧消息（订阅端消费过慢）",
                    task_id, self._dropped[task_id],
                )

    def dropped_count(self, task_id: str) -> int:
        """返回某任务的累计丢弃消息数（供诊断用）。"""
        return self._dropped.get(task_id, 0)

    async def subscribe(self, task_id: str) -> asyncio.Queue:
        """订阅一个任务的 SSE 事件流，返回专用队列。"""
        async with self._lock:
            q: asyncio.Queue = asyncio.Queue(maxsize=200)
            self._queues[task_id].append(q)
            return q

    async def unsubscribe(self, task_id: str, queue: asyncio.Queue) -> None:
        """取消订阅。"""
        async with self._lock:
            try:
                self._queues[task_id].remove(queue)
            except ValueError:
                pass

    async def publish(self, task_id: str, event: str, data: dict) -> None:
        """向所有订阅者广播一个 SSE 事件（协程安全）。"""
        payload = {"event": event, "data": data}
        async with self._lock:
            queues = list(self._queues.get(task_id, []))
        for q in queues:
            self._put_dropping_oldest(task_id, q, payload)

    def publish_sync(self, task_id: str, event: str, data: dict) -> None:
        """线程安全的同步发布 — 后台线程直接调用，无需事件循环。"""
        payload = {"event": event, "data": data}
        with self._sync_lock:
            queues = list(self._queues.get(task_id, []))
        for q in queues:
            self._put_dropping_oldest(task_id, q, payload)

    def close_task_sync(self, task_id: str) -> None:
        """线程安全的关闭任务 — 后台线程直接调用。"""
        with self._sync_lock:
            queues = self._queues.pop(task_id, [])
        for q in queues:
            try:
                q.put_nowait({"event": "done", "data": {"message": "scan completed"}})
            except asyncio.QueueFull:
                pass

    async def close_task(self, task_id: str) -> None:
        """关闭一个任务的所有连接。"""
        async with self._lock:
            queues = self._queues.pop(task_id, [])
        for q in queues:
            await q.put({"event": "done", "data": {"message": "scan completed"}})


sse_manager = SSEManager()


async def sse_progress_generator(task_id: str):
    """SSE 异步生成器 — 扫描进度流。"""
    queue = await sse_manager.subscribe(task_id)
    try:
        # 发送初始连接事件
        yield f"event: connected\ndata: {json.dumps({'task_id': task_id})}\n\n"

        while True:
            try:
                msg = await asyncio.wait_for(queue.get(), timeout=15.0)
            except asyncio.TimeoutError:
                # 心跳保持连接
                yield ": keepalive\n\n"
                continue

            if msg.get("event") == "done":
                yield f"event: done\ndata: {json.dumps(msg['data'])}\n\n"
                break

            yield f"event: {msg['event']}\ndata: {json.dumps(msg['data'], ensure_ascii=False)}\n\n"
    except asyncio.CancelledError:
        pass
    finally:
        await sse_manager.unsubscribe(task_id, queue)


async def sse_log_generator(task_id: str):
    """SSE 异步生成器 — 扫描日志流。

    无竞态实现：先订阅实时队列，再读 DB 历史，用历史最大 id 作为水位线
    去重队列中重叠的消息，确保回放窗口期内的日志既不丢也不重复。
    """
    from datetime import datetime as _dt

    # 1) 先订阅实时队列（订阅之后产生的消息都会进队列）
    queue = await sse_manager.subscribe(f"{task_id}:logs")

    # 2) 读 DB 历史日志（最新 100 条），记录最大 id 作为去重水位线
    from ..database.connection import get_cursor as _gc
    from ..database.dao import get_scan_logs as _get_logs
    history: list[dict] = []
    high_watermark = 0
    with _gc() as cur:
        if cur is not None:
            history = _get_logs(cur, task_id, limit=100, offset=0)
    if history:
        high_watermark = max((log.get("id") or 0) for log in history)

    # 3) 按时间正序回放历史（DB 是 DESC，需反转）
    yield f"event: connected\ndata: {json.dumps({'task_id': task_id})}\n\n"
    for log in reversed(history):
        for _k, _v in log.items():
            if isinstance(_v, _dt):
                log[_k] = _v.isoformat()
        yield f"event: log\ndata: {json.dumps(log, ensure_ascii=False)}\n\n"

    # 4) 消费实时队列：跳过 id <= 水位线的（回放窗口期重叠的消息）
    try:
        while True:
            try:
                msg = await asyncio.wait_for(queue.get(), timeout=15.0)
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
                continue

            if msg.get("event") == "done":
                yield f"event: done\ndata: {json.dumps(msg['data'])}\n\n"
                break

            # 去重：DB 日志事件带 id，小于等于水位线的已在历史回放过
            data = msg.get("data", {})
            msg_id = data.get("id")
            if isinstance(msg_id, int) and msg_id <= high_watermark:
                continue

            yield f"event: {msg['event']}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"
    except asyncio.CancelledError:
        pass
    finally:
        await sse_manager.unsubscribe(f"{task_id}:logs", queue)
