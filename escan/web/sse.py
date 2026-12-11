"""SSE 事件流管理器 — 实时推送扫描进度和日志。"""

from __future__ import annotations

import asyncio
import json
import threading
from collections import defaultdict

from ..logging_config import get_logger

logger = get_logger("web.sse")

# closed 集合容量上限：防止历史任务 id 无界增长
_CLOSED_CAP = 512


class SSEManager:
    """管理每个 task_id 的 SSE 消息队列，支持 publish/subscribe 模型。

    线程安全设计：
    - 每个订阅者队列绑定其所属事件循环（loop），发布（含后台线程的
      publish_sync）一律通过 loop.call_soon_threadsafe 投递，
      从不跨线程直接操作 asyncio.Queue。
    - 队列满时丢弃最旧消息（drop-oldest）而非静默丢弃新消息，并累计丢弃计数。
    - unsubscribe 时清理空键，订阅注册表不会无界增长。
    - 任务 close 后新到的订阅者立即收到 done，不会挂死在 keepalive。
    """

    def __init__(self):
        # task_id → [(queue, loop)]；queue 只能由 loop 所属线程操作
        self._queues: dict[str, list[tuple[asyncio.Queue, asyncio.AbstractEventLoop]]] = defaultdict(list)
        # 使用 threading.Lock 保护 _queues/_closed，async 和 sync 路径共用同一把锁
        self._lock = threading.Lock()
        # task_id → 累计丢弃数（诊断用，独立锁保护）
        self._dropped: dict[str, int] = defaultdict(int)
        self._dropped_lock = threading.Lock()
        # 已 close 的任务 id（有界集合，防止无界增长）
        self._closed: set[str] = set()

    def _put_dropping_oldest(self, task_id: str, q: asyncio.Queue, payload: dict) -> None:
        """入队；满时丢弃最旧消息并累计计数，保证新消息不丢。

        仅在队列所属事件循环线程内被调度执行（call_soon_threadsafe）。
        """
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
            with self._dropped_lock:
                self._dropped[task_id] += 1
                dropped = self._dropped[task_id]
            # 每 100 次丢弃告警一次，避免刷屏
            if dropped % 100 == 0:
                logger.warning(
                    "SSE 队列 %s 已丢弃 %d 条旧消息（订阅端消费过慢）",
                    task_id, dropped,
                )

    def dropped_count(self, task_id: str) -> int:
        """返回某任务的累计丢弃消息数（供诊断用）。"""
        with self._dropped_lock:
            return self._dropped.get(task_id, 0)

    def _broadcast(self, task_id: str, payload: dict, mark_open: bool = False) -> None:
        """向所有订阅者投递消息（线程安全，可跨线程调用）。"""
        with self._lock:
            if mark_open:
                self._closed.discard(task_id)  # 有新事件 → 任务不再视为已结束
            entries = list(self._queues.get(task_id, []))
        for q, loop in entries:
            try:
                loop.call_soon_threadsafe(self._put_dropping_oldest, task_id, q, payload)
            except RuntimeError:
                # loop 已关闭（进程退出阶段）：丢弃
                logger.debug("SSE 投递失败（loop 已关闭）: %s", task_id)

    async def subscribe(self, task_id: str) -> asyncio.Queue:
        """订阅一个任务的 SSE 事件流，返回专用队列。

        若任务已 close（close_task_sync 之后），立即向队列投递 done，
        订阅者读到的第一条消息即为 done，不会无限等待 keepalive。
        """
        loop = asyncio.get_running_loop()
        with self._lock:
            q: asyncio.Queue = asyncio.Queue(maxsize=200)
            self._queues[task_id].append((q, loop))
            closed = task_id in self._closed
        if closed:
            try:
                loop.call_soon_threadsafe(
                    self._put_dropping_oldest, task_id, q,
                    {"event": "done", "data": {"message": "scan completed"}},
                )
            except RuntimeError:
                pass
        return q

    async def unsubscribe(self, task_id: str, queue: asyncio.Queue) -> None:
        """取消订阅；最后一个订阅者离开时清理该 task 的注册表与丢弃计数。"""
        with self._lock:
            entries = self._queues.get(task_id)
            if entries:
                for i, (q, _loop) in enumerate(entries):
                    if q is queue:
                        entries.pop(i)
                        break
                if not entries:
                    del self._queues[task_id]
                    with self._dropped_lock:
                        self._dropped.pop(task_id, None)

    async def publish(self, task_id: str, event: str, data: dict) -> None:
        """向所有订阅者广播一个 SSE 事件（协程安全）。"""
        self._broadcast(task_id, {"event": event, "data": data}, mark_open=True)

    def publish_sync(self, task_id: str, event: str, data: dict) -> None:
        """线程安全的同步发布 — 后台线程直接调用，无需事件循环。"""
        self._broadcast(task_id, {"event": event, "data": data}, mark_open=True)

    def close_task_sync(self, task_id: str) -> None:
        """线程安全的关闭任务 — 向现有订阅者投递 done，并登记 closed。

        之后新订阅者会在 subscribe 时立即收到 done（见 subscribe）。
        """
        with self._lock:
            entries = self._queues.pop(task_id, [])
            if len(self._closed) >= _CLOSED_CAP:
                self._closed.pop()  # 有界：驱逐一个旧任务
            self._closed.add(task_id)
        for q, loop in entries:
            try:
                loop.call_soon_threadsafe(
                    self._put_dropping_oldest, task_id, q,
                    {"event": "done", "data": {"message": "scan completed"}},
                )
            except RuntimeError:
                pass

    async def close_task(self, task_id: str) -> None:
        """关闭一个任务的所有连接（协程侧兼容接口）。"""
        self.close_task_sync(task_id)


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
            except TimeoutError:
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
    #    DB I/O 必须放线程池：同步查询在 async 生成器里会阻塞整个 event loop，
    #    卡住所有 SSE 客户端与 async 路由
    from ..database.connection import get_cursor as _gc
    from ..database.dao import get_scan_logs as _get_logs

    def _fetch_history() -> tuple[list[dict], int]:
        history: list[dict] = []
        with _gc() as cur:
            if cur is not None:
                history = _get_logs(cur, task_id, limit=100, offset=0)
        high = max((log.get("id") or 0) for log in history) if history else 0
        return history, high

    history, high_watermark = await asyncio.to_thread(_fetch_history)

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
            except TimeoutError:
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
