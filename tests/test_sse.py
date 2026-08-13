"""单元测试 — SSE 管理器（线程安全投递 / 注册表清理 / closed 语义）"""

import asyncio
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.web.sse import SSEManager


class TestSSEManagerDelivery:
    def test_async_publish_delivers(self):
        m = SSEManager()

        async def main():
            q = await m.subscribe("t1")
            await m.publish("t1", "progress", {"step": 1})
            msg = await asyncio.wait_for(q.get(), timeout=2)
            assert msg["event"] == "progress"
            assert msg["data"] == {"step": 1}
            await m.unsubscribe("t1", q)

        asyncio.run(main())
        assert "t1" not in m._queues

    def test_sync_publish_from_thread_delivers(self):
        """后台线程 publish_sync → 事件循环侧收到消息（跨线程回归）。"""
        m = SSEManager()

        async def main():
            q = await m.subscribe("t1")
            t = threading.Thread(
                target=m.publish_sync, args=("t1", "log", {"m": "x"})
            )
            t.start()
            msg = await asyncio.wait_for(q.get(), timeout=3)
            t.join()
            assert msg["event"] == "log"
            assert msg["data"] == {"m": "x"}
            await m.unsubscribe("t1", q)

        asyncio.run(main())

    def test_close_delivers_done_to_existing_subscriber(self):
        m = SSEManager()

        async def main():
            q = await m.subscribe("t1")
            m.close_task_sync("t1")
            msg = await asyncio.wait_for(q.get(), timeout=2)
            assert msg["event"] == "done"
            await m.unsubscribe("t1", q)

        asyncio.run(main())

    def test_subscribe_after_close_gets_done_immediately(self):
        """close 后新订阅者第一条消息即 done（不再挂死在 keepalive）。"""
        m = SSEManager()
        m.close_task_sync("t1")

        async def main():
            q = await m.subscribe("t1")
            msg = await asyncio.wait_for(q.get(), timeout=2)
            assert msg["event"] == "done"
            await m.unsubscribe("t1", q)

        asyncio.run(main())

    def test_publish_reopens_closed_task(self):
        """close 之后又有新事件（同一 task 重扫）→ 订阅者不会被陈旧的 done 杀死。"""
        m = SSEManager()

        async def main():
            m.close_task_sync("t1")
            m.publish_sync("t1", "progress", {"step": 2})  # 新扫描事件 → 清除 closed
            q = await m.subscribe("t1")
            m.publish_sync("t1", "progress", {"step": 3})
            msg = await asyncio.wait_for(q.get(), timeout=2)
            assert msg["event"] == "progress"  # 不是 done
            assert msg["data"] == {"step": 3}
            await m.unsubscribe("t1", q)

        asyncio.run(main())


class TestSSEManagerRegistry:
    def test_unsubscribe_cleans_empty_key(self):
        """最后一个订阅者离开后 task 键被清理（防注册表无界增长）。"""
        m = SSEManager()

        async def main():
            q1 = await m.subscribe("t1")
            q2 = await m.subscribe("t1")
            await m.unsubscribe("t1", q1)
            assert "t1" in m._queues
            await m.unsubscribe("t1", q2)
            assert "t1" not in m._queues

        asyncio.run(main())

    def test_drop_oldest_keeps_newest_and_counts(self):
        """队列满时丢最旧、保最新，并累计丢弃计数。"""
        m = SSEManager()

        async def main():
            q = await m.subscribe("t1")
            # 不消费，灌满队列（maxsize=200）
            for i in range(250):
                m.publish_sync("t1", "progress", {"i": i})
            await asyncio.sleep(0.5)  # 等待 call_soon_threadsafe 回调全部执行
            assert m.dropped_count("t1") > 0
            last = None
            while not q.empty():
                last = q.get_nowait()
            assert last["data"]["i"] == 249  # 最后一条消息一定未被丢弃
            await m.unsubscribe("t1", q)

        asyncio.run(main())
