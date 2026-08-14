"""单元测试 — miit_icp 串行化锁的自死锁回归

历史 bug：query_icp_single 持有 _miit_lock 进入 asyncio.run，
协程内 _get_beian 再次获取同一把非重入锁 → 自死锁（MIIT 查询
永久挂起，原项目无此锁所以正常）。本测试保证该路径不再死锁。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.pipeline import miit_icp as miit


class TestNoDeadlock:
    def test_query_icp_single_inits_beian_without_deadlock(self, monkeypatch):
        """锁内调用 _get_beian 不得再抢锁（真实执行 beian 初始化）。"""
        # 若再次死锁，本用例会挂死（pytest 超时兜底）
        async def fake_query(name, page_size=20):
            b = miit._get_beian()
            assert b is not None
            return {"code": 200, "params": {"list": [], "total": 0}}

        monkeypatch.setattr(miit, "_query_single_async", fake_query)
        r = miit.query_icp_single("example.com")
        assert r["code"] == 200

    def test_get_beian_cached(self, monkeypatch):
        """单例缓存：第二次直接复用实例。"""
        async def fake_query(name, page_size=20):
            b1 = miit._get_beian()
            b2 = miit._get_beian()
            assert b1 is b2
            return {"code": 200, "params": {"list": [], "total": 0}}

        monkeypatch.setattr(miit, "_query_single_async", fake_query)
        r = miit.query_icp_single("example.com")
        assert r["code"] == 200
