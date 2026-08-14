"""单元测试 — DB 连接池热切换（配置修改后新请求走新池，旧池连接安全关闭）"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.database import connection as conn_mod


class _FakePool:
    """ThreadedConnectionPool 的最小替身。"""
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.closed = False
        self.borrowed: list[object] = []

    def getconn(self):
        obj = object()
        self.borrowed.append(obj)
        return obj

    def putconn(self, obj):
        self.borrowed.remove(obj)

    def closeall(self):
        self.closed = True


def _reset():
    conn_mod._pool = None
    conn_mod._pool_sig = None
    conn_mod._pool_state = None
    conn_mod._last_fail_ts = 0.0
    conn_mod._conn_owner.clear()
    conn_mod._old_pools.clear()


def _sig(host="dbhost", port="5432", name="mydb", user="u", pw=""):
    return (host, port, name, user, pw)


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    _reset()
    yield
    _reset()


def _patch_config(monkeypatch, sig):
    def fake_get(key, default=""):
        return dict(zip(("DB_HOST", "DB_PORT", "DB_NAME", "DB_USER", "DB_PASSWORD"), sig)).get(key, default)
    monkeypatch.setattr(conn_mod.config, "get", fake_get)


class TestPoolHotSwap:
    def test_same_config_reuses_pool(self, monkeypatch):
        _patch_config(monkeypatch, _sig())
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _FakePool)
        p1 = conn_mod._ensure_pool()
        p2 = conn_mod._ensure_pool()
        assert p1 is p2
        assert conn_mod._pool_sig == _sig()

    def test_config_change_swaps_pool(self, monkeypatch):
        _patch_config(monkeypatch, _sig())
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _FakePool)
        p1 = conn_mod._ensure_pool()
        _patch_config(monkeypatch, _sig(name="newdb"))
        p2 = conn_mod._ensure_pool()
        assert p2 is not p1
        assert p2.kwargs["dbname"] == "newdb"
        assert p1 in conn_mod._old_pools

    def test_failed_swap_keeps_old_pool(self, monkeypatch):
        """新配置建池失败时保留旧池，服务不中断。"""
        _patch_config(monkeypatch, _sig())
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _FakePool)
        p1 = conn_mod._ensure_pool()

        def _boom(**kwargs):
            raise RuntimeError("connect refused")
        _patch_config(monkeypatch, _sig(name="bad"))
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _boom)
        p2 = conn_mod._ensure_pool()
        assert p2 is p1  # 仍服务旧池
        assert conn_mod._pool_state == "failed"

    def test_no_host_returns_none_and_recoverable(self, monkeypatch):
        """DB_HOST 为空 → None；后补配置后下次即建池（无粘滞）。"""
        _patch_config(monkeypatch, _sig(host=""))
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _FakePool)
        assert conn_mod._ensure_pool() is None
        _patch_config(monkeypatch, _sig(host="dbhost"))
        assert conn_mod._ensure_pool() is not None

    def test_old_pool_connection_closed_on_put(self, monkeypatch):
        """热切换后，旧池借出的连接归还时被关闭，旧池最终整体关闭。"""
        _patch_config(monkeypatch, _sig())
        monkeypatch.setattr(conn_mod, "ThreadedConnectionPool", _FakePool)
        conn = conn_mod.get_connection()
        assert conn_mod._pool is not None
        old_pool = conn_mod._pool

        _patch_config(monkeypatch, _sig(name="newdb"))
        conn_mod.get_connection()  # 触发切换
        assert old_pool in conn_mod._old_pools

        conn_mod.put_connection(conn)  # 旧池连接归还 → 关闭并收割旧池
        assert old_pool.closed is True
        assert old_pool not in conn_mod._old_pools
