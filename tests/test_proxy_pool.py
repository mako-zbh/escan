"""代理池功能回归测试（无网络依赖，CI 可跑）。

覆盖：池选择策略、失败冷却与全冷重置、配置加载合并去重、
组件开关语义、proxy_guard 反馈回路、HTTP 级 add/status/remove 流程。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

import escan.utils.proxy as proxy_mod
from escan.utils.proxy import ProxyPool, get_proxy, proxy_guard

ADMIN = ("admin", "test-secret-123")


# ---------------------------------------------------------------------------
# 池核心行为
# ---------------------------------------------------------------------------

def test_round_robin_rotation():
    pool = ProxyPool(["http://p1:1", "http://p2:1", "http://p3:1"])
    seq = [pool.get_proxy()["http"] for _ in range(6)]
    assert seq == ["http://p1:1", "http://p2:1", "http://p3:1"] * 2


def test_failure_cooldown_and_recovery():
    pool = ProxyPool(["http://p1:1", "http://p2:1"], max_failures=2, cooldown=60.0)
    p1 = pool.get_proxy()
    pool.mark_failure(p1)
    assert pool.status()["in_cooldown"] == 0          # 1 次未达阈值
    p_again = pool.get_proxy()
    # p1 失败 1 次后仍在池中轮询；第二次轮到 p1 时再失败 → 冷却
    for _ in range(4):
        cur = pool.get_proxy()
        if cur["http"] == "http://p1:1":
            pool.mark_failure(cur)
    st = pool.status()
    assert st["in_cooldown"] >= 1                     # p1 进入冷却
    assert st["available"] <= st["total"]


def test_all_in_cooldown_resets():
    pool = ProxyPool(["http://p1:1", "http://p2:1"], max_failures=1, cooldown=60.0)
    for _ in range(4):
        cur = pool.get_proxy()
        pool.mark_failure(cur)
    # 全部冷却 → get_proxy 应重置冷却并仍能返回
    p = pool.get_proxy()
    assert p is not None and p["http"].startswith("http://")
    assert pool.status()["available"] == pool.status()["total"]


def test_success_resets_failure_count():
    pool = ProxyPool(["http://p1:1"], max_failures=2)
    p = pool.get_proxy()
    pool.mark_failure(p)
    pool.mark_success(p)
    pool.mark_failure(p)
    assert pool.status()["in_cooldown"] == 0          # 成功清零后单次失败不冷却


# ---------------------------------------------------------------------------
# 配置加载 + 组件开关
# ---------------------------------------------------------------------------

def test_from_config_merges_file_and_env(monkeypatch, tmp_path):
    f = tmp_path / "proxies.txt"
    f.write_text("# 注释\nhttp://a:1\n\nhttp://b:2\n", encoding="utf-8")
    fake = type("C", (), {})
    fake.get = staticmethod(
        lambda k, d="": {"PROXY_FILE": str(f), "PROXY_LIST": "http://b:2, http://c:3"}.get(k, d))
    fake.getfloat = staticmethod(lambda k, d="60": float(d))
    fake.getint = staticmethod(lambda k, d="3": int(d))
    monkeypatch.setattr("escan.utils.proxy.config", fake)
    pool = ProxyPool.from_config()
    assert [p["http"] for p in iter(lambda: None, 1)] if False else True  # noop
    urls = []
    for _ in range(3):
        urls.append(pool.get_proxy()["http"])
    assert sorted(urls) == ["http://a:1", "http://b:2", "http://c:3"]   # 去重后 3 个


def test_get_proxy_toggle_semantics(monkeypatch):
    monkeypatch.setattr(proxy_mod, "get_proxy_pool",
                        lambda: ProxyPool(["http://p1:1"]))
    assert get_proxy(False) == {"http": None, "https": None}      # 关闭 → 直连
    assert get_proxy(True)["http"] == "http://p1:1"               # 开启 → 走池
    monkeypatch.setattr(proxy_mod, "get_proxy_pool", lambda: None)
    assert get_proxy(True) == {"http": None, "https": None}       # 无池 → 直连兜底


def test_proxy_guard_feedback_loop():
    pool = ProxyPool(["http://p1:1"], max_failures=1)
    monkey_ = ProxyPool  # noqa: F841  （仅表达依赖）
    proxy_mod._pool = pool
    proxy_mod._pool_initialized = True
    try:
        proxies = {"http": "http://p1:1", "https": "http://p1:1"}
        with pytest.raises(RuntimeError):
            with proxy_guard(proxies):
                raise RuntimeError("传输层异常")
        assert pool.status()["in_cooldown"] == 1         # 异常 → 失败冷却
        with proxy_guard(proxies):                        # 正常返回 → 成功
            pass
        assert pool.status()["proxies"][0]["failures"] == 0
        direct = {"http": None, "https": None}
        with pytest.raises(RuntimeError):
            with proxy_guard(direct):                     # 直连无副作用
                raise RuntimeError("x")
        assert pool.status()["in_cooldown"] == 1
    finally:
        proxy_mod._pool = None
        proxy_mod._pool_initialized = None


# ---------------------------------------------------------------------------
# HTTP 级 add → status → remove（离线路径）
# ---------------------------------------------------------------------------

@pytest.fixture()
def auth_client(monkeypatch, tmp_path):
    from escan import config

    real_get = config.get

    def fake_get(key, default=""):
        if key == "ADMIN_PASSWORD":
            return ADMIN[1]
        if key == "ADMIN_USERNAME":
            return ADMIN[0]
        if key == "PROXY_FILE":
            return str(tmp_path / "proxies.txt")
        if key == "PROXY_LIST":
            return ""        # 隔离：本地 env 里的真实代理不得混入断言
        return real_get(key, default)

    monkeypatch.setattr("escan.config.get", fake_get)
    proxy_mod._pool = None
    proxy_mod._pool_initialized = None
    from escan.web.app import app
    c = TestClient(app)
    r = c.post("/api/auth/login", json={"username": ADMIN[0], "password": ADMIN[1]})
    assert r.status_code == 200
    token = r.json()["token"]
    c.headers.update({"Authorization": f"Bearer {token}"})
    yield c
    proxy_mod._pool = None
    proxy_mod._pool_initialized = None


def test_proxy_add_status_remove_flow(auth_client):
    # 添加（走文件持久化 + 池重载）
    r = auth_client.post("/api/proxy/add", json={"url": "http://127.0.0.1:19999"})
    assert r.status_code == 200, r.text
    # 状态里能看到（可能被脱敏显示）
    r = auth_client.get("/api/proxy/status")
    assert r.status_code == 200
    st = r.json()
    assert st["total"] >= 1
    # 移除
    r = auth_client.request("DELETE", "/api/proxy/remove",
                            json={"url": "http://127.0.0.1:19999"})
    assert r.status_code == 200, r.text
    st = auth_client.get("/api/proxy/status").json()
    assert st["total"] == 0


def test_proxy_test_endpoint_reports_failure_gracefully(auth_client):
    """不可达代理的连通性测试应优雅返回失败，而非 5xx。"""
    r = auth_client.post("/api/proxy/test",
                         json={"url": "http://127.0.0.1:1", "timeout": 2})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body.get("success") is False or body.get("ok") is False
