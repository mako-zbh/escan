"""单元测试 — FOFA 代理自动重授权（清 Cookie + 双路径兜底）。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from escan.pipeline import fofa


class FakeCookieJar:
    """requests.cookies 的最小替身（keys/get/set/clear）。"""

    def __init__(self):
        self._d: dict[str, str] = {}

    def set(self, k, v, **kw):
        self._d[k] = v

    def get(self, k):
        return self._d.get(k)

    def keys(self):
        return list(self._d.keys())

    def clear(self):
        self._d.clear()


class FakeSession:
    def __init__(self, gate_first: bool = False, gate_all: bool = False,
                 set_cookie: bool = True):
        self.cookies = FakeCookieJar()
        self._gate_first = gate_first
        self._gate_all = gate_all
        self._set_cookie = set_cookie
        self.posts: list[tuple[str, dict]] = []
        self.gets: list[str] = []

    def get(self, url, **kw):
        self.gets.append(url)
        return type("Resp", (), {"text": "GATE" if self._gate_first else "page"})  # type: ignore[return-value]

    def post(self, url, data=None, **kw):
        self.posts.append((url, data or {}))
        if self._set_cookie:
            self.cookies.set("mk_encrypt_abc", "s3cret")
        if self._gate_all:
            return type("Resp", (), {"text": "GATE"})  # type: ignore[return-value]
        if self._gate_first and len(self.posts) == 1:
            # 第一条授权路径返回拦截页，后续路径放行（模拟双路径兜底场景）
            return type("Resp", (), {"text": "GATE"})  # type: ignore[return-value]
        return type("Resp", (), {"text": "ok"})  # type: ignore[return-value]


@pytest.fixture()
def _env(monkeypatch):
    monkeypatch.setattr(fofa.config, "get",
                        lambda k, d="": {"FOFA_PROXY_PAGEPWD": "pwd123",
                                         "FOFA_API": "https://x.example/function.php"}.get(k, d))
    # 用哨兵文本驱动真实 _is_password_gate 之外的桩判定
    monkeypatch.setattr(fofa, "_is_password_gate", lambda t: t == "GATE")


class TestAuthProxySession:
    def test_auth_success_first_path(self, monkeypatch, _env):
        sess = FakeSession()
        monkeypatch.setattr(fofa, "_get_proxy_session", lambda: sess)
        monkeypatch.setattr(fofa, "_reset_proxy_session",
                            lambda: sess.cookies.clear())
        assert fofa._auth_proxy_session() is True
        # 两条路径都在候选里；首路径成功即返回
        assert len(sess.posts) == 1
        assert "function.php/fofa-vip" in sess.posts[0][0]
        assert sess.posts[0][1] == {"pagepwd": "pwd123"}

    def test_first_path_gate_falls_back_to_root(self, monkeypatch, _env):
        sess = FakeSession(gate_first=True)
        monkeypatch.setattr(fofa, "_get_proxy_session", lambda: sess)
        monkeypatch.setattr(fofa, "_reset_proxy_session",
                            lambda: sess.cookies.clear())
        assert fofa._auth_proxy_session() is True
        assert len(sess.posts) == 2
        assert "function.php/fofa-vip" in sess.posts[0][0]
        assert sess.posts[1][0].endswith("/fofa-vip")

    def test_all_paths_gate_fails(self, monkeypatch, _env):
        sess = FakeSession(gate_all=True)
        monkeypatch.setattr(fofa, "_get_proxy_session", lambda: sess)
        monkeypatch.setattr(fofa, "_reset_proxy_session",
                            lambda: sess.cookies.clear())
        assert fofa._auth_proxy_session() is False
        assert len(sess.posts) == 2

    def test_missing_pagepwd(self, monkeypatch):
        monkeypatch.setattr(fofa.config, "get", lambda k, d="": "")
        assert fofa._auth_proxy_session() is False

    def test_cookies_cleared_before_auth(self, monkeypatch, _env):
        """旧 mk_encrypt Cookie 会干扰授权 → 授权前必须清空（历史故障根因）。"""
        sess = FakeSession()
        sess.cookies.set("mk_encrypt_stale", "old")
        cleared: list[bool] = []

        def _reset():
            sess.cookies.clear()
            cleared.append(True)

        monkeypatch.setattr(fofa, "_get_proxy_session", lambda: sess)
        monkeypatch.setattr(fofa, "_reset_proxy_session", _reset)
        assert fofa._auth_proxy_session() is True
        assert cleared == [True]
        assert "mk_encrypt_stale" not in sess.cookies.keys()
