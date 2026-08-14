"""HTTP 级 API 回归测试 — FastAPI TestClient（不依赖数据库，CI 可跑）。

覆盖审查报告指出的"44 端点零测试"缺口中的关键路径：
认证开关行为、SPA 兜底路径遍历（真实 %2f 编码）、设置页读写、
stop/resume 竞态防护。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient

ADMIN = ("admin", "test-secret-123")


@pytest.fixture()
def client(monkeypatch):
    """强制启用认证（与 .env.local 状态无关），返回已登录的 TestClient。"""
    from escan import config

    real_get = config.get

    def fake_get(key, default=""):
        if key == "ADMIN_PASSWORD":
            return ADMIN[1]
        if key == "ADMIN_USERNAME":
            return ADMIN[0]
        return real_get(key, default)

    monkeypatch.setattr("escan.config.get", fake_get)
    from escan.web.app import app
    return TestClient(app)


def _login(c) -> str:
    resp = c.post("/api/auth/login", json={"username": ADMIN[0], "password": ADMIN[1]})
    assert resp.status_code == 200, resp.text
    return resp.json()["token"]


class TestAuthMatrix:
    def test_unauthorized_without_token(self, client):
        for path in ("/api/stats", "/api/templates", "/api/settings",
                     "/api/intel/entries", "/api/proxy/status"):
            assert client.get(path).status_code == 401, path

    def test_login_wrong_password(self, client):
        resp = client.post("/api/auth/login",
                           json={"username": ADMIN[0], "password": "wrong"})
        assert resp.status_code == 401

    def test_authorized_with_token(self, client):
        token = _login(client)
        # 无 DB 环境下 503 也算"鉴权通过"（业务端点允许 DB 不可用降级）
        for path in ("/api/stats", "/api/templates", "/api/settings/meta"):
            resp = client.get(path, headers={"Authorization": f"Bearer {token}"})
            assert resp.status_code in (200, 503), path

    def test_public_endpoints_no_auth(self, client):
        assert client.get("/api/health").status_code == 200
        assert client.post("/api/auth/login", json={
            "username": ADMIN[0], "password": "bad"}).status_code == 401


class TestSpaTraversalOverHttp:
    """真实 ASGI 链路上的路径遍历：uvicorn 会 percent-decode %2f。"""

    def test_encoded_traversal_returns_index(self, client):
        # httpx 保留 %2f 原样进入 ASGI path，starlette 解码后为 "../.."
        resp = client.get("/..%2f..%2f.env.local")
        assert resp.status_code == 200
        body = resp.text.lower()
        assert "admin_password" not in body  # 不泄露密钥
        assert "<!doctype html" in body or "<html" in body

    def test_plain_traversal_blocked(self, client):
        resp = client.get("/../../.env.local")
        assert resp.status_code in (200, 404)
        assert "admin_password" not in resp.text.lower()


class TestSettingsApi:
    def test_save_settings_ok(self, client, monkeypatch):
        from escan.web import routes
        monkeypatch.setattr(routes, "_write_env_local", lambda d: None)
        token = _login(client)
        resp = client.put("/api/settings", json={"values": {"LOG_LEVEL": "INFO"}},
                          headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200

    def test_save_settings_unknown_key(self, client):
        token = _login(client)
        resp = client.put("/api/settings", json={"values": {"NOPE_KEY": "x"}},
                          headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 400

    def test_save_settings_newline_rejected(self, client):
        token = _login(client)
        resp = client.put(
            "/api/settings",
            json={"values": {"HOST": "127.0.0.1\nADMIN_PASSWORD=hacked"}},
            headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 400


class TestResumeRace:
    def test_resume_rejected_while_thread_alive(self, client, monkeypatch):
        from escan.web import routes

        class FakeThread:
            def is_alive(self):
                return True

        monkeypatch.setitem(routes._scan_threads,
                            "22222222-2222-2222-2222-222222222222", FakeThread())
        token = _login(client)
        resp = client.post(
            "/api/scans/22222222-2222-2222-2222-222222222222/resume",
            headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 400
        assert "尚未退出" in resp.json()["detail"]

    def test_resume_unknown_task_404(self, client):
        token = _login(client)
        resp = client.post(
            "/api/scans/11111111-1111-1111-1111-111111111111/resume",
            headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code in (404, 503)  # 无 DB → 503，有 DB → 404

    def test_resume_invalid_task_id_404(self, client):
        token = _login(client)
        resp = client.post("/api/scans/no-such-task/resume",
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 404
