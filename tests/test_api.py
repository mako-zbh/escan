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


class _FakeAliveThread:
    def is_alive(self):
        return True


class TestConcurrencyLimits:
    """并发上限：超限 429 拒绝，未超限放行（防连点 N 个 nuclei 进程）。"""

    def _fill(self, monkeypatch, kind: str, n: int, routes):
        for i in range(n):
            tid = f"f{i:08d}-0000-0000-0000-000000000000"
            monkeypatch.setitem(routes._scan_threads, tid, _FakeAliveThread())
            monkeypatch.setitem(routes._thread_kinds, tid, kind)

    def test_scan_over_limit_429(self, client, monkeypatch):
        from escan.web import routes
        self._fill(monkeypatch, "scan", 2, routes)  # 默认上限 2
        token = _login(client)
        resp = client.post("/api/scans", json={"type": "categorized", "engine": "fofa"},
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 429
        assert "上限" in resp.json()["detail"]

    def test_scan_under_limit_allowed(self, client, monkeypatch):
        from escan.web.routes import scans
        # 隔离副作用：不真建任务、不真启动扫描线程（本地有 DB 时也不污染）
        monkeypatch.setattr(scans, "create_scan_task",
                            lambda cur, task_type, engine, output_dir: "test-task")
        monkeypatch.setattr(scans, "_run_scan_bg", lambda *a, **kw: None)
        token = _login(client)
        resp = client.post("/api/scans", json={"type": "categorized", "engine": "fofa"},
                           headers={"Authorization": f"Bearer {token}"})
        # 无 DB → 503（并发检查已通过）；有 DB → 200
        assert resp.status_code in (200, 503)

    def test_intel_sync_over_limit_429(self, client, monkeypatch):
        from escan.web import routes
        self._fill(monkeypatch, "intel", 1, routes)  # 默认上限 1
        token = _login(client)
        resp = client.post("/api/intel/sync", json={"source": "md-dir"},
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 429

    def test_icp_enrich_over_limit_429(self, client, monkeypatch):
        from escan.web import routes
        self._fill(monkeypatch, "intel", 1, routes)
        token = _login(client)
        resp = client.post("/api/icp/enrich", json={"only_missing": True, "vuln_only": True},
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 429

    def test_resume_scan_over_limit_429(self, client, monkeypatch):
        """回归：resume 曾绕过并发上限 —— 续跑与新启动一样受 _check_concurrency 约束。"""
        import contextlib

        from escan.web import routes
        from escan.web.routes import scans

        class FakeCur:
            def execute(self, *a, **k):
                pass

            def fetchone(self):
                return ("categorized", "fofa", "stopped", "/tmp")

        @contextlib.contextmanager
        def fake_cursor():
            yield FakeCur()

        monkeypatch.setattr(scans, "get_cursor", fake_cursor)
        monkeypatch.setattr(scans, "_run_scan_bg", lambda *a, **kw: None)
        self._fill(monkeypatch, "scan", 2, routes)  # 默认上限 2
        token = _login(client)
        resp = client.post(
            "/api/scans/44444444-4444-4444-4444-444444444444/resume",
            headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 429
        assert "上限" in resp.json()["detail"]

    def test_resume_registers_scan_kind(self, client, monkeypatch):
        """回归：resume 线程必须登记 _thread_kinds，否则不参与并发统计。"""
        import contextlib

        from escan.web import routes
        from escan.web.routes import scans

        tid = "44444444-4444-4444-4444-444444444444"

        class FakeCur:
            def execute(self, *a, **k):
                pass

            def fetchone(self):
                return ("categorized", "fofa", "stopped", "/tmp")

        @contextlib.contextmanager
        def fake_cursor():
            yield FakeCur()

        monkeypatch.setattr(scans, "get_cursor", fake_cursor)
        monkeypatch.setattr(scans, "_run_scan_bg", lambda *a, **kw: None)
        token = _login(client)
        resp = client.post(
            f"/api/scans/{tid}/resume",
            headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        try:
            assert routes._thread_kinds.get(tid) == "scan"
            assert tid in routes._scan_threads
        finally:
            routes._scan_threads.pop(tid, None)
            routes._thread_kinds.pop(tid, None)

    def test_dead_threads_not_counted(self, client, monkeypatch):
        from escan.web import routes
        from escan.web.routes import scans

        class DeadThread:
            def is_alive(self):
                return False

        monkeypatch.setitem(routes._scan_threads,
                            "d0000000-0000-0000-0000-000000000000", DeadThread())
        monkeypatch.setitem(routes._thread_kinds,
                            "d0000000-0000-0000-0000-000000000000", "scan")
        monkeypatch.setattr(scans, "create_scan_task",
                            lambda cur, task_type, engine, output_dir: "test-task")
        monkeypatch.setattr(scans, "_run_scan_bg", lambda *a, **kw: None)
        token = _login(client)
        resp = client.post("/api/scans", json={"type": "categorized", "engine": "fofa"},
                           headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code in (200, 503)

    def test_settings_meta_has_concurrency_keys(self, client):
        token = _login(client)
        resp = client.get("/api/settings/meta",
                          headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 200
        keys = {f["key"] for f in resp.json()["fields"]}
        assert {"SCAN_MAX_CONCURRENT", "INTEL_MAX_CONCURRENT"} <= keys
