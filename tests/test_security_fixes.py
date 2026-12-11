"""回归测试 — 审查报告确认的安全/正确性缺陷（P0 修复后防复发）。"""

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi import HTTPException


class TestSpaFallbackTraversal:
    """SPA 兜底路由路径遍历：/..%2f..%2f.env.local 必须不能读到项目根文件。"""

    def test_parent_traversal_blocked(self, monkeypatch, tmp_path):
        from escan.web import app as web_app

        dist = tmp_path / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("SPA", encoding="utf-8")
        secret = tmp_path / ".env.local"
        secret.write_text("ADMIN_PASSWORD=super-secret", encoding="utf-8")

        monkeypatch.setattr(web_app, "_FRONTEND_DIST", dist)
        app = web_app.create_app()
        route = next(r for r in app.routes
                     if getattr(r, "path", "") == "/{full_path:path}")

        import asyncio
        # 模拟 uvicorn 对 %2f 的 percent-decode 结果
        resp = asyncio.run(route.endpoint("../.env.local"))
        assert "index.html" in resp.path
        assert resp.path != str(secret)

    def test_normal_file_served(self, monkeypatch, tmp_path):
        from escan.web import app as web_app

        dist = tmp_path / "dist"
        dist.mkdir()
        (dist / "index.html").write_text("SPA", encoding="utf-8")
        (dist / "app.js").write_text("JS", encoding="utf-8")
        monkeypatch.setattr(web_app, "_FRONTEND_DIST", dist)
        app = web_app.create_app()
        route = next(r for r in app.routes
                     if getattr(r, "path", "") == "/{full_path:path}")
        import asyncio
        resp = asyncio.run(route.endpoint("app.js"))
        assert resp.path == str(dist / "app.js")


class TestSaveSettingsNewlineInjection:
    """配置值含换行可注入任意键（HOST=0.0.0.0），必须 400 拒绝。"""

    def test_newline_value_rejected(self, monkeypatch):
        from escan.web import routes

        monkeypatch.setattr(routes, "_write_env_local",
                            lambda d: (_ for _ in ()).throw(AssertionError("不应写入")))
        body = routes.SettingsSaveRequest(
            values={"HOST": "127.0.0.1\nADMIN_PASSWORD=hacked"})
        with pytest.raises(HTTPException) as ei:
            routes.save_settings(body)
        assert ei.value.status_code == 400

    def test_cr_value_rejected(self, monkeypatch):
        from escan.web import routes

        monkeypatch.setattr(routes, "_write_env_local", lambda d: None)
        body = routes.SettingsSaveRequest(values={"HOST": "127.0.0.1\rX=1"})
        with pytest.raises(HTTPException) as ei:
            routes.save_settings(body)
        assert ei.value.status_code == 400


class TestOrchestratorStep4ConfigName:
    """run_categorized_step4 曾用裸名 config → NameError（现已修复）。"""

    def test_step4_domain_only_no_nameerror(self, tmp_path, monkeypatch):
        from escan.pipeline.orchestrator import run_categorized_step4

        out = tmp_path / "out"
        out.mkdir()
        (out / "nuclei_results.txt").write_text(
            "[test-tpl] [http] [high] http://example.com\n", encoding="utf-8")
        # 域名会触发 MIIT 查询 → 打桩，只验证 config 名字已绑定（修复前 NameError）
        monkeypatch.setattr("escan.pipeline.miit_icp.query_icp_batch",
                            lambda domains: [])
        result = run_categorized_step4(out, task_id=None,
                                       stop_event=threading.Event())
        assert result == 0


class TestConverterSanitize:
    def test_path_traversal_ids(self):
        from escan.agent.converter import sanitize_template_id
        assert sanitize_template_id("../evil") == "evil"
        assert sanitize_template_id("..") == "template"
        assert sanitize_template_id("a/../../b") == "a-.-.-b"
        assert sanitize_template_id("ok-id_v1") == "ok-id_v1"
        assert sanitize_template_id("中文 模板") == "template"

    def test_call_deepseek_no_key_no_retry(self, monkeypatch):
        from escan.agent import converter

        sleeps = []
        monkeypatch.setattr("escan.utils.retry.time.sleep",
                            lambda s: sleeps.append(s))
        monkeypatch.setattr("escan.config.get", lambda k, d="": "")
        with pytest.raises(RuntimeError, match="DEEPSEEK_API_KEY"):
            converter.call_deepseek([{"role": "user", "content": "x"}])
        assert sleeps == []  # 配置错误不进入重试


class TestPoolSelfHeal:
    """连接池运行期失效 → mark_pool_failed → 退避后重建。"""

    def test_getconn_failure_marks_failed(self, monkeypatch):
        from escan.database import connection

        class BadPool:
            def getconn(self):
                raise RuntimeError("pool exhausted")

        monkeypatch.setattr(connection, "_ensure_pool", lambda: BadPool())
        monkeypatch.setattr(connection, "_pool_state", "ok")
        assert connection.get_connection() is None
        assert connection._pool_state == "failed"

    def test_closed_conns_trigger_rebuild(self, monkeypatch):
        from escan.database import connection

        class DeadConn:
            closed = True

            def close(self):
                pass

        class DeadPool:
            def getconn(self):
                return DeadConn()

        monkeypatch.setattr(connection, "_ensure_pool", lambda: DeadPool())
        monkeypatch.setattr(connection, "_pool_state", "ok")
        assert connection.get_connection() is None
        assert connection._pool_state == "failed"


class TestPoolExhaustion:
    """池耗尽（PoolError）≠ 池死掉：有界等待归还，绝不 mark_pool_failed。

    回归背景：并发突发（SSE 日志流 + API）借空 maxconn 时，旧实现把
    PoolError 当致命错误打入 10s 退避，get_cursor() 全部 yield None，
    日志/结果静默丢失。
    """

    def test_poolerror_waits_then_returns_conn(self, monkeypatch):
        from psycopg2.pool import PoolError

        from escan.database import connection

        attempts = {"n": 0}

        class Conn:
            closed = False

        class FlakyPool:
            def getconn(self):
                if attempts["n"] < 2:
                    attempts["n"] += 1
                    raise PoolError("connection pool exhausted")
                return Conn()

        class _Cfg:
            @staticmethod
            def getfloat(key, default=""):
                return 0.5  # 有界等待 0.5s，两次借空约 0.2s 后借到

        monkeypatch.setattr(connection, "_ensure_pool", lambda: FlakyPool())
        monkeypatch.setattr(connection, "_pool_state", "ok")
        monkeypatch.setattr(connection, "config", _Cfg)
        conn = connection.get_connection()
        assert conn is not None
        assert connection._pool_state == "ok"  # 未被打入退避
        connection._conn_owner.pop(id(conn), None)  # 清理测试残留

    def test_pool_exhausted_returns_none_without_marking_failed(self, monkeypatch):
        from psycopg2.pool import PoolError

        from escan.database import connection

        class FullPool:
            def getconn(self):
                raise PoolError("connection pool exhausted")

        class _Cfg:
            @staticmethod
            def getfloat(key, default=""):
                return 0.0  # 不等待，借空立即放弃

        monkeypatch.setattr(connection, "_ensure_pool", lambda: FullPool())
        monkeypatch.setattr(connection, "_pool_state", "ok")
        monkeypatch.setattr(connection, "config", _Cfg)
        assert connection.get_connection() is None
        assert connection._pool_state == "ok"  # 关键：不 mark_pool_failed
