"""单元测试 — auth 监听地址安全检查辅助函数"""

import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.web import auth as auth_mod
from escan.web.auth import is_loopback_host


class TestIsLoopbackHost:
    def test_loopback_addresses(self):
        assert is_loopback_host("127.0.0.1")
        assert is_loopback_host("127.0.0.53")
        assert is_loopback_host("::1")
        assert is_loopback_host("localhost")
        assert is_loopback_host("LOCALHOST")

    def test_non_loopback_addresses(self):
        assert not is_loopback_host("0.0.0.0")
        assert not is_loopback_host("::")
        assert not is_loopback_host("192.168.1.5")
        assert not is_loopback_host("8.8.8.8")
        assert not is_loopback_host("example.com")

    def test_empty_and_none(self):
        assert not is_loopback_host("")
        assert not is_loopback_host(None)


class TestLogAuthBindWarning:
    def test_warning_when_no_auth_and_exposed(self, monkeypatch, caplog):
        """无认证 + 监听 0.0.0.0 → 必须输出 warning。"""
        monkeypatch.setattr(auth_mod, "is_auth_enabled", lambda: False)
        logger = logging.getLogger("test.auth.warn")
        with caplog.at_level(logging.WARNING, logger="test.auth.warn"):
            auth_mod.log_auth_bind_warning(logger, host="0.0.0.0")
        assert any("0.0.0.0" in r.message for r in caplog.records)

    def test_info_when_loopback(self, monkeypatch, caplog):
        """无认证 + 回环监听 → info 提示即可，非 warning。"""
        monkeypatch.setattr(auth_mod, "is_auth_enabled", lambda: False)
        logger = logging.getLogger("test.auth.info")
        with caplog.at_level(logging.INFO, logger="test.auth.info"):
            auth_mod.log_auth_bind_warning(logger, host="127.0.0.1")
        assert any("127.0.0.1" in r.message for r in caplog.records)
        assert not any(r.levelno >= logging.WARNING for r in caplog.records)

    def test_silent_when_auth_enabled(self, monkeypatch, caplog):
        """已启用认证 → 不输出任何告警。"""
        monkeypatch.setattr(auth_mod, "is_auth_enabled", lambda: True)
        logger = logging.getLogger("test.auth.silent")
        with caplog.at_level(logging.WARNING, logger="test.auth.silent"):
            auth_mod.log_auth_bind_warning(logger, host="0.0.0.0")
        assert caplog.records == []
