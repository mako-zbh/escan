"""单元测试 — FOFA 查询节流（_throttle_fofa）

验证：首次调用不等待、相邻调用满足最小间隔、FOFA_DELAY<=0 时完全禁用。
"""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.pipeline import fofa as fofa_mod


def _reset_throttle():
    fofa_mod._last_query_ts = 0.0


def _reset_breaker():
    fofa_mod._conn_fail_count = 0
    fofa_mod._conn_cooldown_until = 0.0


class TestFofaThrottle:
    def test_first_call_no_wait(self, monkeypatch):
        """首个查询立即通过（无历史请求）。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 0.1 if k == "FOFA_DELAY" else d
        )
        _reset_throttle()
        t0 = time.monotonic()
        fofa_mod._throttle_fofa()
        assert time.monotonic() - t0 < 0.05

    def test_second_call_respects_min_interval(self, monkeypatch):
        """相邻查询间隔 >= FOFA_DELAY。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 0.08 if k == "FOFA_DELAY" else d
        )
        _reset_throttle()
        fofa_mod._throttle_fofa()  # 第一次：不等待
        t0 = time.monotonic()
        fofa_mod._throttle_fofa()  # 第二次：等待 >= delay
        assert time.monotonic() - t0 >= 0.08

    def test_disabled_when_delay_zero(self, monkeypatch):
        """FOFA_DELAY=0 → 完全禁言，不等待。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 0.0 if k == "FOFA_DELAY" else d
        )
        _reset_throttle()
        t0 = time.monotonic()
        fofa_mod._throttle_fofa()
        fofa_mod._throttle_fofa()
        assert time.monotonic() - t0 < 0.05

    def test_negative_delay_disabled(self, monkeypatch):
        """负数同样视为禁用。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: -1.0 if k == "FOFA_DELAY" else d
        )
        _reset_throttle()
        t0 = time.monotonic()
        fofa_mod._throttle_fofa()
        fofa_mod._throttle_fofa()
        assert time.monotonic() - t0 < 0.05


class TestFofaBreaker:
    def test_two_failures_trip_cooldown(self, monkeypatch):
        """连续 2 次连接失败 → 进入冷却，_wait_circuit 会等待。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 0.15 if k == "FOFA_COOLDOWN" else d
        )
        _reset_breaker()
        fofa_mod._note_conn_failure()
        fofa_mod._note_conn_failure()  # 达到阈值 → 冷却 0.15s
        t0 = time.monotonic()
        fofa_mod._wait_circuit()
        assert time.monotonic() - t0 >= 0.15

    def test_success_resets_breaker(self, monkeypatch):
        """失败一次后成功 → 不再熔断，_wait_circuit 不等待。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 10.0 if k == "FOFA_COOLDOWN" else d
        )
        _reset_breaker()
        fofa_mod._note_conn_failure()
        fofa_mod._note_conn_success()
        t0 = time.monotonic()
        fofa_mod._wait_circuit()
        assert time.monotonic() - t0 < 0.05

    def test_cooldown_zero_disables_breaker(self, monkeypatch):
        """FOFA_COOLDOWN=0 → 失败不进入冷却。"""
        monkeypatch.setattr(
            fofa_mod.config, "getfloat", lambda k, d: 0.0 if k == "FOFA_COOLDOWN" else d
        )
        _reset_breaker()
        fofa_mod._note_conn_failure()
        fofa_mod._note_conn_failure()
        t0 = time.monotonic()
        fofa_mod._wait_circuit()
        assert time.monotonic() - t0 < 0.05
