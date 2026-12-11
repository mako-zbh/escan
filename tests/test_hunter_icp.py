"""Hunter 有备案筛选（HUNTER_ICP_ONLY）回归测试。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import escan.pipeline.hunter as hunter_mod


@pytest.fixture
def capture_official(monkeypatch):
    """拦截 _query_official，捕获实际下发的查询串；getbool 可按用例切换。"""
    captured: dict = {}

    def fake_official(query, size=None):
        captured["query"] = query
        return []

    monkeypatch.setattr(hunter_mod, "_query_official", fake_official)
    monkeypatch.setattr(hunter_mod, "_use_official_api", lambda: True)
    return captured


def _set_toggle(monkeypatch, value: bool):
    monkeypatch.setattr(
        "escan.config.getbool", lambda key, default="0": value
    )


def test_icp_only_appends_clause_with_parens(capture_official, monkeypatch):
    """开关开启：整体括号包住再与 icp 条件（|| 优先级安全）。"""
    _set_toggle(monkeypatch, True)
    hunter_mod.query_hunter('domain="example.com" || ip="1.2.3.4"')
    assert capture_official["query"] == (
        '(domain="example.com" || ip="1.2.3.4") && icp.number="*"'
    )


def test_icp_only_off_keeps_query(capture_official, monkeypatch):
    _set_toggle(monkeypatch, False)
    hunter_mod.query_hunter('domain="example.com"')
    assert capture_official["query"] == 'domain="example.com"'


def test_icp_only_default_is_on(capture_official, monkeypatch):
    """未显式配置时默认开启（用户明确要求有备案筛选）。"""
    monkeypatch.setattr(
        "escan.config.getbool", lambda key, default="0": default == "1"
    )
    hunter_mod.query_hunter('domain="example.com"')
    assert 'icp.number="*"' in capture_official["query"]


def test_settings_fields_expose_toggle():
    from escan.web.settings_fields import SETTINGS_FIELDS

    keys = {f["key"] for f in SETTINGS_FIELDS}
    assert "HUNTER_ICP_ONLY" in keys
