"""FOFA 有备案筛选（FOFA_ICP_ONLY）回归测试。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import escan.pipeline.fofa as fofa_mod
from escan.pipeline.fofa import FofaAsset, _apply_icp_filter, _parse_results


def _asset(icp: str | None) -> FofaAsset:
    return FofaAsset(url="http://x.com:80", host="x.com", ip="1.2.3.4",
                     port=80, icp=icp, scheme="http")


@pytest.fixture
def set_toggle(monkeypatch):
    def _set(value: bool):
        monkeypatch.setattr("escan.config.getbool", lambda key, default="0": value)
    return _set


def test_parse_results_maps_icp_column():
    """fields 增加第 5 列 icp 后，解析器按 row[4] 取备案号并去空白。"""
    data = {"results": [
        ["x.com", "1.2.3.4", "80", "标题", "京ICP备2024000001号-1"],
        ["y.com", "5.6.7.8", "443", None, "  "],          # 空白 → None
        ["z.com", "9.9.9.9", "8080", None],                # 缺列 → None
    ]}
    assets = _parse_results(data)
    assert assets[0].icp == "京ICP备2024000001号-1"
    assert assets[1].icp is None
    assert assets[2].icp is None


def test_filter_on_drops_assets_without_icp(set_toggle):
    set_toggle(True)
    kept = _apply_icp_filter([_asset("京ICP备1"), _asset(None), _asset("")],
                             official=True)
    assert len(kept) == 1 and kept[0].icp == "京ICP备1"


def test_filter_off_keeps_all(set_toggle):
    set_toggle(False)
    assets = [_asset(None), _asset("京ICP备1")]
    assert _apply_icp_filter(assets, official=True) == assets


def test_filter_proxy_path_never_drops(set_toggle):
    """代理接口不返回 icp 字段：即使开关开启也不丢弃资产（仅告警）。"""
    set_toggle(True)
    assets = [_asset(None), _asset(None)]
    assert _apply_icp_filter(assets, official=False) == assets


def test_settings_fields_expose_toggle():
    from escan.web.settings_fields import SETTINGS_FIELDS

    assert "FOFA_ICP_ONLY" in {f["key"] for f in SETTINGS_FIELDS}


def test_query_fofa_official_applies_filter(monkeypatch):
    """端到端：官方路径查询结果经 icp 过滤。"""
    monkeypatch.setattr(fofa_mod, "_use_official_api", lambda: True)
    monkeypatch.setattr(fofa_mod, "_query_official",
                        lambda q, size=None: [_asset("京ICP备1"), _asset(None)])
    monkeypatch.setattr("escan.config.getbool", lambda key, default="0": True)
    kept = fofa_mod.query_fofa('domain="x.com"')
    assert len(kept) == 1
