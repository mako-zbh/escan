"""单元测试 — 资产库 ICP 补全查询策略（ip138 反查 → 内置 MIIT → 爱站兜底）"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.pipeline import icp_enrich as enrich


def _miit_ok(domain):
    return {
        "results": [{
            "domain": domain, "icp": "京ICP备2026000001号",
            "icp_api": {"company_name": "测试公司", "nature_name": "企业"},
        }],
    }


class TestQueryHostIcpStrategy:
    def test_ip_reverse_then_miit(self, monkeypatch):
        """IPv4：先 ip138 反查域名，再对域名走内置 MIIT。"""
        calls = []
        monkeypatch.setattr(
            "escan.pipeline.icp.query_ip138",
            lambda ip, sess: calls.append("ip138") or {"domains": ["a.com", "b.com"]},
        )
        monkeypatch.setattr(
            "escan.pipeline.miit_icp.query_icp_single",
            lambda d: calls.append(f"miit:{d}") or _miit_ok(d),
        )
        entries = enrich._query_host_icp("1.2.3.4", None)
        assert calls == ["ip138", "miit:a.com", "miit:b.com"]
        assert len(entries) == 2
        assert all(e["source"] == "miit" and e["ip"] == "1.2.3.4" for e in entries)

    def test_ip_no_domains_falls_back_to_aizhan(self, monkeypatch):
        """IPv4：ip138 无反查结果 → 爱站兜底。"""
        monkeypatch.setattr(
            "escan.pipeline.icp.query_ip138", lambda ip, sess: {"domains": []},
        )
        monkeypatch.setattr(
            "escan.pipeline.icp._query_aizhan",
            lambda ip, sess: {"results": [{"domain": "c.com", "icp": "鲁ICP备2026000002号"}]},
        )
        entries = enrich._query_host_icp("1.2.3.4", None)
        assert len(entries) == 1
        assert entries[0]["source"] == "aizhan"
        assert entries[0]["domain"] == "c.com"

    def test_ip_miit_failure_falls_back_to_aizhan(self, monkeypatch):
        """IPv4：MIIT 全失败 → 爱站兜底（即使反查到了域名）。"""
        monkeypatch.setattr(
            "escan.pipeline.icp.query_ip138", lambda ip, sess: {"domains": ["a.com"]},
        )
        def _boom(d):
            raise RuntimeError("blocked")
        monkeypatch.setattr("escan.pipeline.miit_icp.query_icp_single", _boom)
        monkeypatch.setattr(
            "escan.pipeline.icp._query_aizhan",
            lambda ip, sess: {"results": [{"domain": "c.com", "icp": "鲁ICP备2026000003号"}]},
        )
        entries = enrich._query_host_icp("1.2.3.4", None)
        assert len(entries) == 1
        assert entries[0]["source"] == "aizhan"

    def test_domain_goes_direct_miit(self, monkeypatch):
        """域名资产：直接走内置 MIIT，不查 ip138、不查爱站。"""
        calls = []
        monkeypatch.setattr(
            "escan.pipeline.miit_icp.query_icp_single",
            lambda d: calls.append(d) or _miit_ok(d),
        )
        entries = enrich._query_host_icp("example.com", None)
        assert calls == ["example.com"]
        assert entries[0]["source"] == "miit"
        assert entries[0]["ip"] is None
        assert entries[0]["domain"] == "example.com"

    def test_subdomain_falls_back_to_root_domain(self, monkeypatch):
        """子域名直查无结果 → 自动回退根域查询，结果挂根域名下。"""
        table = {"wuye.ytzykj.com": {"results": []}, "ytzykj.com": _miit_ok("ytzykj.com")}
        monkeypatch.setattr(
            "escan.pipeline.miit_icp.query_icp_single",
            lambda d: table.get(d, {"results": []}),
        )
        entries = enrich._query_host_icp("wuye.ytzykj.com", None)
        assert len(entries) == 1
        assert entries[0]["domain"] == "ytzykj.com"
        assert entries[0]["source"] == "miit"

    def test_root_domain_no_extra_fallback(self, monkeypatch):
        """根域名已有结果时不重复回退。"""
        calls = []
        monkeypatch.setattr(
            "escan.pipeline.miit_icp.query_icp_single",
            lambda d: calls.append(d) or _miit_ok(d),
        )
        enrich._query_host_icp("ytzykj.com", None)
        assert calls == ["ytzykj.com"]
