"""单元测试 — AI 查询回填与 xray 待审分支（全部离线）"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.intel import clean as intel_clean
from escan.intel.ai_backfill import _extract_query, backfill_missing
from escan.intel.models import (
    FORMAT_XRAY,
    STATUS_PENDING,
    RawIntel,
)

XRAY_POC = """name: poc-yaml-test-oa-sqli
transport: http
rules:
  r0:
    request:
      method: GET
      path: /api/list?id=1
    expression: response.status == 200
expression: r0()
detail:
  author: test
  links:
    - https://example.com/1
  fingerprint: body="test-oa-system"
"""


class TestExtractQuery:
    def test_plain_line(self):
        assert _extract_query('body="abc"') == 'body="abc"'

    def test_keeps_fofa_closing_quote(self):
        assert _extract_query('body="campus-card-sys-user"') == 'body="campus-card-sys-user"'

    def test_strips_wrapped_quotes(self):
        assert _extract_query('"app="x""') == 'app="x"'

    def test_code_fence(self):
        assert _extract_query('```fofa\napp="x"\n```') == 'app="x"'

    def test_none(self):
        assert _extract_query("NONE") == ""
        assert _extract_query("  查询语法  ") == ""


class TestBackfillMissing:
    def test_dry_run_no_write(self, monkeypatch, tmp_path):
        """缺查询模板被 AI 生成；dry-run 不写 store。"""
        (tmp_path / "a-sqli.yaml").write_text(
            "id: a-sqli\ninfo:\n  name: A系统 SQL注入\n  tags: a-sys\nrequests:\n"
            "  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n", encoding="utf-8")
        (tmp_path / "b-ok.yaml").write_text(
            "id: b-ok\ninfo:\n  name: B\n  tags: b\nrequests:\n"
            "  - method: GET\n    path:\n      - \"{{BaseURL}}/b\"\n", encoding="utf-8")
        monkeypatch.setattr("escan.intel.ai_backfill.POC_DIR", str(tmp_path))
        monkeypatch.setattr("escan.utils.fofa_store._get_store_path",
                            lambda: tmp_path / "fofa_queries.yaml")

        def _fake_generate(**kw):
            return f'app="{kw["name"]}"'

        report = backfill_missing(dry_run=True, generate_fn=_fake_generate)
        assert report["missing"] == 2
        assert report["generated"] == 2
        assert report["items"][0][0] == "a-sqli"
        assert report["items"][0][1] == 'app="A系统 SQL注入"'
        assert not (tmp_path / "fofa_queries.yaml").exists()

    def test_real_run_writes_store(self, monkeypatch, tmp_path):
        (tmp_path / "a-sqli.yaml").write_text(
            "id: a-sqli\ninfo:\n  name: A系统 SQL注入\n  tags: a-sys\nrequests:\n"
            "  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n", encoding="utf-8")
        monkeypatch.setattr("escan.intel.ai_backfill.POC_DIR", str(tmp_path))
        monkeypatch.setattr("escan.utils.fofa_store._get_store_path",
                            lambda: tmp_path / "fofa_queries.yaml")
        report = backfill_missing(dry_run=False,
                                  generate_fn=lambda **kw: 'app="a-sys"')
        assert report["generated"] == 1
        from escan.utils.fofa_store import load
        entries = load()
        assert any(e["template_id"] == "a-sqli" for e in entries)


class TestCleanXray:
    def test_pending_with_query(self, monkeypatch, tmp_path):
        monkeypatch.setattr(intel_clean.intel_store, "get_intel_entry",
                            lambda cur, s, sid: None)
        recorded = {}
        monkeypatch.setattr(intel_clean.intel_store, "upsert_intel_entry",
                            lambda cur, raw, status, **kw: recorded.update(
                                status=status, kw=kw))
        item = RawIntel(source="xray-dir", source_id="x.yaml",
                        format=FORMAT_XRAY, yaml=XRAY_POC)
        res = intel_clean.clean_batch([item], None,
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_PENDING
        assert res.query == 'body="test-oa-system"'
        assert "xray 格式" in res.reason

    def test_invalid_yaml(self, monkeypatch, tmp_path):
        monkeypatch.setattr(intel_clean.intel_store, "get_intel_entry",
                            lambda cur, s, sid: None)
        monkeypatch.setattr(intel_clean.intel_store, "upsert_intel_entry",
                            lambda *a, **kw: True)
        item = RawIntel(source="xray-dir", source_id="x.yaml",
                        format=FORMAT_XRAY, yaml="id: [broken",
                        meta={"parse_error": "boom"})
        res = intel_clean.clean_batch([item], None,
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == "invalid"
