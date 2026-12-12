"""模板指纹闸门与 severity 保留回归测试（2026-12-12 模板孪生/severity 双 bug）。"""

import textwrap
from pathlib import Path

from escan.pipeline.template_sync import (
    _parse_template_meta,
    is_generic_fingerprint,
)

_TWIN_A = """id: foo-logistics-zwccx-sqli
info:
  name: 测试系统 ZWCCX.aspx 存在SQL注入漏洞
  severity: high
requests:
  - method: GET
    path:
      - "{{BaseURL}}/Areas/Mobile/Views/WMS/ZWCCX.aspx?truckno=1'"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 500
"""

_TWIN_B = """id: foo-software-zwccx-sqli
info:
  name: 测试系统 ZWCCX.aspx 存在SQL注入漏洞
  severity: high
requests:
  - method: GET
    path:
      - "{{BaseURL}}/Areas/Mobile/Views/WMS/ZWCCX.aspx?truckno=1'"
    matchers:
      - type: word
        words:
          - "语法错误"
"""

_CVE_NEW = """id: foo-samepath-cve-2026-12345-rce
info:
  name: 测试系统同路径新CVE漏洞
  severity: critical
requests:
  - method: GET
    path:
      - "{{BaseURL}}/Areas/Mobile/Views/WMS/ZWCCX.aspx"
"""

_GENERIC = """id: foo-root-probe
info:
  name: 根路径探测
requests:
  - method: GET
    path:
      - "{{BaseURL}}/"
"""


def _write(poc_dir: Path, name: str, text: str) -> Path:
    f = poc_dir / name
    f.write_text(text, encoding="utf-8")
    return f


class TestFingerprintHelpers:
    def test_twins_share_fingerprint(self, tmp_path):
        a = _parse_template_meta(_write(tmp_path, "a.yaml", _TWIN_A))
        b = _parse_template_meta(_write(tmp_path, "b.yaml", _TWIN_B))
        assert a["fingerprints"] == b["fingerprints"]
        assert a["fingerprints"] == ["GET:/Areas/Mobile/Views/WMS/ZWCCX.aspx?truckno=1'"]

    def test_generic_fingerprint_detected(self):
        # 泛路径 = 根/单段短入口/参数化路径：只警告不拦截
        assert is_generic_fingerprint("GET:/")
        assert is_generic_fingerprint("POST:/api")
        assert is_generic_fingerprint("GET:/login")
        assert is_generic_fingerprint("GET:/{{filepath}}")
        # 具体指纹：带扩展名 / 带 query / 多段路由路径（print 孪生漏合并的教训）
        assert not is_generic_fingerprint("GET:/a/b.aspx")
        assert not is_generic_fingerprint("GET:/login?user=1")
        assert not is_generic_fingerprint("POST:/CommMng/Print/GetPrintInfo")
        assert not is_generic_fingerprint("GET:/user/info")

    def test_cve_extracted(self, tmp_path):
        meta = _parse_template_meta(_write(tmp_path, "c.yaml", _CVE_NEW))
        assert meta["cve_list"] == ["CVE-2026-12345"]

    def test_standard_http_root_key_fingerprinted(self, tmp_path):
        """nuclei 标准根键是 http: 而非 requests:——只认 requests 会漏掉
        全部标准模板的指纹（2026-12-12 print 孪生漏合并的根因）。"""
        yaml_http = textwrap.dedent("""\
            id: foo-http-root
            info:
              name: 标准格式模板
            http:
              - method: POST
                path:
                  - "{{BaseURL}}/CommMng/Print/GetPrintInfo"
        """)
        meta = _parse_template_meta(_write(tmp_path, "h.yaml", yaml_http))
        assert meta["fingerprints"] == ["POST:/CommMng/Print/GetPrintInfo"]

    def test_broken_yaml_regex_fallback(self, tmp_path):
        """safe_load 失败（未转义引号）时 severity/指纹走正则兜底——
        nuclei 宽容解析照样扫描，登记侧不能因此全空（实测 14 个模板受害）。"""
        broken = textwrap.dedent("""\
            id: foo-broken-yaml
            info:
              name: 手写坏引号模板
              severity: high
              description: "含"未转义"引号的描述
            requests:
              - method: GET
                path:
                  - "{{BaseURL}}/some/path.aspx?id=1"
        """)
        meta = _parse_template_meta(_write(tmp_path, "b.yaml", broken))
        assert meta["severity"] == "high"
        assert meta["fingerprints"] == ["GET:/some/path.aspx?id=1"]


class TestSyncTemplatesGate:
    """sync_templates 指纹闸门：孪生拦截、不同 CVE 放行、force 放行。"""

    def _sync(self, monkeypatch, tmp_path, force=False):
        from escan.pipeline import template_sync as ts

        calls = []

        class _FakeCur:
            def __init__(self):
                self._known = set()

            def execute(self, sql, params=None):
                if "FROM poc_templates" in sql and "dedup_index" not in sql:
                    self._last_rows = []
                elif "FROM dedup_index" in sql:
                    self._last_rows = []

            def fetchall(self):
                return getattr(self, "_last_rows", [])

        def fake_upsert(cur, data):
            calls.append(data["id"])
            return True

        monkeypatch.setattr("escan.database.dao.upsert_poc_template", fake_upsert)

        import escan.database.connection as conn

        cur = _FakeCur()

        class _Ctx:
            def __enter__(self):
                return cur

            def __exit__(self, *a):
                return False

        monkeypatch.setattr(conn, "get_cursor", lambda: _Ctx())
        result = ts.sync_templates(str(tmp_path), force=force)
        return result, calls

    def test_twin_blocked_and_cve_variant_allowed(self, monkeypatch, tmp_path):
        _write(tmp_path, "a.yaml", _TWIN_A)
        _write(tmp_path, "b.yaml", _TWIN_B)
        _write(tmp_path, "c.yaml", _CVE_NEW)
        _write(tmp_path, "g.yaml", _GENERIC)
        result, calls = self._sync(monkeypatch, tmp_path)

        # a 登记后，同指纹无 CVE 的 b 被拦截；不同 CVE 的 c 放行；泛路径 g 放行
        assert result["duplicates"] == 1
        assert result["duplicate_files"][0]["id"] == "foo-software-zwccx-sqli"
        assert result["duplicate_files"][0]["conflict_with"] == "foo-logistics-zwccx-sqli"
        assert "foo-logistics-zwccx-sqli" in calls
        assert "foo-software-zwccx-sqli" not in calls
        assert "foo-samepath-cve-2026-12345-rce" in calls
        assert "foo-root-probe" in calls
        assert result["generic_overlap"] == 0  # 泛路径无既有同指纹者时不计警告

    def test_force_bypasses_gate(self, monkeypatch, tmp_path):
        _write(tmp_path, "a.yaml", _TWIN_A)
        _write(tmp_path, "b.yaml", _TWIN_B)
        result, calls = self._sync(monkeypatch, tmp_path, force=True)
        assert result["duplicates"] == 0
        assert set(calls) == {"foo-logistics-zwccx-sqli", "foo-software-zwccx-sqli"}


class TestUpsertPreservesSeverity:
    """扫描流程 upsert 只带 {id,name}，不得抹掉已登记 severity（B2 回归锚定）。"""

    def test_upsert_sql_coalesces_severity(self):
        import inspect

        from escan.database.dao import templates as tpl_dao

        src = inspect.getsource(tpl_dao.upsert_poc_template)
        assert "severity = COALESCE(EXCLUDED.severity, poc_templates.severity)" in src
        assert "api_truncated = poc_templates.api_truncated OR EXCLUDED.api_truncated" in src


class TestVulnListNameKey:
    """漏洞列表合并键归一化（Layer 4）：去空白名字当键，展示名取组内代表。"""

    def test_list_sql_groups_by_normalized_key(self):
        import inspect

        from escan.database.dao import results as res_dao

        src = inspect.getsource(res_dao)
        assert "regexp_replace(pt.name, '\\\\s+', '', 'g') AS vuln_key" in src
        assert "GROUP BY root_domain, vuln_key, icp_number" in src
        # 展示名来自组内代表（array_agg），不再是 GROUP BY 键本身
        assert "(array_agg(vuln_name ORDER BY scanned_at DESC NULLS LAST, vuln_name ASC))[1] AS vuln_name" in src
