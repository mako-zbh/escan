"""单元测试 — 情报来源适配器（md-dir / GitHub tarball，全部离线）"""

import io
import sys
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.intel.sources.github_repo import (
    REPO_CONFIGS,
    GithubRepoSource,
    _parse_official_template,
)
from escan.intel.sources.md_dir import MdDirSource

OFFICIAL_YAML = """id: CVE-2026-12345
info:
  name: 测试组件 RCE
  author: pdteam
  severity: critical
  description: 测试描述
  reference:
    - https://example.com
  classification:
    cve-id: CVE-2026-12345
  tags: cve,cves,2026,rce
  metadata:
    fofa-query: app="test-component"
    shodan-query: http.title:"test"
requests:
  - method: GET
    path:
      - "{{BaseURL}}/"
"""

NO_QUERY_YAML = """id: no-query-tpl
info:
  name: 无查询模板
  author: test
  severity: info
  tags: detect
requests:
  - method: GET
    path:
      - "{{BaseURL}}/"
"""


class TestParseOfficialTemplate:
    def test_extracts_metadata(self):
        item = _parse_official_template("official", "http/cves/2026/CVE-2026-12345.yaml",
                                        OFFICIAL_YAML)
        assert item.title == "测试组件 RCE"
        assert item.severity == "critical"
        assert item.cve == "CVE-2026-12345"
        assert item.query == 'app="test-component"'
        assert item.meta.get("shodan-query", "").startswith("http.title")
        assert item.format == "nuclei"

    def test_parse_error_keeps_content(self):
        item = _parse_official_template("official", "x.yaml", "id: [broken")
        assert "parse_error" in item.meta
        assert item.yaml == "id: [broken"


class TestMdDirSource:
    def test_fetch(self, monkeypatch, tmp_path):
        (tmp_path / "sub").mkdir()
        (tmp_path / "a.md").write_text("# 标题A\n内容", encoding="utf-8")
        (tmp_path / "sub" / "b.md").write_text("# 标题B\n内容", encoding="utf-8")
        monkeypatch.setenv("INTEL_MD_DIR", str(tmp_path))
        items, cursor = MdDirSource().fetch()
        assert cursor is None
        ids = {i.source_id for i in items}
        assert ids == {"a.md", "sub/b.md"}
        assert all(i.format == "md" and i.raw_hash for i in items)

    def test_missing_dir_empty(self, monkeypatch, tmp_path):
        monkeypatch.setenv("INTEL_MD_DIR", str(tmp_path / "nope"))
        items, _ = MdDirSource().fetch()
        assert items == []


def _make_tarball(entries: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, content in entries.items():
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class TestGithubRepoSource:
    def test_fetch_and_cursor(self, monkeypatch, tmp_path):
        tarball = _make_tarball({
            "nuclei-templates-abc123/http/cves/2026/CVE-2026-12345.yaml": OFFICIAL_YAML,
            "nuclei-templates-abc123/http/tech/no-query.yaml": NO_QUERY_YAML,
        })
        monkeypatch.setattr("escan.intel.sources.github_repo._cache_dir",
                            lambda: tmp_path)
        monkeypatch.setattr("escan.intel.sources.github_repo._latest_commit_sha",
                            lambda o, r, b: "abc123")

        calls = {"n": 0}

        def _get(url, timeout=60):
            calls["n"] += 1
            return 200, tarball

        monkeypatch.setattr("escan.intel.sources.github_repo._http_get", _get)

        src = GithubRepoSource(REPO_CONFIGS["official"])
        items, cursor = src.fetch()
        assert cursor == "abc123"
        # require_query=True：无查询模板被过滤
        assert [i.source_id for i in items] == [
            "http/cves/2026/CVE-2026-12345.yaml"]
        assert items[0].query == 'app="test-component"'

        # 游标一致 → 不再下载
        items2, cursor2 = src.fetch(since="abc123")
        assert items2 == [] and cursor2 == "abc123"
        assert calls["n"] == 1

    def test_glob_and_require_query_filter(self, monkeypatch, tmp_path):
        tarball = _make_tarball({
            "nuclei-templates-abc123/http/tech/no-query.yaml": NO_QUERY_YAML,
            "nuclei-templates-abc123/dns/dns-detect.yaml": NO_QUERY_YAML,
        })
        monkeypatch.setattr("escan.intel.sources.github_repo._cache_dir",
                            lambda: tmp_path)
        monkeypatch.setattr("escan.intel.sources.github_repo._latest_commit_sha",
                            lambda o, r, b: "abc123")
        monkeypatch.setattr("escan.intel.sources.github_repo._http_get",
                            lambda url, timeout=60: (200, tarball))
        src = GithubRepoSource(REPO_CONFIGS["official"])
        items, _ = src.fetch()
        # dns/ 不在 http/** 范围内；http/tech 无查询被 require_query 过滤
        assert items == []

    def test_limit_truncation_does_not_advance_cursor(self, monkeypatch, tmp_path):
        """limit 截断时必须返回 None 游标，否则剩余条目永久丢失（回归）。"""
        tarball = _make_tarball({
            "nuclei-templates-abc123/http/tech/a.yaml": OFFICIAL_YAML,
            "nuclei-templates-abc123/http/tech/b.yaml":
                OFFICIAL_YAML.replace("CVE-2026-12345", "CVE-2026-99999"),
        })
        monkeypatch.setattr("escan.intel.sources.github_repo._cache_dir",
                            lambda: tmp_path)
        monkeypatch.setattr("escan.intel.sources.github_repo._latest_commit_sha",
                            lambda o, r, b: "abc123")
        monkeypatch.setattr("escan.intel.sources.github_repo._http_get",
                            lambda url, timeout=60: (200, tarball))
        src = GithubRepoSource(REPO_CONFIGS["official"])
        items, cursor = src.fetch(limit=1)
        assert len(items) == 1
        assert cursor is None  # 截断 → 游标不推进

    def test_stop_truncation_does_not_advance_cursor(self, monkeypatch, tmp_path):
        import threading
        tarball = _make_tarball({
            "nuclei-templates-abc123/http/tech/a.yaml": OFFICIAL_YAML,
            "nuclei-templates-abc123/http/tech/b.yaml":
                OFFICIAL_YAML.replace("CVE-2026-12345", "CVE-2026-99999"),
        })
        monkeypatch.setattr("escan.intel.sources.github_repo._cache_dir",
                            lambda: tmp_path)
        monkeypatch.setattr("escan.intel.sources.github_repo._latest_commit_sha",
                            lambda o, r, b: "abc123")
        monkeypatch.setattr("escan.intel.sources.github_repo._http_get",
                            lambda url, timeout=60: (200, tarball))
        src = GithubRepoSource(REPO_CONFIGS["official"])
        stop = threading.Event()
        stop.set()
        items, cursor = src.fetch(stop_event=stop)
        assert items == []
        assert cursor is None

    def test_network_fail_raises(self, monkeypatch, tmp_path):
        monkeypatch.setattr("escan.intel.sources.github_repo._cache_dir",
                            lambda: tmp_path)
        monkeypatch.setattr("escan.intel.sources.github_repo._latest_commit_sha",
                            lambda o, r, b: None)
        src = GithubRepoSource(REPO_CONFIGS["official"])
        import pytest
        with pytest.raises(RuntimeError, match="无法获取"):
            src.fetch()
