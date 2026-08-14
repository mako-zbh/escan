"""单元测试 — 漏洞情报清洗管道（clean.py 六步 + 幂等/去重/dry-run）"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.intel import clean as intel_clean
from escan.intel import store as intel_store
from escan.intel.models import (
    FORMAT_MD, FORMAT_NUCLEI,
    STATUS_DUPLICATE, STATUS_IMPORTED, STATUS_INVALID, STATUS_PENDING,
    RawIntel,
)


class StubIndex:
    """最小查重索引桩（与 DedupIndex 字段对齐，供 check_dedup 使用）。"""

    def __init__(self):
        self.by_id: dict = {}
        self.by_cve: dict = {}
        self.by_fofa: dict = {}
        self.by_path: dict = {}


VALID_YAML = """id: test-foo-oa-sqli
info:
  name: 测试OA系统 SQL注入
  author: test
  severity: high
  tags: test-foo-oa
requests:
  - method: GET
    path:
      - "{{BaseURL}}/api/list?id=1"
    matchers-condition: and
    matchers:
      - type: status
        status:
          - 200
"""


def _mkitem(**kw) -> RawIntel:
    base = dict(source="unit", source_id="http/unit/1.yaml",
                format=FORMAT_NUCLEI, yaml=VALID_YAML)
    base.update(kw)
    return RawIntel(**base)


def _isolate(monkeypatch, tmp_path, *, validate_ok=True):
    """隔离 DB / nuclei / 落库副作用，返回 (written, fofa_entries)。"""
    written: list = []
    fofa_entries: list = []

    monkeypatch.setattr(intel_clean.intel_store, "get_intel_entry",
                        lambda cur, s, sid: None)
    monkeypatch.setattr(intel_clean.intel_store, "upsert_intel_entry",
                        lambda *a, **kw: True)

    def _save_template(tid, content):
        p = tmp_path / f"{tid}.yaml"
        p.write_text(content, encoding="utf-8")
        written.append(str(p))
        return p

    monkeypatch.setattr(intel_clean.intel_store, "save_template_file", _save_template)
    monkeypatch.setattr(intel_clean.intel_store, "save_fofa_entry",
                        lambda tid, fp, q: fofa_entries.append((tid, fp, q)))
    monkeypatch.setattr(intel_clean, "_upsert_poc_template", lambda *a, **kw: None)
    monkeypatch.setattr("escan.agent.validator.validate_yaml",
                        lambda fp: (validate_ok, "" if validate_ok else "boom"))
    monkeypatch.setattr(intel_clean, "_resolve_query", lambda tid, fp: "")
    return written, fofa_entries


class TestCleanNuclei:
    def test_import_with_query(self, monkeypatch, tmp_path):
        written, fofa = _isolate(monkeypatch, tmp_path)
        item = _mkitem(query='app="测试OA"')
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_IMPORTED
        assert res.template_id == "test-foo-oa-sqli"
        assert written == [str(tmp_path / "test-foo-oa-sqli.yaml")]
        assert fofa == [("test-foo-oa-sqli", "test-foo-oa", 'app="测试OA"')]

    def test_pending_without_query(self, monkeypatch, tmp_path):
        written, fofa = _isolate(monkeypatch, tmp_path)
        res = intel_clean.clean_batch([_mkitem()], StubIndex(),
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_PENDING
        assert written == [] and fofa == []

    def test_auto_approve_imports_without_query(self, monkeypatch, tmp_path):
        written, _ = _isolate(monkeypatch, tmp_path)
        res = intel_clean.clean_batch(
            [_mkitem()], StubIndex(),
            intel_clean.CleanOptions(auto_approve=True), cursor=None)[0]
        assert res.status == STATUS_IMPORTED
        assert written

    def test_duplicate_by_existing_id(self, monkeypatch, tmp_path):
        written, _ = _isolate(monkeypatch, tmp_path)
        index = StubIndex()
        index.by_id["test-foo-oa-sqli"] = {"file": "/x.yaml", "name": "旧模板"}
        res = intel_clean.clean_batch([_mkitem(query='app="测试OA"')], index,
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_DUPLICATE
        assert written == []

    def test_invalid_yaml(self, monkeypatch, tmp_path):
        _isolate(monkeypatch, tmp_path)
        item = _mkitem(yaml="id: [unclosed")
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_INVALID

    def test_validate_fail(self, monkeypatch, tmp_path):
        _isolate(monkeypatch, tmp_path, validate_ok=False)
        item = _mkitem(query='app="测试OA"')
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_INVALID
        assert "boom" in res.reason

    def test_dry_run_writes_nothing(self, monkeypatch, tmp_path):
        written, fofa = _isolate(monkeypatch, tmp_path)
        monkeypatch.setattr(intel_clean.intel_store, "save_template_file",
                            lambda *a, **kw: (_ for _ in ()).throw(AssertionError("dry-run 不应写文件")))
        monkeypatch.setattr(intel_clean.intel_store, "upsert_intel_entry",
                            lambda *a, **kw: (_ for _ in ()).throw(AssertionError("dry-run 不应写 DB")))
        item = _mkitem(query='app="测试OA"')
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(dry_run=True),
                                      cursor=None)[0]
        assert res.status == STATUS_IMPORTED

    def test_within_batch_dedup_by_fofa_path(self, monkeypatch, tmp_path):
        """同批次两个模板共享查询+路径 → 第二个被 L2 去重。"""
        _isolate(monkeypatch, tmp_path)
        a = _mkitem(source_id="http/a.yaml", query='app="共享OA"')
        b = RawIntel(source="unit", source_id="http/b.yaml",
                     format=FORMAT_NUCLEI,
                     yaml=VALID_YAML.replace("id: test-foo-oa-sqli",
                                             "id: test-bar-oa-sqli"),
                     query='app="共享OA"')
        results = intel_clean.clean_batch([a, b], StubIndex(),
                                          intel_clean.CleanOptions(), cursor=None)
        assert results[0].status == STATUS_IMPORTED
        assert results[1].status == STATUS_DUPLICATE

    def test_idempotent_same_hash(self, monkeypatch, tmp_path):
        """同 hash 已处理过 → 直接沿用上次结果，不重复清洗。"""
        _isolate(monkeypatch, tmp_path)
        seen = {"calls": 0}

        def _get_entry(cur, s, sid):
            seen["calls"] += 1
            return {"raw_hash": RawIntel(source="unit", source_id="http/unit/1.yaml",
                                         yaml=VALID_YAML).compute_hash(),
                    "status": STATUS_IMPORTED, "template_id": "test-foo-oa-sqli"}

        monkeypatch.setattr(intel_clean.intel_store, "get_intel_entry", _get_entry)
        item = _mkitem(query='app="测试OA"')
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_IMPORTED
        assert res.reason == "内容未变化，沿用上次结果"
        assert seen["calls"] == 1


class TestCleanMd:
    def test_dry_run_prechecks_without_ai(self, monkeypatch, tmp_path):
        _isolate(monkeypatch, tmp_path)

        def _boom(*a, **kw):
            raise AssertionError("dry-run 不应调用 AI 转换")

        monkeypatch.setattr("escan.agent.converter.convert_one", _boom)
        item = RawIntel(source="md-dir", source_id="a.md", format=FORMAT_MD,
                        md="# 某OA SQL注入\n\n## Fofa\napp=\"某OA\"\n")
        res = intel_clean.clean_batch([item], StubIndex(),
                                      intel_clean.CleanOptions(dry_run=True),
                                      cursor=None)[0]
        assert res.status == STATUS_PENDING

    def test_md_duplicate_skips(self, monkeypatch, tmp_path):
        _isolate(monkeypatch, tmp_path)
        from escan.agent.dedup import _hash
        index = StubIndex()
        index.by_fofa[_hash('app="某OA"')] = ["old-tpl"]
        index.by_id["old-tpl"] = {"file": "/old.yaml", "name": "旧OA模板"}
        item = RawIntel(source="md-dir", source_id="a.md", format=FORMAT_MD,
                        md="# 某OA SQL注入\n\n## Fofa\napp=\"某OA\"\n")
        res = intel_clean.clean_batch([item], index,
                                      intel_clean.CleanOptions(), cursor=None)[0]
        assert res.status == STATUS_DUPLICATE
