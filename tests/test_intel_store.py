"""单元测试 — 情报落库（文件原子写 + FOFA store，DB 记账走集成验证）"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.intel import store as intel_store
from escan.intel.models import RawIntel


class TestSaveTemplateFile:
    def test_atomic_write(self, monkeypatch, tmp_path):
        monkeypatch.setattr(intel_store, "POC_DIR", str(tmp_path))
        target = intel_store.save_template_file("abc-123", "id: abc-123\n")
        assert target == tmp_path / "abc-123.yaml"
        assert target.read_text(encoding="utf-8") == "id: abc-123\n"
        assert not (tmp_path / "abc-123.yaml.tmp").exists()

    def test_overwrite(self, monkeypatch, tmp_path):
        monkeypatch.setattr(intel_store, "POC_DIR", str(tmp_path))
        intel_store.save_template_file("x", "v1")
        intel_store.save_template_file("x", "v2")
        assert (tmp_path / "x.yaml").read_text(encoding="utf-8") == "v2\n"


class TestSaveFofaEntry:
    def test_writes_store(self, monkeypatch, tmp_path):
        monkeypatch.setattr("escan.utils.fofa_store._get_store_path",
                            lambda: tmp_path / "fofa_queries.yaml")
        intel_store.save_fofa_entry("tpl-1", "fp-1", 'app="x"')
        entries = __import__("escan.utils.fofa_store", fromlist=["load"]).load()
        assert any(e["template_id"] == "tpl-1" and e["fofa"] == 'app="x"'
                   for e in entries)

    def test_empty_query_skipped(self, monkeypatch, tmp_path):
        monkeypatch.setattr("escan.utils.fofa_store._get_store_path",
                            lambda: tmp_path / "fofa_queries.yaml")
        intel_store.save_fofa_entry("tpl-1", "fp-1", "")
        assert not (tmp_path / "fofa_queries.yaml").exists()


class TestRawIntelHash:
    def test_hash_stable_and_changes_with_content(self):
        a = RawIntel(source="s", source_id="1", yaml="id: a")
        b = RawIntel(source="s", source_id="1", yaml="id: b")
        assert a.compute_hash() == a.compute_hash()
        assert a.raw_hash != b.raw_hash
