"""单元测试 — FOFA 查询语法存储（fofa_store）

覆盖：空文件加载、add_entry 追加/更新、按 template_id / fingerprint 查询、
derive_fingerprint_from_id 的常见指纹推导。纯文件 + monkeypatch，无网络依赖。
"""

import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.utils import fofa_store


@pytest.fixture()
def store_path(tmp_path, monkeypatch):
    """将 FOFA_STORE_PATH 指向临时目录，隔离真实 store 文件。"""
    p = tmp_path / "fofa_queries.yaml"
    monkeypatch.setenv("FOFA_STORE_PATH", str(p))
    return p


class TestLoadSave:
    def test_missing_file_returns_empty(self, store_path):
        """store 文件不存在时 load 返回空列表。"""
        assert fofa_store.load() == []

    def test_add_entry_appends(self, store_path):
        """add_entry 追加新记录并按 created_at 排序写回。"""
        fofa_store.add_entry("tpl-a", "finger-a", 'app="nginx"', "2026-01-01T00:00:00")
        fofa_store.add_entry("tpl-b", "finger-b", 'title="test"', "2026-01-02T00:00:00")

        entries = fofa_store.load()
        assert [e["template_id"] for e in entries] == ["tpl-a", "tpl-b"]

    def test_add_entry_updates_existing(self, store_path):
        """同 template_id 重复添加应更新而非追加。"""
        fofa_store.add_entry("tpl-a", "finger-a", "old-query")
        fofa_store.add_entry("tpl-a", "finger-a", "new-query")

        entries = fofa_store.load()
        assert len(entries) == 1
        assert entries[0]["fofa"] == "new-query"

    def test_add_entry_skips_empty_query(self, store_path):
        """fofa_query 为空时不写入。"""
        fofa_store.add_entry("tpl-a", "finger-a", "")
        assert fofa_store.load() == []


class TestLookup:
    def test_get_by_template_id(self, store_path):
        fofa_store.add_entry("tpl-a", "finger-a", 'app="nginx"')
        assert fofa_store.get_fofa_by_template_id("tpl-a") == 'app="nginx"'
        assert fofa_store.get_fofa_by_template_id("missing") is None

    def test_get_by_fingerprint(self, store_path):
        fofa_store.add_entry("tpl-a", "finger-a", 'app="nginx"')
        assert fofa_store.get_fofa_by_fingerprint("finger-a") == 'app="nginx"'
        assert fofa_store.get_fofa_by_fingerprint("") is None
        assert fofa_store.get_fofa_by_fingerprint("missing") is None


class TestConcurrency:
    def test_concurrent_add_entry_no_lost_update(self, store_path):
        """并发 add_entry 不丢更新、不损坏文件（锁 + 原子写回归）。"""

        def worker(i):
            fofa_store.add_entry(
                f"tpl-{i}", f"fp-{i}", f'app="v{i}"', "2026-01-01T00:00:00"
            )

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        entries = fofa_store.load()
        assert {e["template_id"] for e in entries} == {f"tpl-{i}" for i in range(20)}
        assert not store_path.with_suffix(".yaml.tmp").exists()  # 无残留临时文件


class TestDeriveFingerprint:
    @pytest.mark.parametrize(
        "template_id,expected",
        [
            ("bigant-im-sql-injection", "bigant-im"),
            ("any-file-read", "any-file-read"),  # 剥无可剥时保持原样
            ("cve-2024-1234-rce", "cve-2024-1234-rce"),  # 整体为 CVE 时回退原值
            ("foo-unauthorized-access", "foo"),
        ],
    )
    def test_derive(self, template_id, expected):
        assert fofa_store.derive_fingerprint_from_id(template_id) == expected
