"""单元测试 — cache / checkpoint 文件写路径（原子写、无残留临时文件）"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.pipeline import cache as cache_mod
from escan.pipeline import checkpoint as checkpoint_mod


class TestCacheAtomicWrite:
    def test_set_cached_assets_atomic_and_valid(self, tmp_path, monkeypatch):
        """缓存写入后 JSON 可解析且无 .tmp 残留。"""
        import contextlib

        monkeypatch.setattr(cache_mod, "CACHE_FILE", tmp_path / "scanned.json")

        # 强制走 no-DB 路径（文件副本仅在 DB 不可用时写入，不依赖测试环境是否有 DB）
        @contextlib.contextmanager
        def _no_db():
            yield None

        monkeypatch.setattr(
            "escan.database.connection.get_cursor", lambda: _no_db()
        )

        cache_mod.set_cached_assets('body="x"', ["http://a:80"], "fofa")

        raw = (tmp_path / "scanned.json").read_text(encoding="utf-8")
        data = json.loads(raw)
        assert "fofa" in data
        assert not (tmp_path / "scanned.json.tmp").exists()

    def test_set_cached_assets_db_path_skips_file(self, tmp_path, monkeypatch):
        """DB 可用时不再写文件副本——scanned.json 整文件读改写是增量扫描的
        主要文件 IO 开销，文件只服务 no-DB 回退场景。"""
        import contextlib

        monkeypatch.setattr(cache_mod, "CACHE_FILE", tmp_path / "scanned.json")

        @contextlib.contextmanager
        def _with_db():
            yield object()  # 非 None cursor → 走 DB 写

        monkeypatch.setattr(
            "escan.database.connection.get_cursor", lambda: _with_db()
        )
        monkeypatch.setattr(
            "escan.database.dao.set_cached_assets", lambda *a, **k: None
        )

        cache_mod.set_cached_assets('body="x"', ["http://a:80"], "fofa")

        assert not (tmp_path / "scanned.json").exists()

    def test_get_missing_file_returns_none(self, tmp_path, monkeypatch):
        monkeypatch.setattr(cache_mod, "CACHE_FILE", tmp_path / "none.json")
        assert cache_mod.get_cached_assets('body="x"', "fofa") is None


class TestCheckpointAtomicWrite:
    def test_save_checkpoint_file_atomic(self, tmp_path):
        checkpoint_mod.save_checkpoint_file(tmp_path, {"step1": "completed"})
        cp = tmp_path / "checkpoint.json"
        assert cp.is_file()
        assert json.loads(cp.read_text(encoding="utf-8"))["step1"] == "completed"
        assert not (tmp_path / "checkpoint.json.tmp").exists()

    def test_load_missing_returns_none(self, tmp_path):
        assert checkpoint_mod.load_checkpoint_file(tmp_path) is None
