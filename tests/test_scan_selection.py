"""勾选模板扫描（scans._resolve_template_ids_poc）回归测试。"""

import contextlib
from pathlib import Path

import pytest

import escan.web.routes.scans as scans_mod
from tests.fakes import fake_cursor_ctx  # noqa: F401  （保持与既有测试一致的导入面）


@pytest.fixture
def poc_env(tmp_path, monkeypatch):
    """搭建 POC 目录与登记文件，patch scans 模块的 config 依赖。"""
    poc_root = tmp_path / "nuclei-poc"
    (poc_root / "cat").mkdir(parents=True)
    out_root = tmp_path / "output"
    out_root.mkdir()
    f1 = poc_root / "cat" / "tpl-a.yaml"
    f2 = poc_root / "tpl-b.yaml"
    f1.write_text("id: tpl-a\n", encoding="utf-8")
    f2.write_text("id: tpl-b\n", encoding="utf-8")

    outside = tmp_path / "outside.yaml"
    outside.write_text("id: evil\n", encoding="utf-8")

    # _resolve_template_ids_poc 函数体内 `from ... import config` 延迟导入，
    # 因此直接 patch escan.config 的常量属性
    monkeypatch.setattr("escan.config.POC_DIR", str(poc_root))
    monkeypatch.setattr("escan.config.OUTPUT_DIR", str(out_root))
    return {
        "poc_root": poc_root, "out_root": out_root,
        "f1": f1, "f2": f2, "outside": outside,
    }


@contextlib.contextmanager
def _patch_dao(mapping):
    """get_poc_template_files 返回 mapping（id → file_path|None）。

    scans 在函数体内 `from ...database.dao import get_poc_template_files`
    延迟导入，patch 源头模块属性即可生效。
    """
    cm = pytest.MonkeyPatch()
    cm.setattr(
        "escan.database.dao.get_poc_template_files",
        lambda cur, ids: {tid: mapping.get(tid) for tid in ids},
    )
    # _resolve_template_ids_poc 还会真实调用 get_cursor（no-DB 会 503），一并打桩
    cm.setattr("escan.web.routes.scans.get_cursor", lambda: fake_cursor_ctx())
    try:
        yield cm
    finally:
        cm.undo()


def test_resolve_creates_flat_staging_with_symlinks(poc_env, monkeypatch):
    with _patch_dao({
        "tpl-a": str(poc_env["f1"]),
        "tpl-b": str(poc_env["f2"]),
    }):
        staging = Path(scans_mod._resolve_template_ids_poc(["tpl-a", "tpl-b"]))

    assert staging.is_relative_to(poc_env["out_root"])
    names = sorted(p.name for p in staging.iterdir())
    assert names == ["tpl-a.yaml", "tpl-b.yaml"]
    assert (staging / "tpl-a.yaml").is_symlink()


def test_resolve_rejects_unregistered_ids(poc_env):
    with _patch_dao({"tpl-a": str(poc_env["f1"])}), pytest.raises(Exception) as ei:
        scans_mod._resolve_template_ids_poc(["tpl-a", "ghost-id"])
    assert "未登记" in str(ei.value.detail)


def test_resolve_rejects_path_outside_poc_root(poc_env):
    with _patch_dao({"evil": str(poc_env["outside"])}), pytest.raises(Exception) as ei:
        scans_mod._resolve_template_ids_poc(["evil"])
    assert "越界" in str(ei.value.detail)


def test_resolve_rejects_empty_ids(poc_env):
    with pytest.raises(Exception) as ei:
        scans_mod._resolve_template_ids_poc([])
    assert "template_ids" in str(ei.value.detail)
