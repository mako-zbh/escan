"""模板清单同步（pipeline/template_sync.py）回归测试。"""

import contextlib
import textwrap

import pytest

from escan.pipeline.template_sync import _parse_template_meta, sync_templates
from tests.fakes import fake_cursor_ctx

YAML_OK = textwrap.dedent("""\
    id: cve-2024-test-sync
    info:
      name: 测试同步模板
      severity: high
      tags: test,sync
    http:
      - matchers:
          - type: status
            status:
              - 200
""")

YAML_WRAPPED = "```yaml\nid: wrapped\n```\n"  # markdown 代码块包裹的假 yaml


@pytest.fixture
def poc_dir(tmp_path, monkeypatch):
    d = tmp_path / "nuclei-poc"
    d.mkdir()
    (d / "a.yaml").write_text(YAML_OK, encoding="utf-8")
    (d / "sub").mkdir()
    (d / "sub" / "b.yml").write_text(YAML_OK.replace("cve-2024-test-sync", "cve-2024-test-b"), encoding="utf-8")
    (d / "bad.yaml").write_text(YAML_WRAPPED, encoding="utf-8")
    monkeypatch.setattr("escan.pipeline.template_sync.config", type("C", (), {"POC_DIR": str(d)}))
    return d


def test_parse_template_meta(poc_dir):
    meta = _parse_template_meta(poc_dir / "a.yaml")
    assert meta["id"] == "cve-2024-test-sync"
    assert meta["name"] == "测试同步模板"
    assert meta["severity"] == "high"
    assert meta["tags"] == "test,sync"
    # markdown 包裹的假 yaml 跳过
    assert _parse_template_meta(poc_dir / "bad.yaml") is None


def test_sync_templates_upserts_and_counts(poc_dir):
    ctx = fake_cursor_ctx(
        rows=[("cve-2024-test-b",)],  # 已知 b 存在 → b=updated, a=added
        result_map={"FROM poc_templates": [("cve-2024-test-b",)]},
    )
    import escan.pipeline.template_sync as ts
    ctx_mon = pytest.MonkeyPatch()
    ctx_mon.setattr("escan.database.connection.get_cursor", lambda: ctx)  # _FakeCtx 自带 CM 协议
    try:
        result = ts.sync_templates()
    finally:
        ctx_mon.undo()

    assert result == {
        "total": 3, "added": 1, "updated": 1, "skipped": 1,
        "duplicates": 0, "duplicate_files": [], "generic_overlap": 0,
        "poc_dir": str(poc_dir),
    }
    # upsert 执行了 2 次（a、b；bad 被跳过）
    upserts = [e for e in ctx.cursor.executed if "INSERT INTO poc_templates" in e[0]]
    assert len(upserts) == 2


def test_sync_templates_missing_dir(tmp_path):
    with pytest.raises(FileNotFoundError):
        sync_templates(str(tmp_path / "nope"))


def test_sync_templates_no_db(poc_dir):
    import escan.pipeline.template_sync as ts
    ctx_mon = pytest.MonkeyPatch()
    ctx_mon.setattr("escan.database.connection.get_cursor", lambda: contextlib.nullcontext(None))
    try:
        with pytest.raises(RuntimeError):
            ts.sync_templates()
    finally:
        ctx_mon.undo()
