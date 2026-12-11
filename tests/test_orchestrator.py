"""orchestrator 行为锚点测试 — 拆分重构前的行为基线（无网络/子进程/DB 依赖）。

Phase 01 Wave 1（见 .planning/phases/01-core-testability-decouple/01-PLAN.md t3）。
拆分 orchestrator（Wave 2）时这些断言不改、只改导入路径。
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.pipeline import engines as orch_engines
from escan.pipeline import orchestrator as orch
from escan.pipeline import resume as orch_resume
from escan.pipeline.engines import build_region_clause, resolve_query_fn, resolve_single_query_fn
from escan.pipeline.orchestrator import StopScanException
from escan.pipeline.steps import common as steps_common
from escan.pipeline.steps import step1, step2
from tests.fakes import FakeCursor, make_yaml

# ---------------------------------------------------------------------------
# 纯函数
# ---------------------------------------------------------------------------

class TestPureFunctions:
    def test_region_us_becomes_country_clause(self):
        assert build_region_clause("US") == 'country="US"'

    def test_region_cn_3letter_country(self):
        assert build_region_clause("USA") == 'country="USA"'

    def test_region_chinese_becomes_region_clause(self):
        assert build_region_clause("广东") == 'region="广东"'

    def test_region_empty(self):
        assert build_region_clause("") == ""
        assert build_region_clause(None) == ""

    def test_resolve_query_fn_default_fofa(self, monkeypatch):
        sentinel = object()
        monkeypatch.setattr(orch_engines, "query_fofa_multiple", sentinel)
        assert resolve_query_fn("fofa") is sentinel
        assert resolve_query_fn("anything-else") is sentinel

    def test_resolve_query_fn_hunter(self, monkeypatch):
        from escan.pipeline import hunter

        sentinel = object()
        monkeypatch.setattr(hunter, "query_hunter_multiple", sentinel)
        assert resolve_query_fn("hunter") is sentinel

    def test_resolve_single_query_fn(self, monkeypatch):
        from escan.pipeline import hunter

        f_sentinel, h_sentinel = object(), object()
        # fofa 路径返回 engines 模块全局；hunter 路径是 lazy import 读 hunter 模块属性
        monkeypatch.setattr(orch_engines, "query_fofa", f_sentinel)
        monkeypatch.setattr(hunter, "query_hunter", h_sentinel)
        assert resolve_single_query_fn("fofa") is f_sentinel
        assert resolve_single_query_fn("hunter") is h_sentinel

    def test_check_stop_none_is_noop(self):
        orch._check_stop(None)  # 不应抛出

    def test_check_stop_set_event_raises(self):
        ev = threading.Event()
        ev.set()
        with pytest.raises(StopScanException):
            orch._check_stop(ev)

    def test_check_stop_unset_event_is_noop(self):
        orch._check_stop(threading.Event())


# ---------------------------------------------------------------------------
# 模板筛选
# ---------------------------------------------------------------------------

class TestTemplateFilter:
    def test_empty_keywords_pass_all(self, tmp_path):
        p = make_yaml(tmp_path, "tpl-1")
        assert steps_common._match_template_by_filter(p, []) is True

    def test_fofa_store_hit(self, tmp_path, monkeypatch):
        from escan.utils import fofa_store

        p = make_yaml(tmp_path, "tpl-1")
        monkeypatch.setattr(fofa_store, "get_fofa_by_template_id",
                            lambda tid: 'app="nginx"')
        assert steps_common._match_template_by_filter(p, ["nginx"]) is True
        assert steps_common._match_template_by_filter(p, ["apache"]) is False

    def test_yaml_fallback_id_hit(self, tmp_path, monkeypatch):
        from escan.utils import fofa_store

        monkeypatch.setattr(fofa_store, "get_fofa_by_template_id", lambda tid: None)
        p = make_yaml(tmp_path, "tpl-nginx")
        assert steps_common._match_template_by_filter(p, ["nginx"]) is True
        assert steps_common._match_template_by_filter(p, ["zzz"]) is False

    def test_garbage_yaml_not_matched(self, tmp_path):
        """可解码但无 id/name/tags 的内容 → Layer2 无命中返回 False。"""
        p = tmp_path / "garbage.yaml"
        p.write_text("\x00\x01 binary junk\n", encoding="utf-8")
        assert steps_common._match_template_by_filter(str(p), ["x"]) is False


# ---------------------------------------------------------------------------
# 产物计数
# ---------------------------------------------------------------------------

class TestCounters:
    def test_count_existing_assets(self, tmp_path):
        cat = tmp_path / "categorized"
        cat.mkdir()
        (cat / "a_assets.txt").write_text("u1\nu2\n\n", encoding="utf-8")   # 2 条（空行不计）
        (cat / "b_assets.txt").write_text("", encoding="utf-8")              # 0 条
        (cat / "c_other.txt").write_text("u9\n", encoding="utf-8")           # 非 assets 后缀不计
        assert orch._count_existing_assets(tmp_path) == 2

    def test_count_existing_assets_no_dir(self, tmp_path):
        assert orch._count_existing_assets(tmp_path) == 0

    def test_count_existing_results(self, tmp_path):
        cat = tmp_path / "categorized"
        cat.mkdir()
        (cat / "a_results.txt").write_text("v1\nv2\nv3\n", encoding="utf-8")
        assert orch._count_existing_results(tmp_path) == 3

    def test_count_existing_hosts(self, tmp_path):
        (tmp_path / "targets.txt").write_text("h1\nh2\n\nh3\n", encoding="utf-8")
        assert orch._count_existing_hosts(tmp_path) == 3
        assert orch._count_existing_hosts(tmp_path / "nope") == 0

    def test_count_icp_entries(self, tmp_path):
        (tmp_path / "icp_results.txt").write_text(
            "京ICP备1号 - 备案号: 京ICP备1号\n其他行\n- 备案号: 粤ICP备2号\n",
            encoding="utf-8")
        assert orch._count_icp_entries(tmp_path) == 2


# ---------------------------------------------------------------------------
# 断点续扫状态机
# ---------------------------------------------------------------------------

def _no_db(monkeypatch):
    """get_cursor → yield None（无 DB 模式）。"""
    import contextlib

    from escan.database import connection

    @contextlib.contextmanager
    def _ctx(autocommit=False):
        yield None

    monkeypatch.setattr(connection, "get_cursor", _ctx)


class TestResolveResumeOrNew:
    def test_new_mode_creates_task_and_checkpoint(self, tmp_path, monkeypatch):
        from escan.database import dao
        from escan.pipeline import checkpoint

        out = tmp_path / "out"
        monkeypatch.setattr(orch_resume, "timestamp_dir", lambda base: out)
        monkeypatch.setattr(dao, "create_scan_task",
                            lambda cur, t, e, d: "new-task")
        captured = {}
        monkeypatch.setattr(checkpoint, "init_checkpoint",
                            lambda *a, **kw: captured.update(kw) or {"task_id": "new-task"})
        monkeypatch.setattr(checkpoint, "get_resume_step", lambda cp: 1)
        _no_db(monkeypatch)

        out_dir, cp, task_id, resume_step, is_resume = orch._resolve_resume_or_new(
            "categorized", "poc", "fofa", None, None, "", True, "开始扫描")
        assert is_resume is False
        assert task_id == "new-task"
        assert resume_step == 1
        assert out_dir == out
        assert captured["filter_str"] == ""

    def test_resume_mode_partial_continues(self, tmp_path, monkeypatch):
        from escan.database import connection
        from escan.pipeline import checkpoint

        out = tmp_path / "existing"
        out.mkdir()
        monkeypatch.setattr(checkpoint, "load_checkpoint",
                            lambda d: {"task_id": "old-task", "region": "CN",
                                       "scan_type": "categorized", "engine": "fofa"})
        monkeypatch.setattr(checkpoint, "get_resume_step", lambda cp: 3)
        # DB 中任务仍存在
        import contextlib

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield FakeCursor(result_map={"SELECT 1 FROM scan_tasks": [(1,)]})

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        out_dir, cp, task_id, resume_step, is_resume = orch._resolve_resume_or_new(
            "categorized", "poc", "fofa", out, None, "", False, "恢复扫描")
        assert is_resume is True
        assert task_id == "old-task"
        assert resume_step == 3
        assert cp["region"] == "CN"  # region 从断点恢复

    def test_resume_mode_all_done_short_circuit(self, tmp_path, monkeypatch):
        from escan.database import connection
        from escan.pipeline import checkpoint

        out = tmp_path / "existing"
        out.mkdir()
        monkeypatch.setattr(checkpoint, "load_checkpoint",
                            lambda d: {"task_id": "old-task", "scan_type": "categorized",
                                       "engine": "fofa"})
        monkeypatch.setattr(checkpoint, "get_resume_step", lambda cp: None)
        import contextlib

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield FakeCursor(result_map={"SELECT 1 FROM scan_tasks": [(1,)]})

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        _, _, _, resume_step, is_resume = orch._resolve_resume_or_new(
            "categorized", "poc", "fofa", out, None, "", False, "恢复扫描")
        assert resume_step is None  # 调用方应短路返回 _all_steps_done_result
        assert is_resume is True


# ---------------------------------------------------------------------------
# Step 1
# ---------------------------------------------------------------------------

def _patch_step1_query(monkeypatch, urls, fail=False):
    """monkeypatch 批量查询函数；record 调用参数供断言。"""
    calls: list[dict] = []

    def fake_query(queries, label="", size=100, **kw):
        calls.append({"queries": list(queries), "label": label, "size": size})
        if fail:
            raise RuntimeError("fofa down")
        return list(urls)

    monkeypatch.setattr(orch_engines, "query_fofa_multiple", fake_query)
    return calls


class TestStep1:
    def test_happy_path_writes_assets_and_json(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"

        monkeypatch.setattr(step1, "extract_tags_from_yaml",
                            lambda p: 'app="test"')
        calls = _patch_step1_query(monkeypatch,
                                   ["http://a.com", "http://b.com"])
        _no_db(monkeypatch)

        total = orch.run_categorized_step1(str(poc), out)
        assert total == 2
        assert calls[0]["label"] == "tpl-a"
        assert (out / "categorized" / "tpl-a_assets.txt").read_text() == \
            "http://a.com\nhttp://b.com\n"
        merged = json.loads(
            (out / "categorized" / "categorized_assets.json").read_text(encoding="utf-8"))
        assert merged == {"tpl-a": ["http://a.com", "http://b.com"]}

    def test_task_id_with_no_db_still_succeeds(self, tmp_path, monkeypatch):
        """有 task_id 但无 DB：cur 为 None 分支必须正常跳过入库。"""
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: "q=1")
        _patch_step1_query(monkeypatch, ["http://a.com"])
        _no_db(monkeypatch)

        total = orch.run_categorized_step1(str(poc), out, task_id="some-task")
        assert total == 1

    def test_query_failure_records_empty_and_continues(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: "q=1")
        _patch_step1_query(monkeypatch, [], fail=True)
        _no_db(monkeypatch)

        total = orch.run_categorized_step1(str(poc), out)
        assert total == 0
        merged = json.loads(
            (out / "categorized" / "categorized_assets.json").read_text(encoding="utf-8"))
        assert merged == {"tpl-a": []}

    def test_no_yaml_files_returns_zero(self, tmp_path):
        poc = tmp_path / "poc"
        poc.mkdir()
        total = orch.run_categorized_step1(str(poc), tmp_path / "out")
        assert total == 0

    def test_no_tags_skips_query(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: None)
        calls = _patch_step1_query(monkeypatch, ["http://a.com"])

        total = orch.run_categorized_step1(str(poc), out)
        assert total == 0
        assert calls == []  # 无 tags 不应触发查询

    def test_region_clause_appended_to_query(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: 'app="x"')
        calls = _patch_step1_query(monkeypatch, ["http://a.com"])
        _no_db(monkeypatch)

        orch.run_categorized_step1(str(poc), out, region="US")
        assert calls[0]["queries"] == ['app="x" && country="US"']

    def test_stop_event_aborts_before_query(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: "q=1")
        calls = _patch_step1_query(monkeypatch, ["http://a.com"])
        ev = threading.Event()
        ev.set()

        with pytest.raises(StopScanException):
            orch.run_categorized_step1(str(poc), out, stop_event=ev)
        assert calls == []

    def test_skip_existing_reuses_asset_file(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        out = tmp_path / "out"
        cat = out / "categorized"
        cat.mkdir(parents=True)
        (cat / "tpl-a_assets.txt").write_text("http://old.com\n", encoding="utf-8")
        monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: "q=1")
        calls = _patch_step1_query(monkeypatch, ["http://new.com"])

        total = orch.run_categorized_step1(str(poc), out, skip_existing=True)
        assert total == 1
        assert calls == []  # 恢复模式已有资产文件 → 不查询
        assert "http://old.com" in (cat / "tpl-a_assets.txt").read_text()


# ---------------------------------------------------------------------------
# Step 2
# ---------------------------------------------------------------------------

class TestStep2:
    @staticmethod
    def _setup(tmp_path):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-b")
        out = tmp_path / "out"
        cat = out / "categorized"
        cat.mkdir(parents=True)
        (cat / "tpl-b_assets.txt").write_text("http://x.com\n", encoding="utf-8")
        return str(poc), out, cat

    @staticmethod
    def _patch_nuclei(monkeypatch, rc=0, lines=None):
        calls: list[dict] = []

        def fake_scan(targets, template, result_file, on_hit=None, on_log=None,
                      stop_event=None, **kw):
            calls.append({"targets": targets, "template": template})
            if lines:
                Path(result_file).write_text("\n".join(lines) + "\n", encoding="utf-8")
                for ln in lines:
                    if on_hit:
                        on_hit(ln)
            return rc

        monkeypatch.setattr(step2, "nuclei_scan_fn", fake_scan)
        return calls

    def test_happy_path_merges_results(self, tmp_path, monkeypatch):
        poc, out, cat = self._setup(tmp_path)
        calls = self._patch_nuclei(monkeypatch, rc=0,
                                   lines=["vuln-1", "vuln-2"])
        _no_db(monkeypatch)

        hits = orch.run_categorized_step2(poc, out)
        assert hits == 2
        assert len(calls) == 1
        # 合并文件为 JSONL，逐行携带模板归属
        merged_lines = [
            json.loads(x) for x in
            (out / "nuclei_results.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert {o["raw"] for o in merged_lines} == {"vuln-1", "vuln-2"}
        assert {o["template"] for o in merged_lines} == {"tpl-b"}
        # 临时目标文件已清理
        assert not (cat / "_tpl-b_targets.tmp").exists()

    def test_no_categorized_dir_returns_zero(self, tmp_path):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-b")
        assert orch.run_categorized_step2(str(poc), tmp_path / "out") == 0

    def test_no_asset_file_skips_template(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-b")
        (tmp_path / "out" / "categorized").mkdir(parents=True)  # 目录在但无资产文件
        calls = self._patch_nuclei(monkeypatch)
        assert orch.run_categorized_step2(str(poc), tmp_path / "out") == 0
        assert calls == []

    def test_nuclei_failure_discards_partial_results(self, tmp_path, monkeypatch):
        """rc != 0：结果文件是半成品，必须丢弃（恢复模式见文件即跳过的防护）。"""
        poc, out, cat = self._setup(tmp_path)
        self._patch_nuclei(monkeypatch, rc=1, lines=["half-vuln"])
        _no_db(monkeypatch)

        hits = orch.run_categorized_step2(poc, out)
        assert hits == 0
        assert not (cat / "tpl-b_results.txt").exists()  # 半成品已删除

    def test_stop_aborts_and_removes_partial(self, tmp_path, monkeypatch):
        poc, out, cat = self._setup(tmp_path)

        def fake_scan(targets, template, result_file, **kw):
            Path(result_file).write_text("partial\n", encoding="utf-8")
            return 130  # 被停止的退出码

        monkeypatch.setattr(step2, "nuclei_scan_fn", fake_scan)
        _no_db(monkeypatch)

        with pytest.raises(StopScanException):
            orch.run_categorized_step2(poc, out)
        assert not (cat / "tpl-b_results.txt").exists()

    def test_malformed_template_skipped(self, tmp_path, monkeypatch):
        poc, out, cat = self._setup(tmp_path)
        # 模板首行是 markdown 代码块 → 跳过
        (Path(poc) / "tpl-b.yaml").write_text("```yaml\nid: tpl-b\n```\n", encoding="utf-8")
        calls = self._patch_nuclei(monkeypatch)

        assert orch.run_categorized_step2(poc, out) == 0
        assert calls == []
