"""管线跨模板并行行为测试（Phase02）。

验证目标：
- 默认 worker 值下并行路径与串行语义等价（产物文件、返回值、查询次数）
- 停止信号传播（StopScanException 冒泡）
- workers<=1 串行逃生舱路径可用
- checkpoint 并发标记安全（Phase02 新增的 _checkpoint_lock）
全部使用假查询/假 nuclei（禁止真实网络与子进程）。
"""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.pipeline import checkpoint
from escan.pipeline.steps import step1, step2, step4
from escan.pipeline.steps.step2 import nuclei_scan_fn  # noqa: F401  (monkeypatch 目标存在性)
from escan.web.settings_fields import SETTINGS_KEYS
from tests.fakes import make_yaml

NEW_WORKER_KEYS = {"SCAN_STEP1_WORKERS", "SCAN_STEP2_WORKERS", "SCAN_STEP4_WORKERS"}


def _patch_workers(monkeypatch, overrides: dict[str, int]):
    """定向覆盖 worker 数配置（不影响其他 config.getint 读取）。"""
    from escan import config

    real_getint = config.getint

    def fake_getint(key, default="0"):
        if key in overrides:
            return overrides[key]
        return real_getint(key, default)

    monkeypatch.setattr(config, "getint", fake_getint)


def _patch_step1_query(monkeypatch, urls_by_label=None, on_call=None):
    """假批量查询：按 label 返回 URL；on_call(label) 钩子供停止注入。"""
    calls: list[str] = []

    def fake_query(queries, label="", size=100, **kw):
        calls.append(label)
        if on_call:
            on_call(label)
        return list((urls_by_label or {}).get(label, ["http://a.com"]))

    monkeypatch.setattr(step1, "extract_tags_from_yaml", lambda p: 'app="test"')
    monkeypatch.setattr(step1, "resolve_query_fn", lambda engine: fake_query)
    return calls


# ---------------------------------------------------------------------------
# Step 1 并行
# ---------------------------------------------------------------------------

class TestStep1Parallel:
    def _setup(self, tmp_path):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        make_yaml(poc, "tpl-b")
        return str(poc), tmp_path / "out"

    def test_parallel_default_matches_serial_semantics(self, tmp_path, monkeypatch):
        poc, out = self._setup(tmp_path)
        calls = _patch_step1_query(monkeypatch, {
            "tpl-a": ["http://a1.com", "http://a2.com"],
            "tpl-b": ["http://b1.com"],
        })
        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        total = step1.run_categorized_step1(poc, out)
        assert total == 3
        assert sorted(calls) == ["tpl-a", "tpl-b"]  # 每模板恰好查询一次
        cat = out / "categorized"
        assert (cat / "tpl-a_assets.txt").read_text() == "http://a1.com\nhttp://a2.com\n"
        assert (cat / "tpl-b_assets.txt").read_text() == "http://b1.com\n"
        import json
        merged = json.loads((cat / "categorized_assets.json").read_text(encoding="utf-8"))
        assert merged == {
            "tpl-a": ["http://a1.com", "http://a2.com"],
            "tpl-b": ["http://b1.com"],
        }

    def test_serial_fallback_workers_1(self, tmp_path, monkeypatch):
        poc, out = self._setup(tmp_path)
        _patch_step1_query(monkeypatch)
        _patch_workers(monkeypatch, {"SCAN_STEP1_WORKERS": 1})
        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        total = step1.run_categorized_step1(poc, out)
        assert total == 2  # 两模板各默认 1 条
        assert (out / "categorized" / "tpl-a_assets.txt").is_file()

    def test_stop_propagates_from_worker(self, tmp_path, monkeypatch):
        from escan.pipeline.errors import StopScanException

        poc, out = self._setup(tmp_path)
        stop_event = threading.Event()

        def on_call(label):
            # 任一模板开始查询即置停止位并模拟查询内中止
            stop_event.set()
            raise StopScanException("模拟停止")

        _patch_step1_query(monkeypatch, on_call=on_call)
        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        with pytest.raises(StopScanException):
            step1.run_categorized_step1(poc, out, stop_event=stop_event)


# ---------------------------------------------------------------------------
# Step 2 并行
# ---------------------------------------------------------------------------

class TestStep2Parallel:
    def test_parallel_merge_results(self, tmp_path, monkeypatch):
        poc = tmp_path / "poc"
        poc.mkdir()
        make_yaml(poc, "tpl-a")
        make_yaml(poc, "tpl-b")
        out = tmp_path / "out"
        cat = out / "categorized"
        cat.mkdir(parents=True)
        (cat / "tpl-a_assets.txt").write_text("http://x1.com\n", encoding="utf-8")
        (cat / "tpl-b_assets.txt").write_text("http://x2.com\n", encoding="utf-8")

        scanned: list[str] = []

        def fake_scan(targets, template, result_file, on_hit=None, on_log=None,
                      stop_event=None, **kw):
            name = Path(result_file).stem.replace("_results", "")
            scanned.append(name)
            Path(result_file).write_text(f"vuln-{name}-1\nvuln-{name}-2\n",
                                         encoding="utf-8")
            return 0

        monkeypatch.setattr(step2, "nuclei_scan_fn", fake_scan)
        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        hits = step2.run_categorized_step2(str(poc), out)
        assert hits == 4
        assert sorted(scanned) == ["tpl-a", "tpl-b"]
        # 合并文件为 JSONL，逐行携带模板归属
        merged_lines = [
            json.loads(x) for x in
            (out / "nuclei_results.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert {o["raw"] for o in merged_lines} == {
            "vuln-tpl-a-1", "vuln-tpl-a-2", "vuln-tpl-b-1", "vuln-tpl-b-2",
        }
        assert {o["template"] for o in merged_lines} == {"tpl-a", "tpl-b"}
        # 归属正确性：每行的 raw 属于其声明的模板
        assert all(o["raw"].startswith(f"vuln-{o['template']}-") for o in merged_lines)
        # 临时目标文件全部清理
        assert not list(cat.glob("_*_targets.tmp"))


# ---------------------------------------------------------------------------
# Step 4 并行
# ---------------------------------------------------------------------------

class TestStep4Parallel:
    def test_parallel_writes_all_templates(self, tmp_path, monkeypatch):
        """双模板并行：反查与 MIIT 全部打桩，产物文件含两模板、计数正确。"""
        out = tmp_path / "out"
        out.mkdir()
        (out / "nuclei_results.txt").write_text(
            "[tpl-a] [http] [high] http://1.1.1.1:80/x\n"
            "[tpl-b] [http] [high] http://2.2.2.2:8080/y\n",
            encoding="utf-8")

        # 打桩 ip138 反查：不产生域名
        monkeypatch.setattr(step4, "reverse_lookup_ip", lambda ip: {"results": []})
        # 打桩 MIIT（打桩点必须走 escan.pipeline.miit_icp，验证门面兼容）
        import escan.pipeline.miit_icp as miit_icp

        monkeypatch.setattr(miit_icp, "query_icp_batch", lambda domains: [])
        monkeypatch.setattr(miit_icp, "format_output",
                            lambda results, name: f"模板: {name}\n无备案")

        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        found = step4.run_categorized_step4(out)
        assert found == 0  # 全部无备案
        content = (out / "icp_results.txt").read_text()
        assert "模板: tpl-a" in content
        assert "模板: tpl-b" in content

    def test_step4_reads_jsonl_merged_results(self, tmp_path, monkeypatch):
        """新格式 JSONL 合并文件走同一分组提取路径（与 .txt 回退并行验证）。"""
        out = tmp_path / "out"
        out.mkdir()
        rows = [
            {"template": "tpl-a", "template_id": "tpl-a",
             "raw": "[http] [high] http://3.3.3.3:80/z"},
            {"template": "tpl-b", "template_id": "tpl-b",
             "raw": "[http] [high] http://4.4.4.4:8080/w"},
        ]
        (out / "nuclei_results.jsonl").write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
            encoding="utf-8")

        # 打桩与 test_parallel_writes_all_templates 相同：反查无域名、MIIT 无备案
        monkeypatch.setattr(step4, "reverse_lookup_ip", lambda ip: {"results": []})
        import escan.pipeline.miit_icp as miit_icp

        monkeypatch.setattr(miit_icp, "query_icp_batch", lambda domains: [])
        monkeypatch.setattr(miit_icp, "format_output",
                            lambda results, name: f"模板: {name}\n无备案")

        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        found = step4.run_categorized_step4(out)
        assert found == 0
        content = (out / "icp_results.txt").read_text()
        assert "模板: tpl-a" in content
        assert "模板: tpl-b" in content


# ---------------------------------------------------------------------------
# checkpoint 并发标记（Phase02 新增锁）
# ---------------------------------------------------------------------------

class TestCheckpointConcurrentMark:
    def test_concurrent_marks_all_persist(self, tmp_path, monkeypatch):
        import contextlib

        from escan.database import connection

        @contextlib.contextmanager
        def _ctx(autocommit=False):
            yield None

        monkeypatch.setattr(connection, "get_cursor", _ctx)

        out = tmp_path / "out"
        out.mkdir()
        checkpoint.save_checkpoint(out, {"task_id": "t1"})

        threads = []
        for w in range(2):
            def _worker(worker_id=w):
                for i in range(20):
                    checkpoint.mark_step4_template_done(
                        out, "t1", f"tpl-{worker_id}-{i}")
            threads.append(threading.Thread(target=_worker))
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        cp = checkpoint.load_checkpoint(out, "t1")
        assert len(cp["step4_templates"]) == 40  # 无锁时必丢标记


# ---------------------------------------------------------------------------
# 配置暴露
# ---------------------------------------------------------------------------

class TestWorkerKeysExposed:
    def test_settings_meta_contains_worker_keys(self):
        assert NEW_WORKER_KEYS <= SETTINGS_KEYS
