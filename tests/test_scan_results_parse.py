"""漏洞入库解析（insert_scan_results）回归测试。

事故背景：nuclei 管线用 -j（JSONL）输出，但入库解析按旧文本格式切字段，
severity/matched_url 全为 JSON 碎片 —— 行已入库但页面按 severity/URL
检索时等于不存在（用户感知为"漏洞数据不入库"）。
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import psycopg2.extras
import pytest

from escan.database.dao import insert_scan_results

JSONL_LINE = (
    '{"template-id":"cve-2021-44228","info":{"name":"Apache Log4j RCE",'
    '"severity":"critical"},"type":"http","matched-at":"https://target/path",'
    '"host":"https://target"}'
)
TEXT_LINE = "[tpl-a] [http] [high] [https://legacy/path]"   # nuclei v3 文本格式 url 带 []


@pytest.fixture
def capture_execute_values(monkeypatch):
    """拦截 execute_values，捕获待插行；FakeCursor 作为占位 cursor。"""
    captured: dict = {}

    def fake_execute_values(cursor, sql, rows, **kw):
        captured["rows"] = rows
        captured["sql"] = sql
        cursor.rowcount = len(rows)

    monkeypatch.setattr(psycopg2.extras, "execute_values", fake_execute_values)
    return captured


def _run(capture, lines):
    from tests.fakes import FakeCursor
    cur = FakeCursor()
    n = insert_scan_results(cur, "task-1", "tpl-a", lines)
    return n, capture


def test_jsonl_line_parsed_to_real_fields(capture_execute_values):
    n, cap = _run(capture_execute_values, [JSONL_LINE])
    assert n == 1
    row = cap["rows"][0]
    # (result_id, task_id, template_id, protocol, severity, matched_url, raw_line)
    assert row[3] == "http"
    assert row[4] == "critical"
    assert row[5] == "https://target/path"
    assert row[6] == JSONL_LINE


def test_legacy_text_line_still_supported(capture_execute_values):
    n, cap = _run(capture_execute_values, [TEXT_LINE])
    assert n == 1
    row = cap["rows"][0]
    assert row[3] == "http"
    assert row[4] == "high"
    assert row[5] == "https://legacy/path"     # 外层 [] 剥掉


def test_broken_json_falls_back_to_raw(capture_execute_values):
    broken = '{"template-id":"x","info":{"sever'   # 截断 JSON
    n, cap = _run(capture_execute_values, [broken])
    assert n == 1
    row = cap["rows"][0]
    assert row[3] is None and row[4] is None
    assert row[5] == broken


def test_empty_lines_noop(capture_execute_values):
    n, cap = _run(capture_execute_values, ["", "  "])
    assert n == 0
    assert "rows" not in cap
