"""dao 关键路径锚点测试 — FakeCursor 断言 SQL 形状与参数（无 DB，CI 可跑）。

Phase 01 Wave 1（见 .planning/phases/01-core-testability-decouple/01-PLAN.md t2）。
锚点测试：SQL 片段级断言（非全文），拆分 dao 为包时不改断言、只改导入路径。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.database import dao
from escan.database.dao import list_template_categories as _ltc
from escan.database.dao import list_templates as _lt
from escan.web.routes._common import _build_vuln_where
from tests.fakes import FakeCursor


class TestTaskDao:
    def test_create_scan_task_inserts_and_returns_uuid(self):
        cur = FakeCursor()
        task_id = dao.create_scan_task(cur, "categorized", "fofa", "web-triggered")
        assert task_id and len(task_id) == 36  # UUID 字符串
        assert cur.sql_contains("INSERT INTO scan_tasks")
        assert cur.last_params == (task_id, "categorized", "fofa", "web-triggered")

    def test_create_scan_task_none_cursor(self):
        assert dao.create_scan_task(None, "categorized", "fofa", "x") is None

    def test_complete_scan_task_writes_counts_and_status(self):
        cur = FakeCursor()
        dao.complete_scan_task(cur, "tid", "completed",
                               {"step1": 3, "step2": 5, "step3": 2, "step4": 1})
        assert cur.sql_contains("UPDATE scan_tasks", "completed_at")
        # (status, s1, s2, s3, s4, current_step=0, error, task_id)
        assert cur.last_params == ("completed", 3, 5, 2, 1, 0, None, "tid")

    def test_complete_scan_task_error_message(self):
        cur = FakeCursor()
        dao.complete_scan_task(cur, "tid", "failed", {}, error="boom")
        assert cur.last_params[0] == "failed"
        assert cur.last_params[6] == "boom"


class TestLogDao:
    def test_insert_scan_log_rowcount_true(self):
        cur = FakeCursor(rowcount=1)
        assert dao.insert_scan_log(cur, "tid", 2, "INFO", "msg") is True
        assert cur.last_params == ("tid", 2, "INFO", "msg")

    def test_insert_scan_log_rowcount_false(self):
        assert dao.insert_scan_log(FakeCursor(rowcount=0), "t", None, "INFO", "m") is False

    def test_get_scan_logs_limit_offset_and_dict_shape(self):
        cur = FakeCursor(rows=[(7, "tid", 2, "INFO", "hello", "2026-01-01")])
        logs = dao.get_scan_logs(cur, "tid", limit=5, offset=10)
        assert logs == [{"id": 7, "task_id": "tid", "step": 2, "level": "INFO",
                         "message": "hello", "created_at": "2026-01-01"}]
        assert cur.last_params == ("tid", 5, 10)
        assert cur.sql_contains("ORDER BY created_at DESC")


class TestAssetDao:
    def test_get_existing_asset_keys_empty_hosts_short_circuit(self):
        # 空 hosts 不应打 SQL
        cur = FakeCursor()
        assert dao.get_existing_asset_keys(cur, []) == set()
        assert cur.executed == []

    def test_get_existing_asset_keys_queries_and_parses(self):
        cur = FakeCursor(rows=[("http", "example.com", 80), ("https", "a.cn", 443)])
        keys = dao.get_existing_asset_keys(cur, ["example.com", "a.cn"])
        assert ("http", "example.com", 80) in keys
        assert ("https", "a.cn", 443) in keys
        assert cur.sql_contains("FROM discovered_assets", "ANY(%s)")

    def test_insert_discovered_assets_none_cursor(self):
        assert dao.insert_discovered_assets(None, "t", "tpl", [{"url": "http://x"}], "fofa") == 0

    def test_insert_discovered_assets_empty_records(self):
        assert dao.insert_discovered_assets(FakeCursor(), "t", "tpl", [], "fofa") == 0


class TestCacheDao:
    def test_get_cached_assets_hit(self):
        cur = FakeCursor(result_map={"FROM query_cache": [(["u1", "u2"],)]})
        assert dao.get_cached_assets(cur, "h1", "fofa") == ["u1", "u2"]

    def test_get_cached_assets_miss(self):
        assert dao.get_cached_assets(FakeCursor(), "h1", "fofa") is None

    def test_set_cached_assets_json_param_and_upsert(self):
        cur = FakeCursor(rowcount=1)
        ok = dao.set_cached_assets(cur, "h1", "q='x'", ["u1"], "fofa")
        assert ok is True
        assert cur.sql_contains("ON CONFLICT (query_hash)")
        # assets 以 json.dumps 后作为参数传入
        assert cur.last_params[2] == json.dumps(["u1"])

    def test_set_cached_assets_none_cursor(self):
        assert dao.set_cached_assets(None, "h", "q", [], "fofa") is False


class TestCheckpointDao:
    def test_upsert_checkpoint_roundtrip_params(self):
        cur = FakeCursor(rowcount=1)
        state = {"completed_steps": [1, 2], "output_dir": "/tmp/x"}
        assert dao.upsert_checkpoint(cur, "tid", "/tmp/x", "categorized", "fofa", state) is True
        assert cur.sql_contains("ON CONFLICT (task_id)")
        assert cur.last_params[4] == json.dumps(state)

    def test_load_checkpoint_from_db_hit(self):
        state = {"completed_steps": [1]}
        cur = FakeCursor(result_map={"FROM checkpoint_snapshots": [(state,)]})
        assert dao.load_checkpoint_from_db(cur, "tid") == state

    def test_load_checkpoint_from_db_miss(self):
        assert dao.load_checkpoint_from_db(FakeCursor(), "tid") is None


class TestTemplateDao:
    def test_upsert_poc_template_named_params(self):
        cur = FakeCursor(rowcount=1)
        data = {"id": "tpl-1", "name": "模板一", "tags": ["a"]}
        assert dao.upsert_poc_template(cur, data) is True
        assert cur.sql_contains("INSERT INTO poc_templates", "ON CONFLICT (template_id)")
        assert cur.last_params["template_id"] == "tpl-1"

    def test_upsert_template_coverage_defaults(self):
        cur = FakeCursor(rowcount=1)
        assert dao.upsert_template_coverage(cur, "tid", "tpl-1",
                                            {"has_assets": True, "asset_count": 3}) is True
        p = cur.last_params
        assert p[1] == "tid" and p[2] == "tpl-1" and p[3] is True and p[4] == 3
        assert cur.sql_contains("ON CONFLICT (task_id, template_id)")


class TestStatsDao:
    def test_get_db_stats_runs_count_queries(self):
        # 9 次 fetchone（schema_version + 6 表计数 + 缓存计数×2）→ rows 按序消费；
        # 2 次 fetchall（severity_dist、recent_tasks）→ result_map 按 SQL 关键词路由
        cur = FakeCursor(
            rows=[(0,), (1,), (2,), (3,), (4,), (5,), (6,), (7,), (8,)],
            result_map={
                "GROUP BY severity": [("high", 9)],
                "ORDER BY started_at DESC": [
                    ("t1", "categorized", "fofa", "completed", 5, "2026-01-01"),
                ],
            },
        )
        stats = dao.get_db_stats(cur)
        assert stats["schema_version"] == 0
        assert stats["template_count"] == 1
        assert stats["icp_count"] == 6
        assert stats["active_cache_count"] == 8
        assert stats["severity_dist"] == {"high": 9}
        assert cur.sql_contains("COUNT(*)")
        assert cur.sql_contains("FROM scan_tasks")


class TestBuildVulnWhere:
    """路由纯函数：漏洞列表 WHERE 构造（list/export 共用）。"""

    def test_empty_filters_empty_clause(self):
        clause, params = _build_vuln_where("", "", "")
        assert clause == ""
        assert params == []

    def test_severity_only(self):
        clause, params = _build_vuln_where("critical", "", "")
        assert "sr.severity = %s" in clause
        assert params == ["critical"]

    def test_search_ilike_both_columns(self):
        clause, params = _build_vuln_where("", "nginx", "")
        assert clause.count("ILIKE %s") == 2
        assert params == ["%nginx%", "%nginx%"]

    def test_has_icp_exists_branch(self):
        clause, _ = _build_vuln_where("", "", "1")
        assert "EXISTS (" in clause
        clause0, _ = _build_vuln_where("", "", "0")
        assert "NOT EXISTS (" in clause0

    def test_combined(self):
        clause, params = _build_vuln_where("high", "redis", "1")
        assert clause.startswith("WHERE ")
        assert "sr.severity = %s" in clause
        assert "(pt.name ILIKE %s OR sr.matched_url ILIKE %s)" in clause
        assert "EXISTS (" in clause
        assert params == ["high", "%redis%", "%redis%"]

# ---------------------------------------------------------------------------
# 模板分类（tags 自动分类）：列表 category 筛选 + 分类分布
# ---------------------------------------------------------------------------


def _row12():
    return tuple(range(12))


def test_list_templates_category_filter_sql_shape():
    """category 传入时进内层 WHERE，SELECT 含 pt.category 字段。"""
    cur = FakeCursor(result_map={
        "ORDER BY asset_count": [_row12()],   # 主查询 fetchall
        "COUNT(*)": [(30,)],                  # 计数查询 fetchone
    })
    _lt(cur, 30, 0, severity="high", search="", has_icp="", category="OA 办公")
    main_sql = cur.executed[0][0]
    assert "pt.category = %s" in main_sql
    assert "pt.category," in main_sql
    assert "OA 办公" in cur.last_params


def test_list_templates_no_category_filter_by_default():
    cur = FakeCursor(result_map={
        "ORDER BY asset_count": [_row12()],
        "COUNT(*)": [(30,)],
    })
    _lt(cur, 30, 0)
    assert "pt.category = %s" not in cur.executed[0][0]


def test_list_template_categories_groups_and_orders():
    cur = FakeCursor(result_map={"GROUP BY": [("OA 办公", 12), ("其他系统", 3)]})
    rows = _ltc(cur)
    assert rows == [
        {"category": "OA 办公", "count": 12},
        {"category": "其他系统", "count": 3},
    ]
    assert "GROUP BY" in cur.last_sql

# ---------------------------------------------------------------------------
# MIIT 子域归一（备案库只索引主域）
# ---------------------------------------------------------------------------

def test_registrable_domain_normalization():
    from escan.pipeline.icp.miit import _registrable_domain as _reg
    assert _reg("mail.qq.com") == "qq.com"
    assert _reg("www.hikvision.com") == "hikvision.com"
    assert _reg("a.b.com.cn") == "b.com.cn"        # 二级后缀取三段
    assert _reg("x.com") == "x.com"                # 已是主域
    assert _reg("1.2.3.4") == "1.2.3.4"            # IP 不动
    assert _reg("gov.cn") == "gov.cn"              # 两段保留
    assert _reg("") == ""


def test_query_icp_batch_subdomain_queries_base(monkeypatch):
    """batch 对子域查主域，条目保留原 host 并带 queried_domain。"""
    import escan.pipeline.icp.miit as m

    seen = {}
    monkeypatch.setattr(m, "_miit_lock", type("L", (), {"__enter__": lambda s: s, "__exit__": lambda s, *a: None})())
    monkeypatch.setattr(m, "_parse_miit_results",
                        lambda raw, name: [{"domain": name, "icp": "X"}])

    async def fake_query(name):
        seen["queried"] = name
        return {"code": 200, "params": {}}

    monkeypatch.setattr(m, "_query_single_async", fake_query)
    out = m.query_icp_batch(["mail.qq.com"])
    assert seen["queried"] == "qq.com"
    assert out[0]["ip"] == "mail.qq.com"
    assert out[0]["queried_domain"] == "qq.com"
    assert out[0]["results"][0]["icp"] == "X"
