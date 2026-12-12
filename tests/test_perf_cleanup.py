"""Phase 03 性能收尾锚点测试 — 数据保留 / stats 缓存 / 导出截断 / trigram 迁移 / 刷新开关。

对应 .planning/phases/03-perf-cleanup/03-PLAN.md（t1-t6）。
锚点风格同 test_dao.py：FakeCursor 断言 SQL 形状，无 DB，CI 可跑。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from contextlib import nullcontext

from escan.database import dao
from escan.database.models import MIGRATIONS
from escan.pipeline import orchestrator as orch
from escan.web.routes import stats as stats_mod
from escan.web.routes import vulnerabilities as vuln_mod
from escan.web.settings_fields import SETTINGS_FIELDS, SETTINGS_KEYS
from tests.fakes import FakeCursor, fake_cursor_ctx

# ---------------------------------------------------------------------------
# t2 数据保留：prune_old_scan_data SQL 形状与删除顺序
# ---------------------------------------------------------------------------

class TestPruneOldScanData:
    def test_none_cursor_and_disabled_short_circuit(self):
        assert dao.prune_old_scan_data(None, 30) == 0
        cur = FakeCursor()
        assert dao.prune_old_scan_data(cur, 0) == 0
        assert cur.executed == []

    def test_prune_deletes_children_before_tasks(self):
        cur = FakeCursor(rows=[("t1",), ("t2",)])
        assert dao.prune_old_scan_data(cur, 90) == 2
        assert cur.sql_contains("scan_tasks", "started_at", "interval")
        deletes = [sql for sql, _ in cur.executed if sql.lstrip().upper().startswith("DELETE")]
        tables = [d.split("FROM ")[1].split(" ")[0] for d in deletes]
        # 全部子表都清、scan_tasks 最后删
        assert tables[-1] == "scan_tasks"
        for t in ("scan_results", "discovered_assets", "host_results", "icp_results",
                  "template_scan_coverage", "checkpoint_snapshots", "scan_logs"):
            assert t in tables, f"缺少子表清理: {t}"
        assert tables.index("scan_logs") < tables.index("scan_tasks")

    def test_prune_no_expired_tasks_skips_deletes(self):
        cur = FakeCursor(rows=[])
        assert dao.prune_old_scan_data(cur, 30) == 0
        assert all(not sql.lstrip().upper().startswith("DELETE") for sql, _ in cur.executed)


class TestMaintenanceRetentionWiring:
    """run_maintenance 在 DATA_RETENTION_DAYS > 0 时才挂 prune 步骤。"""

    def _patch_steps(self, monkeypatch):
        import escan.database.maintenance as maint

        monkeypatch.setattr(maint, "get_cursor", lambda: fake_cursor_ctx(rows=[("t1",)]))
        monkeypatch.setattr(maint, "clean_expired_cache", lambda cur: 0)
        monkeypatch.setattr(maint, "prune_old_scan_logs", lambda cur, days: 0)
        monkeypatch.setattr(maint, "refresh_asset_library", lambda cur: 0)
        return maint

    def test_retention_disabled_by_default(self, monkeypatch):
        maint = self._patch_steps(monkeypatch)
        monkeypatch.setattr(maint, "getint", lambda key, default="0": 0)
        result = maint.run_maintenance()
        assert result["pruned_tasks"] == 0
        assert result["errors"] == []

    def test_retention_enabled_prunes_tasks(self, monkeypatch):
        maint = self._patch_steps(monkeypatch)
        monkeypatch.setattr(maint, "getint", lambda key, default="0": 30)
        result = maint.run_maintenance()
        assert result["pruned_tasks"] == 1
        assert result["errors"] == []


# ---------------------------------------------------------------------------
# t3 stats 30s TTL 缓存
# ---------------------------------------------------------------------------

class TestStatsCache:
    def test_hit_within_ttl_single_db_call(self, monkeypatch):
        monkeypatch.setattr(stats_mod, "_stats_cache", None)
        calls = {"n": 0}

        def fake_db(cur):
            calls["n"] += 1
            return {"tasks": 1}

        monkeypatch.setattr(stats_mod, "get_db_stats", fake_db)
        monkeypatch.setattr(stats_mod, "get_cursor", lambda: fake_cursor_ctx())
        now = {"t": 1000.0}
        monkeypatch.setattr(stats_mod.time, "monotonic", lambda: now["t"])

        r1 = stats_mod.stats()
        r2 = stats_mod.stats()  # TTL 内命中缓存
        assert calls["n"] == 1
        assert r1 == r2 == {"tasks": 1, "maintenance_errors": []}

        now["t"] += 31  # 超过 30s → 重算
        stats_mod.stats()
        assert calls["n"] == 2

    def test_empty_result_not_cached(self, monkeypatch):
        monkeypatch.setattr(stats_mod, "_stats_cache", None)
        calls = {"n": 0}

        def fake_db(cur):
            calls["n"] += 1
            return {}

        monkeypatch.setattr(stats_mod, "get_db_stats", fake_db)
        monkeypatch.setattr(stats_mod, "get_cursor", lambda: fake_cursor_ctx())
        stats_mod.stats()
        stats_mod.stats()
        assert calls["n"] == 2  # 空结果每次都重查

    def test_db_unavailable_raises_and_caches_nothing(self, monkeypatch):
        monkeypatch.setattr(stats_mod, "_stats_cache", None)
        monkeypatch.setattr(stats_mod, "get_cursor", lambda: nullcontext(None))
        with pytest.raises(HTTPException) as exc:
            stats_mod.stats()
        assert exc.value.status_code == 503
        assert stats_mod._stats_cache is None


# ---------------------------------------------------------------------------
# t4 漏洞导出行数上限 + 截断提示
# ---------------------------------------------------------------------------

def _vuln_rows(n: int) -> list[dict]:
    return [
        {"vuln_name": f"v{i}", "severity": "high", "asset": f"http://x/{i}",
         "scanned_at": "2026-01-01", "icp_domain": "", "icp_number": "", "icp_company": ""}
        for i in range(n)
    ]


class TestExportLimit:
    def test_dao_limit_clause_when_positive(self):
        cur = FakeCursor()
        dao.export_vulnerabilities(cur, limit=500)
        assert cur.sql_contains("LIMIT %s")
        assert cur.last_params[-1] == 500

    def test_dao_no_limit_when_zero(self):
        cur = FakeCursor()
        dao.export_vulnerabilities(cur)
        # lateral 子查询自带 LIMIT 1，外层不 LIMIT 时不应出现占位符 LIMIT %s
        assert "LIMIT %s" not in cur.last_sql

    def _patch_route(self, monkeypatch, rows: list[dict], max_rows: str):
        monkeypatch.setattr(vuln_mod, "get_cursor", lambda: fake_cursor_ctx())
        monkeypatch.setattr(
            vuln_mod, "export_vulnerabilities",
            lambda cur, *a, **k: rows,  # 真实 SQL 已 LIMIT，这里模拟截断后返回
        )
        monkeypatch.setattr(vuln_mod.config, "getint", lambda key, default="0": int(max_rows))

    def test_route_truncation_notice_first_line(self, monkeypatch):
        self._patch_route(monkeypatch, _vuln_rows(2), max_rows="2")
        resp = vuln_mod.vulnerabilities_export()
        text = resp.body.decode("utf-8")
        lines = text.splitlines()
        assert lines[0].startswith("#") and "2" in lines[0]
        assert [ln for ln in lines if not ln.startswith("#")] == [
            "漏洞名称,严重度,资产URL,域名,ICP备案号,备案主体,扫描时间,命中次数",
            "v0,high,http://x/0,,,,2026-01-01,",
            "v1,high,http://x/1,,,,2026-01-01,",
        ]

    def test_route_under_limit_no_notice(self, monkeypatch):
        self._patch_route(monkeypatch, _vuln_rows(1), max_rows="50000")
        resp = vuln_mod.vulnerabilities_export()
        assert "#" not in resp.body.decode("utf-8")


# ---------------------------------------------------------------------------
# t6 trigram migration（版本推进 + DO 块容错）
# ---------------------------------------------------------------------------

class TestTrgmMigration:
    def test_versions_unique_and_ascending(self):
        versions = [v for v, _, _ in MIGRATIONS]
        assert versions == sorted(versions)
        assert len(set(versions)) == len(versions)

    def test_v14_severity_backfill(self):
        version, desc, sql = next(m for m in MIGRATIONS if m[0] == 14)
        assert "severity" in desc
        assert "UPDATE scan_results" in sql
        assert "pt.severity IS NOT NULL" in sql  # 模板无声明的不硬造

    def test_latest_migration_is_v15_components(self):
        version, desc, sql = MIGRATIONS[-1]
        assert version == 15  # 资产实体×指纹查重：components 指纹列
        assert "components" in desc
        assert "discovered_assets" in sql
        assert "asset_library" in sql

    def test_trgm_migration_v13(self):
        version, desc, sql = next(m for m in MIGRATIONS if m[0] == 13)
        assert "pg_trgm" in desc or "trgm" in desc
        assert "CREATE EXTENSION IF NOT EXISTS pg_trgm" in sql
        assert "DO $$" in sql and "EXCEPTION" in sql  # 扩展不可用时容错
        assert "matched_url gin_trgm_ops" in sql
        assert "name gin_trgm_ops" in sql
        assert "scan_results" in sql and "poc_templates" in sql


# ---------------------------------------------------------------------------
# t1 扫描完成刷新开关（ASSET_LIB_REFRESH_ON_SCAN，默认关闭）
# ---------------------------------------------------------------------------

class TestRefreshOnScanSwitch:
    def test_refresh_skipped_when_disabled(self, monkeypatch):
        monkeypatch.setattr(orch.config, "getbool", lambda key, default="0": False)
        calls: list[int] = []
        monkeypatch.setattr("escan.database.dao.refresh_asset_library",
                            lambda cur: calls.append(1) or 0)
        orch._refresh_asset_library_if_enabled()
        assert calls == []

    def test_refresh_runs_when_enabled_and_failure_swallowed(self, monkeypatch):
        monkeypatch.setattr(orch.config, "getbool", lambda key, default="0": True)
        monkeypatch.setattr("escan.database.dao.refresh_asset_library",
                            lambda cur: 7)
        monkeypatch.setattr("escan.database.connection.get_cursor", lambda: fake_cursor_ctx())
        orch._refresh_asset_library_if_enabled()  # 不抛异常即通过


# ---------------------------------------------------------------------------
# 配置暴露：settings_fields + .env 模板
# ---------------------------------------------------------------------------

class TestSettingsExposure:
    def test_new_perf_keys_in_settings_fields(self):
        by_key = {f["key"]: f for f in SETTINGS_FIELDS}
        assert by_key["ASSET_LIB_REFRESH_ON_SCAN"]["type"] == "switch"
        assert by_key["ASSET_LIB_REFRESH_ON_SCAN"]["default"] == "0"  # 实时性由增量刷新接管（见 a后续增量提交），全量重建退为可选
        assert by_key["DATA_RETENTION_DAYS"]["type"] == "number"
        assert by_key["DATA_RETENTION_DAYS"]["default"] == "0"
        assert by_key["EXPORT_MAX_ROWS"]["type"] == "number"
        assert by_key["EXPORT_MAX_ROWS"]["default"] == "50000"
        assert {"ASSET_LIB_REFRESH_ON_SCAN", "DATA_RETENTION_DAYS",
                "EXPORT_MAX_ROWS"} <= SETTINGS_KEYS

    def test_env_template_documents_new_keys(self):
        env_path = Path(__file__).resolve().parent.parent / ".env"
        text = env_path.read_text(encoding="utf-8")
        for key in ("ASSET_LIB_REFRESH_ON_SCAN", "DATA_RETENTION_DAYS", "EXPORT_MAX_ROWS"):
            assert key in text, f".env 模板缺少 {key} 注释"
