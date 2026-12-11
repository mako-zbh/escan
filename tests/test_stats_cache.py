"""单元测试 — get_db_stats 30s TTL 缓存（大库全表 COUNT 不再逐次实算）。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.database.dao import stats as stats_mod


class _FakeCursor:
    """最小游标桩：COUNT 类 fetchone 返回 (1,)，fetchall 返回固定行。"""

    def __init__(self):
        self.calls = 0

    def execute(self, _sql, _params=None):
        self.calls += 1

    def fetchone(self):
        return (1,)

    def fetchall(self):
        return [("critical", 3)]


class TestStatsCache:
    def test_second_call_within_ttl_hits_cache(self):
        stats_mod.reset_stats_cache()
        cur = _FakeCursor()
        first = stats_mod.get_db_stats(cur)
        calls_after_first = cur.calls
        assert first["vuln_count"] == 1
        assert first["severity_dist"] == {"critical": 3}

        second = stats_mod.get_db_stats(cur)
        assert cur.calls == calls_after_first  # TTL 内未新增任何查询
        assert second == first

    def test_reset_forces_requery(self):
        stats_mod.reset_stats_cache()
        cur = _FakeCursor()
        stats_mod.get_db_stats(cur)
        calls_after_first = cur.calls
        stats_mod.reset_stats_cache()
        stats_mod.get_db_stats(cur)
        assert cur.calls > calls_after_first

    def test_none_cursor_bypasses_cache(self):
        stats_mod.reset_stats_cache()
        assert stats_mod.get_db_stats(None) == {}

    def test_severity_sql_deduped(self):
        """两个入口共用同一条 severity SQL（防两处漂移）。"""
        cur = _FakeCursor()
        assert stats_mod.get_severity_distribution(cur) == {"critical": 3}
        stats_mod.reset_stats_cache()
        stats_mod.get_db_stats(cur)
        # severity SQL 在 get_db_stats 内只出现一次执行
        assert stats_mod._SEVERITY_DIST_SQL.count("SELECT severity") == 1
