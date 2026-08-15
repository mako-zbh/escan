"""单元测试 — ICP 已查标记（icp_checked_at）：补全过滤与标记 SQL。"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan.database.dao import (
    list_asset_library,
    list_asset_library_hosts,
    mark_assets_icp_checked,
)


class StubCursor:
    """记录 SQL 的桩 cursor（不接 DB，仅断言过滤子句）。"""

    def __init__(self):
        self.calls: list[str] = []
        self._fetchall: list = []

    def execute(self, sql, params=None):
        self.calls.append(sql)

    def fetchall(self):
        return list(self._fetchall)

    def fetchone(self):
        return (0,)


class TestListAssetLibraryHostsFilter:
    def test_only_missing_excludes_checked(self):
        cur = StubCursor()
        list_asset_library_hosts(cur, only_missing=True, vuln_only=True)
        select = next(s for s in cur.calls if "SELECT DISTINCT host" in s)
        assert "icp_number IS NULL AND icp_checked_at IS NULL" in select
        assert "vuln_count > 0" in select

    def test_all_includes_checked(self):
        cur = StubCursor()
        list_asset_library_hosts(cur, only_missing=False)
        select = next(s for s in cur.calls if "SELECT DISTINCT host" in s)
        assert "icp_checked_at" not in select


class TestMarkAssetsIcpChecked:
    def test_mark_updates_hosts(self):
        cur = StubCursor()
        cur.rowcount = 2
        assert mark_assets_icp_checked(cur, ["1.2.3.4", "a.com"]) == 2
        assert any("SET icp_checked_at = NOW() WHERE host = ANY" in s
                   for s in cur.calls)

    def test_mark_empty_noop(self):
        cur = StubCursor()
        assert mark_assets_icp_checked(cur, []) == 0
        assert cur.calls == []


class TestListAssetLibraryCheckedFilter:
    def test_has_icp_checked(self):
        cur = StubCursor()
        list_asset_library(cur, 10, 0, has_icp="checked")
        where_sql = next(s for s in cur.calls if "FROM asset_library" in s)
        assert "icp_checked_at IS NOT NULL AND icp_number IS NULL" in where_sql
