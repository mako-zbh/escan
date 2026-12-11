"""漏洞情报（intel_entries）数据访问。"""


def count_intel_entries_by_status(cursor) -> dict:
    """情报条目按状态计数（status → 数量）。"""
    if cursor is None:
        return {}
    cursor.execute(
        "SELECT status, COUNT(*) FROM intel_entries GROUP BY status")
    return dict(cursor.fetchall())
