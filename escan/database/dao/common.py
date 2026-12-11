"""dao 包内共享件：统一 logger、行映射助手与列常量。

原 dao.py 拆包后各子模块共用的私有助手集中于此（Phase01 Wave3，D-08）。
"""

from typing import Any

from ...logging_config import get_logger

# 包内统一 logger 名，保持拆包前后日志输出通道不变
logger = get_logger("database.dao")


def _ok(rowcount: int) -> bool:
    return rowcount > 0


def _asset_row(row: Any) -> dict:
    return dict(zip(
        ("asset_id", "template_id", "url", "host", "port", "scheme", "title", "engine", "discovered_at"), row
    ))


_ASSET_LIB_COLUMNS = (
    "host", "port", "scheme", "title", "fingerprints", "category", "engines",
    "icp_number", "icp_company", "icp_province", "icp_nature",
    "template_count", "url_count", "task_count", "vuln_count", "severity_max",
    "first_seen_at", "last_seen_at", "icp_checked_at",
)


def _row_to_asset(row: Any) -> dict:
    return dict(zip(_ASSET_LIB_COLUMNS, row))
