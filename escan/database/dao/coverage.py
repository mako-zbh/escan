"""模板扫描覆盖（template_scan_coverage）与模板 ICP 统计（template_icp_stats）数据访问。"""

import uuid
from typing import Any

from .common import _ok


def upsert_template_coverage(cursor: Any, task_id: str, template_id: str,
                              data: dict) -> bool:
    """写入或更新模板扫描覆盖状态。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO template_scan_coverage
            (coverage_id, task_id, template_id, has_assets, asset_count,
             was_scanned, hits_found, hosts_extracted, icp_queried)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (task_id, template_id) DO UPDATE SET
            has_assets = COALESCE(EXCLUDED.has_assets, template_scan_coverage.has_assets),
            asset_count = COALESCE(EXCLUDED.asset_count, template_scan_coverage.asset_count),
            was_scanned = COALESCE(EXCLUDED.was_scanned, template_scan_coverage.was_scanned),
            hits_found = COALESCE(EXCLUDED.hits_found, template_scan_coverage.hits_found),
            hosts_extracted = COALESCE(EXCLUDED.hosts_extracted, template_scan_coverage.hosts_extracted),
            icp_queried = COALESCE(EXCLUDED.icp_queried, template_scan_coverage.icp_queried)
    """, (
        str(uuid.uuid4()), task_id, template_id,
        data.get("has_assets", False),
        data.get("asset_count", 0),
        data.get("was_scanned", False),
        data.get("hits_found", 0),
        data.get("hosts_extracted", 0),
        data.get("icp_queried", False),
    ))
    return _ok(cursor.rowcount)


def upsert_template_icp_stats(cursor: Any, task_id: str, template_id: str,
                               data: dict) -> bool:
    """写入或更新模板 ICP 统计。"""
    if cursor is None:
        return False
    cursor.execute("""
        INSERT INTO template_icp_stats
            (icp_stats_id, task_id, template_id, ips_queried, ips_with_data,
             domains_found, domains_with_icp, icp_api_supplement)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (task_id, template_id) DO UPDATE SET
            ips_queried = EXCLUDED.ips_queried,
            ips_with_data = EXCLUDED.ips_with_data,
            domains_found = EXCLUDED.domains_found,
            domains_with_icp = EXCLUDED.domains_with_icp,
            icp_api_supplement = EXCLUDED.icp_api_supplement
    """, (
        str(uuid.uuid4()), task_id, template_id,
        data.get("ips_queried", 0),
        data.get("ips_with_data", 0),
        data.get("domains_found", 0),
        data.get("domains_with_icp", 0),
        data.get("icp_api_supplement", 0),
    ))
    return _ok(cursor.rowcount)
