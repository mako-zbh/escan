"""ICP 备案结果（icp_results）数据访问。"""

import json
import uuid
from typing import Any


def insert_icp_results(cursor: Any, task_id: str, icp_list: list[dict],
                        template_id: str | None = None,
                        ip_asset_map: dict[str, str] | None = None) -> int:
    """批量插入 ICP 备案结果。只写入有备案数据（icp_api 或 icp_number）的记录。

    template_id: 关联的 POC 模板 ID
    ip_asset_map: IP → asset_id 映射，用于关联到 discovered_assets
    """
    if cursor is None or not icp_list:
        return 0
    from psycopg2.extras import execute_values

    from ...utils.system_category import province_from_icp

    asset_map = ip_asset_map or {}
    rows = []
    for entry in icp_list:
        ip = entry.get("ip", "")
        asset_id = asset_map.get(ip)
        for r in entry.get("results", []):
            icp_number = r.get("icp")
            icp_api = r.get("icp_api")
            if not icp_number and not icp_api:
                continue
            rows.append((
                str(uuid.uuid4()), task_id, ip,
                r.get("domain"), icp_number, r.get("source", "aizhan"),
                json.dumps(icp_api) if icp_api else None,
                template_id,
                asset_id,
                province_from_icp(icp_number),
            ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO icp_results
            (icp_result_id, task_id, ip_address, domain, icp_number, source, icp_api,
             template_id, asset_id, icp_province)
        VALUES %s
        ON CONFLICT (task_id, ip_address, domain) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


def insert_icp_enrich_results(cursor: Any, task_id: str, entries: list[dict]) -> int:
    """ICP 补全结果入库（同 run 内同 (ip, domain) 覆盖更新）。

    entries: [{"ip": str|None, "domain": str|None, "icp_number": str|None,
               "icp_api": dict|None, "source": str}]
    至少 icp_number 或 icp_api 之一非空才写入；icp_province 自动推导。
    """
    if cursor is None or not entries:
        return 0
    from psycopg2.extras import execute_values

    from ...utils.system_category import province_from_icp

    rows = []
    for e in entries:
        icp_number = e.get("icp_number") or None
        icp_api = e.get("icp_api") or None
        if not icp_number and not icp_api:
            continue
        rows.append((
            str(uuid.uuid4()), task_id,
            e.get("ip") or None,
            e.get("domain") or "",
            icp_number,
            e.get("source", "aizhan"),
            json.dumps(icp_api) if icp_api else None,
            province_from_icp(icp_number),
        ))

    if not rows:
        return 0

    execute_values(cursor, """
        INSERT INTO icp_results
            (icp_result_id, task_id, ip_address, domain, icp_number, source, icp_api, icp_province)
        VALUES %s
        ON CONFLICT (task_id, ip_address, domain) DO UPDATE SET
            icp_number = EXCLUDED.icp_number,
            icp_api = EXCLUDED.icp_api,
            icp_province = EXCLUDED.icp_province,
            queried_at = NOW()
    """, rows, page_size=200)
    return cursor.rowcount
