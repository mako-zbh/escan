#!/usr/bin/env python3
"""资产库分类回填脚本（幂等）。

1. 为存量 poc_templates 回填 category（自动分类，不覆盖已有人工值）
2. 为存量 icp_results 回填 icp_province（由 icp_number 首字符推导）
3. 刷新 asset_library 聚合表

用法:
    uv run python scripts/backfill_classifications.py            # 执行
    uv run python scripts/backfill_classifications.py --dry-run  # 预览
"""

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from escan.database.connection import get_cursor
from escan.database.dao import refresh_asset_library
from escan.utils.system_category import classify_template, province_from_icp


def main():
    parser = argparse.ArgumentParser(description="资产库分类回填与刷新")
    parser.add_argument("--dry-run", action="store_true", help="只统计不写入")
    args = parser.parse_args()

    with get_cursor() as cur:
        if cur is None:
            print("数据库不可用")
            sys.exit(1)

        # 1) 模板 category
        cur.execute(
            "SELECT template_id, tags, name, category FROM poc_templates WHERE category IS NULL"
        )
        tpl_rows = cur.fetchall()
        updates = [
            (classify_template(tags, name), tid)
            for tid, tags, name, _cat in tpl_rows
        ]
        print(f"待回填模板 category: {len(updates)} 条")
        if updates and not args.dry_run:
            cur.executemany(
                "UPDATE poc_templates SET category = %s WHERE template_id = %s",
                updates,
            )

        # 2) icp_province
        cur.execute(
            "SELECT icp_result_id, icp_number FROM icp_results "
            "WHERE icp_number IS NOT NULL AND icp_province IS NULL"
        )
        icp_rows = cur.fetchall()
        icp_updates = [
            (p, iid)
            for iid, num in icp_rows
            if (p := province_from_icp(num)) is not None
        ]
        print(f"待回填 icp_province: {len(icp_updates)} 条（可识别 {len(icp_updates)}/{len(icp_rows)}）")
        if icp_updates and not args.dry_run:
            cur.executemany(
                "UPDATE icp_results SET icp_province = %s WHERE icp_result_id = %s",
                icp_updates,
            )

        # 3) 刷新资产库
        if args.dry_run:
            cur.execute("SELECT COUNT(*) FROM discovered_assets WHERE host IS NOT NULL")
            print(f"dry-run 跳过刷新（现有资产行 {cur.fetchone()[0]}）")
        else:
            count = refresh_asset_library(cur)
            print(f"asset_library 刷新完成: {count} 条")

    print("完成" if not args.dry_run else "dry-run 完成，未写入")


if __name__ == "__main__":
    main()
