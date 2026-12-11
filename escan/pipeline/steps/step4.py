"""Step 4: IP → ICP 备案查询（按模板名分段）（自 orchestrator.py 迁出）。"""

from __future__ import annotations

import threading
from pathlib import Path

from ... import config
from ...logging_config import get_logger
from ...utils.network import extract_host_port, is_ipv4
from ..errors import check_stop
from ..icp import query_ip as reverse_lookup_ip  # IP → 域名反查（仅 ip138）
from ..reporting import _log_scan_event, _update_task_step

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


def run_categorized_step4(out_dir: Path, task_id: str | None = None,
                          skip_existing: bool = False,
                          processed_templates: set | None = None,
                          stop_event: threading.Event | None = None,
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 4：从 nuclei_results.txt 按模板名分组提取 host，分别 ICP 查询。"""
    from ...database.connection import get_cursor
    from ...database.dao import insert_icp_results as db_insert_icp

    nuclei_file = out_dir / "nuclei_results.txt"
    if not nuclei_file.is_file():
        logger.error("nuclei_results.txt 不存在: %s", nuclei_file)
        return 0

    # 恢复模式：从已有 icp_results.txt 解析已处理的模板
    already_processed: set[str] = set(processed_templates) if processed_templates else set()
    icp_out = out_dir / "icp_results.txt"
    if skip_existing and not already_processed and icp_out.is_file():
        for line in icp_out.read_text(encoding="utf-8").splitlines():
            if line.startswith("模板: "):
                already_processed.add(line[4:].strip())

    # 从 nuclei_results.txt 按模板名分组提取 host
    # 格式: [template_name] [protocol] [severity] url
    template_hosts: dict[str, set[str]] = {}
    for line in nuclei_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or not line.startswith("["):
            continue
        end = line.find("]")
        if end == -1:
            continue
        template_name = line[1:end]

        for prefix in ("http://", "https://"):
            idx = line.find(prefix)
            if idx != -1:
                url_part = line[idx:]
                r = extract_host_port(url_part)
                if r:
                    _, hostname, _ = r
                    template_hosts.setdefault(template_name, set()).add(hostname)
                break

    if not template_hosts:
        logger.warning("nuclei_results.txt 中未提取到 host")
        return 0

    total_ips = 0
    found_total = 0  # 有 ICP 备案数据的 IP 数
    new_entries: list[str] = []

    total_templates = len(template_hosts)
    total_ips_all = sum(
        1 for h_list in template_hosts.values()
        for h in h_list if is_ipv4(h)
    )
    _log_scan_event(task_id, 4, "INFO",
        f"ICP 备案将查询 {total_ips_all} 个 IP（约 {total_ips_all * 5 // 60} 分钟），请耐心等待")
    processed_count = 0
    for template_name in sorted(template_hosts):
        check_stop(stop_event)

        # 恢复模式：跳过已处理的模板
        if skip_existing and template_name in already_processed:
            logger.info("  [%s] 跳过 (ICP 已处理)", template_name)
            continue

        hosts = template_hosts[template_name]
        ips = [h for h in hosts if is_ipv4(h)]
        domains = [h for h in hosts if not is_ipv4(h)]
        processed_count += 1

        # Step A: IP → 域名反查（仅 ip138，并行）
        from concurrent.futures import ThreadPoolExecutor, as_completed
        all_results: list[dict] = []
        ip_domains: set[str] = set()
        ip_results: dict[str, dict | Exception] = {}
        with ThreadPoolExecutor(max_workers=config.getint("ICP_THREADS", "2")) as pool:
            futures = {pool.submit(reverse_lookup_ip, ip): ip for ip in ips}
            for future in as_completed(futures):
                ip = futures[future]
                total_ips += 1
                try:
                    res = future.result()
                    ip_results[ip] = res
                    for entry in res.get("results", []):
                        d = entry.get("domain")
                        if d:
                            ip_domains.add(d)
                except Exception as e:
                    logger.warning("  [%s] IP 反查失败: %s → %s", template_name, ip, e)
                    ip_results[ip] = e

                # 每 10 个 IP 或全部完成时输出进度日志
                ip_done = sum(1 for v in ip_results.values()) if ip_results else 0
                if ip_done % 10 == 0 or ip_done == len(ips):
                    _log_scan_event(task_id, 4, "INFO",
                        f"ICP 进度: [{processed_count}/{total_templates}] {template_name} "
                        f"({ip_done}/{len(ips)} IP, 累计 {total_ips} 个, 已备案 {found_total})")
                    _update_task_step(task_id, 4, step4_icp=found_total)

        # 按原始 IP 顺序整理结果
        for ip in ips:
            entry = ip_results.get(ip)
            if isinstance(entry, Exception):
                all_results.append({"ip": ip, "results": [], "error": str(entry)})
            elif entry is not None:
                all_results.append(entry)

        # Step B: 域名 → MIIT ICP 备案（反查得到的域名 + nuclei 直接提取的域名）
        # lazy import：测试经 escan.pipeline.miit_icp.query_icp_batch 打桩
        from ..miit_icp import format_output as miit_format
        from ..miit_icp import query_icp_batch as miit_query_batch

        all_domains = list(ip_domains | set(domains))
        if all_domains:
            try:
                miit_results = miit_query_batch(all_domains)
                for miit_entry in miit_results:
                    if miit_entry.get("results"):
                        all_results.append(miit_entry)
            except Exception as e:
                logger.error("  [%s] MIIT ICP 查询失败: %s", template_name, e)

        output_line = miit_format(all_results, template_name)
        new_entries.append(output_line + "\n")

        with open(icp_out, "a", encoding="utf-8") as f:
            f.write(output_line + "\n")

        # 写入数据库（icp_results + icp_stats）
        if task_id and all_results:
            with get_cursor() as cur:
                if cur is not None:
                    # 构建 IP/域名 → asset_id 映射（覆盖爱站/ip138 的 IP 和 MIIT 的域名）
                    asset_map: dict[str, str] = {}
                    hosts_for_map = [
                        e["ip"] for e in all_results
                        if e.get("ip")
                    ]
                    if hosts_for_map:
                        cur.execute("""
                            SELECT DISTINCT ON (host) host, asset_id
                            FROM discovered_assets
                            WHERE task_id = %s AND host = ANY(%s)
                        """, (task_id, hosts_for_map))
                        asset_map = {row[0]: row[1] for row in cur.fetchall()}

                    real_id = (id_map or {}).get(template_name, template_name)
                    db_insert_icp(cur, task_id, all_results, real_id, asset_map)

                    # 计算 ICP 统计指标
                    ips_with_data = 0
                    domains_found = 0
                    domains_with_icp = 0

                    for item in all_results:
                        if item.get("error") or not item.get("results"):
                            continue
                        has_data = False
                        for entry in item["results"]:
                            domains_found += 1
                            if entry.get("icp"):
                                domains_with_icp += 1
                                has_data = True
                        if has_data:
                            ips_with_data += 1

                    found_total += ips_with_data

                    from ...database.dao import upsert_poc_template as _upsert_tpl
                    from ...database.dao import upsert_template_icp_stats
                    _upsert_tpl(cur, {"id": real_id, "name": real_id})
                    upsert_template_icp_stats(cur, task_id, real_id, {
                        "ips_queried": len(ips),
                        "ips_with_data": ips_with_data,
                        "domains_found": domains_found,
                        "domains_with_icp": domains_with_icp,
                        "icp_api_supplement": 0,
                    })

        # 标记模板完成（供断点追踪）
        if skip_existing:
            from ..checkpoint import mark_step4_template_done
            mark_step4_template_done(out_dir, task_id, template_name)

        logger.info(
            "  [%s] ICP: %d 个 IP（反查）, %d 个域名（MIIT）",
            template_name, len(ips), len(all_domains),
        )

    logger.info("分类 Step 4 完成: %d 个模板, %d 个 IP → %s",
                 len(template_hosts), total_ips, icp_out)

    # 写入覆盖数据
    if task_id and template_hosts:
        from ...database.dao import upsert_poc_template as _upsert_tpl
        from ...database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name in template_hosts:
                    if not skip_existing or name not in already_processed:
                        _upsert_tpl(cur, {"id": name, "name": name})
                        upsert_template_coverage(cur, task_id, name, {
                            "icp_queried": True,
                        })

    return found_total
