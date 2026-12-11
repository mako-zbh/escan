"""Step 4: IP → ICP 备案查询（按模板名分段）（自 orchestrator.py 迁出）。

并行化（Phase 02）：跨模板有界线程池（SCAN_STEP4_WORKERS，默认 2，<=1 串行）。
- ip138 反查的模板内并行（ICP_THREADS）不变
- MIIT 全局 _miit_lock（账号配额）语义保留——跨模板并行仍被其串行化
- icp_results.txt 为多 worker 共享追加文件 → _icp_out_lock 保护
- checkpoint 标记并发安全（checkpoint._checkpoint_lock）
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from ... import config
from ...logging_config import get_logger
from ...utils.network import extract_host_port, is_ipv4
from ..errors import StopScanException, check_stop
from ..icp import query_ip as reverse_lookup_ip  # IP → 域名反查（仅 ip138）
from ..reporting import _log_scan_event, _update_task_step

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变

# icp_results.txt 是所有 worker 共享的追加文件，逐行追加必须持锁防交错
_icp_out_lock = threading.Lock()


def _process_one_template_icp(
    template_name: str, hosts: set[str], icp_out: Path,
    out_dir: Path, task_id: str | None, skip_existing: bool,
    id_map: dict[str, str] | None, stop_event: threading.Event | None,
) -> tuple[str, int, int, int]:
    """处理单个模板的 ICP 查询，返回 (template_name, len(ips), len(all_domains), ips_with_data)。

    线程安全：文件追加持 _icp_out_lock；DB 走池连接；日志经队列；
    checkpoint 标记持模块锁。
    """
    from ...database.connection import get_cursor
    from ...database.dao import insert_icp_results as db_insert_icp

    check_stop(stop_event)

    ips = [h for h in hosts if is_ipv4(h)]
    domains = [h for h in hosts if not is_ipv4(h)]

    # Step A: IP → 域名反查（仅 ip138，模板内并行）
    all_results: list[dict] = []
    ip_domains: set[str] = set()
    ip_results: dict[str, dict | Exception] = {}
    with ThreadPoolExecutor(max_workers=config.getint("ICP_THREADS", "2")) as pool:
        futures = {pool.submit(reverse_lookup_ip, ip): ip for ip in ips}
        for future in as_completed(futures):
            ip = futures[future]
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

            # 每 10 个 IP 或全部完成时输出进度日志（模板内局部进度；
            # 全局累计值由主线程在每个模板完成时输出）
            ip_done = len(ip_results)
            if ip_done % 10 == 0 or ip_done == len(ips):
                _log_scan_event(task_id, 4, "INFO",
                    f"ICP 进度: [{template_name}] ({ip_done}/{len(ips)} IP)")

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

    # MIIT 批查全空时回退逐主机路径（ip138 反查 → MIIT 单查 → 爱站兜底，
    # 自带节流）。背景：批查连续破解验证码易触发 MIIT 限流并静默返回空
    # （st 实测 14 域名 0 命中，同批 IP 走逐主机路径命中 3/4）；
    # 逐主机限速 + 有界（单模板 ≤20 IP）防再触限流。
    if ips and not any(e.get("results") for e in all_results):
        logger.warning(
            "  [%s] MIIT 批查 %d 个域名 0 命中（疑似限流），回退逐主机备案查询",
            template_name, len(all_domains),
        )
        _log_scan_event(task_id, 4, "WARNING",
                        f"[{template_name}] MIIT 批查无结果，回退逐主机备案查询")
        session = None
        try:
            from ..icp import _build_session
            from ..icp_enrich import _query_host_icp, _throttle, _wait_cooldown
            session = _build_session()
            for ip in ips[:20]:
                check_stop(stop_event)
                _throttle()
                _wait_cooldown()
                try:
                    host_entries = _query_host_icp(ip, session, stop_event=stop_event)
                except Exception as e:
                    logger.debug("  [%s] 逐主机备案查询失败 %s: %s", template_name, ip, e)
                    host_entries = []
                usable = [e for e in host_entries
                          if e.get("icp_number") or e.get("icp_api")]
                if usable:
                    all_results.append({
                        "ip": ip,
                        "results": [
                            {"domain": e.get("domain") or "",
                             "icp": e.get("icp_number"),
                             "icp_api": e.get("icp_api"),
                             "source": e.get("source", "aizhan")}
                            for e in usable
                        ],
                    })
                time.sleep(1.5)  # 逐主机间隔，防爱站/MIIT 限流
        except StopScanException:
            raise
        except Exception as e:
            logger.error("  [%s] 逐主机回退备案查询异常: %s", template_name, e)
        finally:
            if session is not None:
                session.close()

    output_line = miit_format(all_results, template_name)

    # 追加结果文件（多 worker 共享文件，持锁防行交错）
    with _icp_out_lock:
        with open(icp_out, "a", encoding="utf-8") as f:
            f.write(output_line + "\n")

    # 写入数据库（icp_results + icp_stats）
    ips_with_data = 0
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

    # 标记模板完成（供断点追踪；并行安全——checkpoint 模块锁）
    if skip_existing:
        from ..checkpoint import mark_step4_template_done
        mark_step4_template_done(out_dir, task_id, template_name)

    logger.info(
        "  [%s] ICP: %d 个 IP（反查）, %d 个域名（MIIT）",
        template_name, len(ips), len(all_domains),
    )
    return template_name, len(ips), len(all_domains), ips_with_data


def run_categorized_step4(out_dir: Path, task_id: str | None = None,
                          skip_existing: bool = False,
                          processed_templates: set | None = None,
                          stop_event: threading.Event | None = None,
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 4：从合并结果按模板名分组提取 host，分别 ICP 查询。

    输入优先 nuclei_results.jsonl（新格式，每行 {"template", "template_id",
    "raw"}）；旧输出目录（--step 4 恢复历史任务）回退 nuclei_results.txt。

    并行：SCAN_STEP4_WORKERS > 1 时跨模板有界并行（默认 2）。
    """
    jsonl_file = out_dir / "nuclei_results.jsonl"
    nuclei_file = jsonl_file if jsonl_file.is_file() else out_dir / "nuclei_results.txt"
    if not nuclei_file.is_file():
        logger.error("合并结果文件不存在（nuclei_results.jsonl / .txt）: %s", out_dir)
        return 0

    # 恢复模式：从已有 icp_results.txt 解析已处理的模板
    already_processed: set[str] = set(processed_templates) if processed_templates else set()
    icp_out = out_dir / "icp_results.txt"
    if skip_existing and not already_processed and icp_out.is_file():
        for line in icp_out.read_text(encoding="utf-8").splitlines():
            if line.startswith("模板: "):
                already_processed.add(line[4:].strip())

    # 按模板名分组提取 host。host 提取对两种格式统一：在行内找 http(s)
    # URL 前缀子串（nuclei JSON 行内同样含完整 URL，无需解析 JSON 结构）
    template_hosts: dict[str, set[str]] = {}

    def _collect_host(template_name: str, raw_line: str) -> None:
        for prefix in ("http://", "https://"):
            idx = raw_line.find(prefix)
            if idx != -1:
                r = extract_host_port(raw_line[idx:])
                if r:
                    _, hostname, _ = r
                    template_hosts.setdefault(template_name, set()).add(hostname)
                break

    is_jsonl = nuclei_file == jsonl_file
    for line in nuclei_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        if is_jsonl:
            # 新格式：每行 {"template", "template_id", "raw"}（step2 写入）
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            tpl_name = str(obj.get("template") or "")
            raw = str(obj.get("raw") or "")
            if tpl_name and raw:
                _collect_host(tpl_name, raw)
        else:
            # 旧格式: [template_name] [protocol] [severity] url
            if not line.startswith("["):
                continue
            end = line.find("]")
            if end == -1:
                continue
            _collect_host(line[1:end], line)

    if not template_hosts:
        logger.warning("合并结果中未提取到 host")
        return 0

    total_ips = 0
    found_total = 0  # 有 ICP 备案数据的 IP 数

    total_ips_all = sum(
        1 for h_list in template_hosts.values()
        for h in h_list if is_ipv4(h)
    )
    _log_scan_event(task_id, 4, "INFO",
        f"ICP 备案将查询 {total_ips_all} 个 IP（约 {total_ips_all * 5 // 60} 分钟），请耐心等待")

    # 过滤恢复模式已处理模板（串行过滤后再并行，worker 不感知恢复语义）
    pending: list[tuple[str, set[str]]] = [
        (name, hosts)
        for name, hosts in sorted(template_hosts.items())
        if not (skip_existing and name in already_processed)
    ]
    skipped_count = len(template_hosts) - len(pending)
    if skipped_count:
        for name, _ in sorted(template_hosts.items()):
            if skip_existing and name in already_processed:
                logger.info("  [%s] 跳过 (ICP 已处理)", name)

    workers = config.getint("SCAN_STEP4_WORKERS", "2")

    def _on_done(r: tuple, done: int) -> None:
        nonlocal total_ips, found_total
        name, n_ips, n_domains, ips_with_data = r
        total_ips += n_ips
        found_total += ips_with_data
        _log_scan_event(task_id, 4, "INFO",
            f"ICP 进度: [{done}/{len(pending)}] {name} 完成 "
            f"({n_ips} IP, {n_domains} 域名, 已备案 {found_total})")
        _update_task_step(task_id, 4, step4_icp=found_total)

    if workers <= 1:
        # 串行路径（workers<=1 逃生舱）
        done = 0
        for template_name, hosts in pending:
            check_stop(stop_event)
            try:
                tpl_res = _process_one_template_icp(
                    template_name, hosts, icp_out, out_dir, task_id,
                    skip_existing, id_map, stop_event,
                )
            except StopScanException:
                raise
            done += 1
            _on_done(tpl_res, done)
    else:
        with ThreadPoolExecutor(max_workers=workers,
                                thread_name_prefix="scan-step4") as pool:
            futures = {
                pool.submit(
                    _process_one_template_icp, name, hosts, icp_out,
                    out_dir, task_id, skip_existing, id_map, stop_event,
                ): name
                for name, hosts in pending
            }
            done = 0
            try:
                for fut in as_completed(futures):
                    tpl_res = fut.result()  # StopScanException / 意外异常在此冒泡
                    done += 1
                    _on_done(tpl_res, done)
            except StopScanException:
                pool.shutdown(wait=False, cancel_futures=True)
                raise

    logger.info("分类 Step 4 完成: %d 个模板, %d 个 IP → %s（并行度 %d）",
                 len(template_hosts), total_ips, icp_out, max(workers, 1))

    # 写入覆盖数据
    if task_id and template_hosts:
        from ...database.connection import get_cursor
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
