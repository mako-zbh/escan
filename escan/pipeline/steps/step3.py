"""Step 3: 漏洞结果 → 按模板提取 IP/域名（自 orchestrator.py 迁出）。"""

from __future__ import annotations

from pathlib import Path

from ...logging_config import get_logger
from ...utils.network import extract_host_port, is_ipv4

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


def run_categorized_step3(out_dir: Path, task_id: str | None = None,
                          skip_existing: bool = False,
                          id_map: dict[str, str] | None = None) -> int:
    """分类 Step 3：从每个模板的 nuclei 结果提取 host，保留模板标签（即时写入）。"""
    from ...database.connection import get_cursor
    from ...database.dao import insert_host_results as db_insert_hosts

    cat_dir = out_dir / "categorized"
    if not cat_dir.is_dir():
        logger.error("分类目录不存在: %s", cat_dir)
        return 0

    all_hosts: set[str] = set()
    template_hosts: dict[str, list[str]] = {}

    for result_file in sorted(cat_dir.iterdir()):
        if not result_file.name.endswith("_results.txt"):
            continue
        template_name = result_file.name[:-len("_results.txt")]
        target_file = cat_dir / f"{template_name}_targets.txt"

        # 恢复模式：跳过已有 targets 文件
        if skip_existing and target_file.is_file():
            hosts = set(
                h for h in target_file.read_text(encoding="utf-8").splitlines()
                if h.strip()
            )
            template_hosts[template_name] = sorted(hosts)
            all_hosts.update(hosts)
            logger.info("  [%s] 跳过 (targets 文件已存在) → %d 个 host", template_name, len(hosts))
            continue

        hosts = set()
        for line in result_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            for prefix in ("http://", "https://"):
                idx = line.find(prefix)
                if idx != -1:
                    line = line[idx:]
                    break
            r = extract_host_port(line)
            if r:
                _, hostname, _ = r
                hosts.add(hostname)

        template_hosts[template_name] = sorted(hosts)
        all_hosts.update(hosts)
        logger.info("  [%s] 提取 %d 个 host", template_name, len(hosts))

        # 即时写入 targets 文件（崩溃安全）
        if hosts:
            target_file.write_text("\n".join(sorted(hosts)) + "\n", encoding="utf-8")

        # 实时写入数据库
        if task_id and hosts:
            with get_cursor() as cur:
                if cur is not None:
                    real_id = (id_map or {}).get(template_name, template_name)
                    db_insert_hosts(cur, task_id, template_name, list(hosts),
                                    template_id=real_id)

    # 汇总 targets.txt（兼容）
    targets_out = out_dir / "targets.txt"
    targets_out.write_text(
        "\n".join(sorted(all_hosts)) + "\n", encoding="utf-8"
    )

    ip_count = sum(1 for h in all_hosts if is_ipv4(h))
    domain_count = len(all_hosts) - ip_count
    logger.info(
        "分类 Step 3 完成: %d 个模板, %d 个 host（IP: %d, 域名: %d）",
        len(template_hosts), len(all_hosts), ip_count, domain_count,
    )

    # 写入覆盖数据
    if task_id and template_hosts:
        from ...database.dao import upsert_poc_template as _upsert_tpl
        from ...database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name in template_hosts:
                    real_id = (id_map or {}).get(name, name)
                    _upsert_tpl(cur, {"id": real_id, "name": real_id})
                    upsert_template_coverage(cur, task_id, real_id, {
                        "hosts_extracted": len(template_hosts[name]),
                    })

    return len(all_hosts)
