"""模板库存量去重脚本 — 按 (method, path) 指纹合并孪生模板。

用法:
    uv run python scripts/dedup_templates.py                # dry-run（默认，只出报告）
    uv run python scripts/dedup_templates.py --apply        # 执行合并
    uv run python scripts/dedup_templates.py --report x.md  # 报告写文件

安全设计（2026-12-12 诊断：990 模板 110 组指纹重复 / 182 冗余）:
- 一行不丢: scan_results 先删与 canonical 完全冲突的行（同任务同 URL，唯一索引
  会挡 UPDATE），其余行 template_id 改指 canonical——多出的命中（如孪生独有的
  第 92 个 URL）保留。
- CVE 判定与登记闸门同规则: 组内 CVE 集合不相交 → 疑似不同漏洞，只报告不动
  （如 GET:/ 泛路径组、同端点不同漏洞）；无 CVE / CVE 有交集 → 可自动合并。
- YAML 文件只隔离不删除: 移入 nuclei-poc-duplicates/（在 POC_DIR 之外，
  不会被同步重新登记），随时可人工恢复。
- canonical 选择: id/name 含 CVE 优先 → 登记最早 → id 字典序。
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan import config  # noqa: E402
from escan.pipeline.template_sync import (  # noqa: E402
    _parse_template_meta,
    is_generic_fingerprint,
)


def _has_cve(tid_or_name: str) -> bool:
    return bool(re.search(r"CVE-\d{4}-\d{4,}", tid_or_name))


def main() -> int:
    ap = argparse.ArgumentParser(description="模板存量去重（指纹分组合并）")
    ap.add_argument("--poc-dir", default=str(config.POC_DIR))
    ap.add_argument("--apply", action="store_true", help="执行合并（默认 dry-run）")
    ap.add_argument("--report", default="", help="报告输出文件路径（Markdown）")
    ap.add_argument("--dir-out", default="", help="隔离目录（默认 poc_dir 同级 nuclei-poc-duplicates）")
    args = ap.parse_args()

    root = Path(args.poc_dir)
    if not root.is_dir():
        print(f"[✗] 模板目录不存在: {root}")
        return 1
    quarantine = Path(args.dir_out) if args.dir_out else root.parent / "nuclei-poc-duplicates"

    # ---- 1. 指纹分组（解析 YAML，跳过泛路径指纹）----
    metas = []
    for f in sorted(root.rglob("*")):
        if f.suffix.lower() not in (".yaml", ".yml"):
            continue
        meta = _parse_template_meta(f)
        if meta and meta["fingerprints"]:
            metas.append(meta)

    fp_groups: dict[str, list[dict]] = defaultdict(list)
    for m in metas:
        for fp in m["fingerprints"]:
            if not is_generic_fingerprint(fp):
                fp_groups[fp].append(m)
    # 同一模板可能挂多个指纹（多请求模板），组内去重
    groups = {fp: {m["id"]: m for m in ms} for fp, ms in fp_groups.items()}
    groups = {fp: list(ms.values()) for fp, ms in groups.items() if len(ms) > 1}

    if not groups:
        print("[✓] 无同指纹模板组，无需清理")
        return 0

    # ---- 2. DB 元数据（created_at 用于 canonical 择优）----
    from escan.database.connection import get_cursor

    with get_cursor() as cur:
        db_unavailable = cur is None
        created_at = {}
        if cur is not None:
            cur.execute("SELECT template_id, created_at FROM poc_templates")
            created_at = {r[0]: r[1] for r in cur.fetchall()}

    # ---- 3. 分组判定：可自动合并 vs 人工确认 ----
    actions: list[dict] = []   # {fp, keep, losers, reason}
    manual: list[dict] = []    # CVE 不相交等，只报告

    for fp, members in sorted(groups.items(), key=lambda kv: -len(kv[1])):
        cve_sets = {m["id"]: frozenset(m.get("cve_list") or []) for m in members}
        keep = sorted(
            members,
            key=lambda m: (
                not (_has_cve(m["id"]) or _has_cve(m["name"])),
                str(created_at.get(m["id"]) or "9999"),  # 越早越 canonical
                m["id"],
            ),
        )[0]
        keep_cves = cve_sets[keep["id"]]
        losers, unmergeable = [], []
        for m in members:
            if m["id"] == keep["id"]:
                continue
            c = cve_sets[m["id"]]
            same_vuln = (not c and not keep_cves) or bool(c and keep_cves and c & keep_cves)
            (losers if same_vuln else unmergeable).append(m["id"])
        if losers:
            actions.append({"fp": fp, "keep": keep["id"], "losers": losers})
        if unmergeable:
            manual.append({
                "fp": fp, "keep": keep["id"], "unmergeable": unmergeable,
                "reason": "CVE 集合与保留模板不相交，疑似不同漏洞",
            })

    # ---- 4. 报告 ----
    lines = ["# 模板去重报告", ""]
    n_losers = sum(len(a["losers"]) for a in actions)
    lines += [f"- 指纹重复组: {len(groups)}", f"- 可自动合并冗余模板: {n_losers}",
              f"- 需人工确认: {len(manual)} 组", f"- 模式: {'APPLY' if args.apply else 'DRY-RUN'}", ""]
    for a in actions:
        lines.append(f"## `{a['keep']}` (保留)")
        for lid in a["losers"]:
            lines.append(f"- 合并 `{lid}`")
        lines.append("")
    for m in manual:
        lines.append(f"## ⚠ 人工确认 `{m['fp']}`")
        lines.append(f"- 保留 `{m['keep']}`；{m['reason']}: {', '.join(m['unmergeable'])}")
        lines.append("")
    report = "\n".join(lines)
    print(report)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
        print(f"[✓] 报告已写入 {args.report}")

    if not args.apply:
        print(f"[dry-run] 共 {n_losers} 个冗余模板待合并；加 --apply 执行")
        return 0
    if db_unavailable:
        print("[✗] 数据库不可用，无法执行")
        return 1

    # ---- 5. 执行：删冲突行 → 改指 → 删模板行 → 隔离文件 ----
    moved = skipped_files = 0
    with get_cursor() as cur:
        assert cur is not None
        for a in actions:
            for lid in a["losers"]:
                # 5a. 与 canonical 完全冲突的行（唯一索引挡路）先删——同任务同 URL 的纯重复
                cur.execute("""
                    DELETE FROM scan_results a USING scan_results b
                    WHERE a.template_id = %s AND b.template_id = %s
                      AND a.task_id = b.task_id AND a.matched_url = b.matched_url
                """, (lid, a["keep"]))
                # 5b. 其余行改指 canonical（孪生独有命中保留，一行不丢）
                cur.execute(
                    "UPDATE scan_results SET template_id = %s WHERE template_id = %s",
                    (a["keep"], lid),
                )
                # 5c. 删模板行（dedup_index/coverage/icp_stats 级联；资产库不受影响）
                cur.execute("DELETE FROM poc_templates WHERE template_id = %s", (lid,))
                # 5d. YAML 文件隔离（不删除）。nuclei-poc 常为卷挂载点，与容器
                # /app 可能跨设备——rename 会 EXDEV，必须 shutil.move（复制+删）
                meta = next((m for m in metas if m["id"] == lid), None)
                if meta:
                    src = Path(meta["file"])
                    if src.is_file():
                        try:
                            import shutil

                            quarantine.mkdir(parents=True, exist_ok=True)
                            shutil.move(str(src), str(quarantine / src.name))
                            moved += 1
                        except OSError as err:
                            skipped_files += 1
                            print(f"  [!] 隔离文件失败 {src}: {err}")
                    else:
                        skipped_files += 1
                print(f"  合并 {lid} → {a['keep']}")
    print(f"[✓] 完成: 合并 {sum(len(a['losers']) for a in actions)} 个模板，"
          f"隔离 {moved} 个 YAML 文件 → {quarantine}"
          + (f"（{skipped_files} 个文件不在磁盘，仅清 DB）" if skipped_files else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
