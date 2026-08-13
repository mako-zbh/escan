#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""FOFA 查询库清洗脚本 — 修复 fofa_queries.yaml 中的脏数据。

三类问题：
  1. HTML 标签污染（<font>/<span> 等富文本）  → 剥离标签，保留内文本
  2. 内嵌转义引号（\"）破坏 FOFA 语法          → 转为单引号 ' 嵌套
  3. product="不存在的产品名"                    → 不自动改，列清单人工处理

用法:
    uv run python scripts/clean_fofa_store.py             # dry-run，只展示改动
    uv run python scripts/clean_fofa_store.py --apply     # 实际写入
    uv run python scripts/clean_fofa_store.py --backup    # dry-run + 备份原文件到 .bak
    uv run python scripts/clean_fofa_store.py --apply --backup
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

# 让脚本能脱离 escan 包独立运行：直接定位 nuclei-poc/fofa_queries.yaml
_ROOT = Path(__file__).resolve().parent.parent
_STORE = _ROOT / "nuclei-poc" / "fofa_queries.yaml"

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html_tags(q: str) -> tuple[str, bool]:
    """剥离 HTML 标签（<font>/<span> 等），返回 (清洗后, 是否改动)。"""
    cleaned = _HTML_TAG_RE.sub("", q).strip()
    return cleaned, cleaned != q


def _fix_escaped_quotes(q: str) -> tuple[str, bool]:
    """将 FOFA 字段值内的转义引号 \" 转为单引号 '。

    FOFA 不支持反斜杠转义，body="...\\"xxx" 会让引号提前闭合。
    改用单引号嵌套：body="...'xxx'" 是 FOFA 合法语法。

    注意：只处理字段值内的 \"，不动字段操作符外层结构。
    """
    if '\\"' not in q and "\\'" not in q:
        return q, False
    cleaned = q.replace('\\"', "'").replace("\\'", "'")
    return cleaned, cleaned != q


def _detect_bad_product(q: str) -> str | None:
    """检测 product="..." 查询，返回原因或 None。

    FOFA 的 product 字段对产品名有严格字典约束，很多模板填的值 FOFA 不认
    （报 820104 product 不存在）。product 值含空格几乎必然不存在；
    其余 product= 是否存在需实际查询才能确定，故全部列出供人工审核。
    """
    m = re.search(r'product\s*=\s*"([^"]*)"', q, re.IGNORECASE)
    if not m:
        return None
    val = m.group(1)
    if " " in val:
        return f'product="{val}" 含空格，FOFA 几乎必然不存在（建议改 app= 或 body=）'
    return f'product="{val}" —— 请核实 FOFA 是否存在该产品（近期报 820104 的多为 product 不存在）'


def clean_query(q: str) -> tuple[str, list[str]]:
    """对单条查询执行可机械修复的清洗，返回 (清洗后, 应用的修复列表)。"""
    fixes: list[str] = []
    current = q

    # 1. HTML 标签
    cleaned, changed = _strip_html_tags(current)
    if changed:
        fixes.append("剥离 HTML 标签")
        current = cleaned

    # 2. 转义引号
    cleaned, changed = _fix_escaped_quotes(current)
    if changed:
        fixes.append("转义引号 \\\" → 单引号 '")
        current = cleaned

    return current.strip(), fixes


def main() -> int:
    parser = argparse.ArgumentParser(description="清洗 FOFA 查询库脏数据")
    parser.add_argument("--apply", action="store_true", help="实际写入（默认 dry-run）")
    parser.add_argument("--backup", action="store_true", help="写入前备份原文件到 .bak")
    args = parser.parse_args()

    if not _STORE.is_file():
        print(f"错误: FOFA store 不存在: {_STORE}", file=sys.stderr)
        return 1

    # 延迟 import yaml（脚本顶层不强制依赖）
    import yaml

    with open(_STORE, encoding="utf-8") as f:
        entries = yaml.safe_load(f)

    if not isinstance(entries, list):
        print(f"错误: store 格式异常（期望 list，得到 {type(entries).__name__}）", file=sys.stderr)
        return 1

    total = len(entries)
    fixed_count = 0
    product_issues: list[tuple[str, str, str]] = []  # (tid, query, reason)

    print(f"FOFA store: {_STORE}")
    print(f"总条目数: {total}")
    print(f"模式: {'写入' if args.apply else 'DRY-RUN（不写入）'}")
    print("=" * 70)

    for entry in entries:
        tid = entry.get("template_id", "?")
        q = entry.get("fofa", "") or ""
        if not q:
            continue

        cleaned, fixes = clean_query(q)
        product_reason = _detect_bad_product(q)

        if product_reason:
            product_issues.append((tid, q, product_reason))

        if cleaned != q:
            fixed_count += 1
            print(f"\n[{tid}] 修复: {' / '.join(fixes)}")
            print(f"  原: {q}")
            print(f"  新: {cleaned}")
            if args.apply:
                entry["fofa"] = cleaned

    print("\n" + "=" * 70)
    print(f"机械修复: {fixed_count} 条（HTML 标签 + 转义引号）")

    if product_issues:
        print(f"\n⚠ product= 不存在（需人工处理，未自动修改）: {len(product_issues)} 条")
        for tid, q, reason in product_issues:
            print(f"  [{tid}] {reason}")
            print(f"    当前: {q}")

    if not args.apply:
        print(f"\n这是 DRY-RUN。确认无误后加 --apply 实际写入。")
        if product_issues:
            print("（product= 问题需手动修改 fofa_queries.yaml 后再跑 --apply）")
        return 0

    # 写入
    if args.backup:
        bak = _STORE.with_suffix(_STORE.suffix + ".bak")
        shutil.copy2(_STORE, bak)
        print(f"\n已备份原文件 → {bak}")

    header = (
        "# FOFA 查询语法库 — 按创建时间排列\n"
        "# template_id: 对应 YAML 模板的 id\n"
        "# fingerprint: 系统指纹（info.tags）\n"
        "# fofa: FOFA 查询语法\n"
        "# created_at: 创建时间\n"
        "\n"
    )
    entries_sorted = sorted(entries, key=lambda e: e.get("created_at", ""))
    yaml_str = yaml.dump(entries_sorted, allow_unicode=True, sort_keys=False, default_flow_style=False)
    _STORE.write_text(header + yaml_str, encoding="utf-8")
    print(f"\n✓ 已写入 {_STORE}（修复 {fixed_count} 条）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
