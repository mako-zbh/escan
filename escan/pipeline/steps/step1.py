"""Step 1: YAML tags → FOFA/Hunter 查询 → 按模板名分类资产（自 orchestrator.py 迁出）。"""

from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from ...logging_config import get_logger
from ...utils.network import extract_tags_from_yaml, extract_yaml_id
from ..engines import build_region_clause, resolve_query_fn
from ..errors import check_stop
from ..reporting import _log_scan_event
from .common import _asset_record, _match_template_by_filter

logger = get_logger("pipeline.orchestrator")  # 沿用原 logger 名，日志归因不变


def _collect_categorized_assets(
    yaml_files: list[str], out_dir: Path, engine: str = "fofa",
    task_id: str | None = None, skip_existing: bool = False,
    region: str = "",
    stop_event: threading.Event | None = None,
    size: int = 100,
    filter_str: str = "",
) -> dict[str, list[str]]:
    """Step 1 核心：逐模板查询 FOFA，资产按模板名分类保存（即时写入）。

    region: 可选地域筛选，如 "CN" → country="CN"，"北京" → region="北京"

    Returns:
        {template_name: [asset_urls]}
    """
    from ...database.connection import get_cursor
    from ...database.dao import insert_discovered_assets as db_insert_assets
    from ...database.dao import upsert_poc_template

    query_fn = resolve_query_fn(engine)
    cat_dir = out_dir / "categorized"
    cat_dir.mkdir(parents=True, exist_ok=True)

    categorized: dict[str, list[str]] = {}
    template_id_map: dict[str, str] = {}  # filename → real YAML id

    filter_kw = [k.strip() for k in filter_str.split(",") if k.strip()] if filter_str else []

    for filepath in yaml_files:
        filename = os.path.splitext(os.path.basename(filepath))[0]

        # --filter 筛选：不匹配的模板直接跳过
        if filter_kw and not _match_template_by_filter(filepath, filter_kw):
            logger.debug("  [%s] 跳过 (不匹配 filter: %s)", filename, filter_str)
            continue

        # 取 YAML 真实 id，回退至文件名
        real_id = extract_yaml_id(filepath) or filename
        template_id_map[filename] = real_id

        asset_file = cat_dir / f"{filename}_assets.txt"

        # 恢复模式：跳过已有资产文件
        if skip_existing and asset_file.is_file():
            assets = [
                ln for ln in asset_file.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            categorized[filename] = assets
            logger.info("  [%s] 跳过 (资产文件已存在) → %d 条", filename, len(assets))
            continue

        tags = extract_tags_from_yaml(filepath)
        if not tags:
            logger.warning("  %s → 无 tags，跳过", filename)
            continue

        # 追加地域过滤
        region_clause = build_region_clause(region)
        if region_clause:
            tags = f"{tags} && {region_clause}"

        check_stop(stop_event)

        try:
            assets = query_fn([tags], label=filename, size=size)
            # assets 已按去重键去重（FofaAsset 列表），转为 URL 字符串用于文件输出
            categorized[filename] = assets
            count = len(assets)
            logger.info(
                "  [%s] %s → %d 条资产", filename, tags[:60], count
            )
            _log_scan_event(task_id, 1, "INFO",
                            f"[{filename}] 查询 {tags[:50]} → {count} 条资产")
        except Exception as e:
            logger.error(
                "  [%s] 查询失败 | 模板: %s | 查询: %s | 错误: %s: %s",
                filename, filename, tags[:100], type(e).__name__, e,
            )
            categorized[filename] = []
            _log_scan_event(task_id, 1, "ERROR",
                            f"[{filename}] 查询失败: {e}")

        # 即时写入资产文件（崩溃安全）
        if categorized[filename]:
            asset_urls = [a.url if hasattr(a, "url") else a for a in categorized[filename]]
            asset_file.write_text(
                "\n".join(asset_urls) + "\n", encoding="utf-8"
            )

        # 写入数据库
        if task_id and categorized[filename]:
            with get_cursor() as cur:
                if cur is not None:
                    from ...database.dao import get_existing_asset_keys

                    # 确保模板记录存在（满足 FK 约束）
                    upsert_poc_template(cur, {
                        "id": real_id,
                        "name": filename,
                        "severity": None,
                    })

                    records = [
                        _asset_record(a, engine, tags)
                        for a in categorized[filename]
                    ]

                    # 跨任务去重：查询已有资产并过滤
                    hosts = list({r["host"] for r in records if r.get("host")})
                    existing_keys = get_existing_asset_keys(cur, hosts)
                    if existing_keys:
                        before = len(records)
                        records = [r for r in records if r.get("_dedup_key") not in existing_keys]
                        skipped = before - len(records)
                        if skipped:
                            logger.info(
                                "  [%s] 跨任务去重: 跳过 %d 条已有资产",
                                filename, skipped,
                            )

                    if records:
                        try:
                            db_insert_assets(cur, task_id, real_id, records, engine)
                        except Exception as e:
                            logger.error(
                                "  [%s] 入库失败 | 模板: %s | 记录数: %d | 错误: %s: %s",
                                filename, filename, len(records), type(e).__name__, e,
                            )

    # 汇总 JSON 方便程序读取
    _categorized_urls = {
        k: [a.url if hasattr(a, "url") else a for a in v]
        for k, v in categorized.items()
    }
    (cat_dir / "categorized_assets.json").write_text(
        json.dumps(_categorized_urls, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # 写入扫描覆盖数据（先确保模板记录存在，满足 FK 约束）
    if task_id:
        from ...database.dao import upsert_poc_template as _upsert_tpl
        from ...database.dao import upsert_template_coverage
        with get_cursor() as cur:
            if cur is not None:
                for name, assets in categorized.items():
                    real_id = template_id_map.get(name, name)
                    _upsert_tpl(cur, {"id": real_id, "name": name})
                    upsert_template_coverage(cur, task_id, real_id, {
                        "has_assets": bool(assets),
                        "asset_count": len(assets),
                    })

    total = sum(len(v) for v in categorized.values())
    logger.info(
        "分类资产收集完成: %d 个模板, %d 条资产 → %s",
        len(categorized), total, cat_dir,
    )
    return categorized


def build_id_map(poc_path: str) -> dict[str, str]:
    """filename(stem) → 模板真实 YAML id（无 id 回退文件名）。

    解决模板 ID 双轨制：poc_templates/scan_results/host_results/icp_results
    全部以真实 id 记账，输出目录内的临时文件仍用文件名。
    """
    id_map: dict[str, str] = {}
    poc_abs = os.path.abspath(poc_path)
    try:
        if os.path.isfile(poc_abs):
            files = [poc_abs]
        else:
            files = [os.path.join(poc_abs, f) for f in os.listdir(poc_abs)
                     if f.endswith((".yaml", ".yml"))]
    except OSError:
        return id_map
    for filepath in files:
        stem = os.path.splitext(os.path.basename(filepath))[0]
        id_map[stem] = extract_yaml_id(filepath) or stem
    return id_map


def run_categorized_step1(poc_path: str, out_dir: Path, engine: str = "fofa",
                          task_id: str | None = None, skip_existing: bool = False,
                          region: str = "",
                          stop_event: threading.Event | None = None,
                          size: int = 100,
                          filter_str: str = "") -> int:
    """分类 Step 1：收集并分类资产。"""
    poc_abs = os.path.abspath(poc_path)
    if os.path.isfile(poc_abs):
        yaml_files = [poc_abs]
    else:
        yaml_files = [
            os.path.join(poc_abs, f) for f in os.listdir(poc_abs)
            if f.endswith((".yaml", ".yml"))
        ]

    if not yaml_files:
        logger.error("%s 下未找到 YAML 文件", poc_abs)
        return 0

    logger.info("分类 Step 1 (%s): 读取 %d 个 POC 模板", engine.upper(), len(yaml_files))
    categorized = _collect_categorized_assets(
        yaml_files, out_dir, engine, task_id, skip_existing=skip_existing,
        region=region, stop_event=stop_event, size=size,
        filter_str=filter_str,
    )
    return sum(len(v) for v in categorized.values())


# 公开别名（steps/__init__ 与 facade 使用）
collect_categorized_assets = _collect_categorized_assets
