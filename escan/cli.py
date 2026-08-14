"""统一 CLI 入口 — escan 命令

用法：
    escan agent convert <md>              # 单文件转换
    escan agent batch <dir>               # 批量转换
    escan pipeline categorized [<dir>]    # 分类扫描（推荐）
    escan pipeline search <query>         # 单条资产查询
"""

import os
import sys
import time
import argparse
from pathlib import Path

from .logging_config import setup_logging
from .config import POC_DIR


def cmd_agent_convert(args):
    from .agent.converter import convert_one
    setup_logging("escan")
    result = convert_one(args.input, args.output, skip_existing=not args.force)
    if result["skipped"]:
        print(f"跳过 (查重): {result['file']} → {result['matched']} ({result['level']})")
        print("使用 --force 强制重新生成")
    elif not result["success"]:
        sys.exit(1)


def cmd_agent_batch(args):
    from .agent.dedup import DedupIndex, check_batch, should_skip
    from .agent.converter import convert_batch
    setup_logging("escan")

    # 1. 查重检测（与 check 命令复用同一逻辑）
    index = DedupIndex(args.output)
    check_results = check_batch(args.dir, index)

    if not check_results:
        print(f"目录下未找到 .md 文件: {args.dir}")
        return

    # 2. 分类：已匹配（跳过）vs 新增（转换）
    matched = []
    new_files = []
    for r in check_results:
        basename = os.path.basename(r["file"])
        if should_skip(r["match"]):
            matched.append(r)
            print(f"[{r['match']['level_name']}] 跳过 {basename} → {r['match']['matched_id']} ({r['match']['reason']})")
        elif r["match"]["level"] >= 0:
            new_files.append(r)
            if r["match"]["level"] == 0:
                print(f"[无匹配] 待转换 {basename}")
            else:
                print(f"[{r['match']['level_name']}] 仅警告 仍转换 {basename} — {r['match']['reason']}")

    print(f"\n查重结果: {len(matched)} 跳过 / {len(new_files)} 新增")

    if args.force:
        # --force: 全量转换，跳过查重
        new_paths = [r["file"] for r in check_results]
    else:
        new_paths = [r["file"] for r in new_files]

    if not new_paths:
        if not args.force:
            print("没有需要转换的新文件")
        return

    # 3. 只转换目标文档（已预过滤，不再内部查重）
    results = convert_batch(
        args.dir, args.output, args.concurrency,
        skip_existing=False,
        files=new_paths,
    )

    # 3.1 转换完成后强制从磁盘重建查重索引，将新模板同步入 DB
    from .agent.dedup import DedupIndex as _DedupIndex
    _DedupIndex(args.output, force_files=True)
    print("查重索引已从磁盘更新")

    failed = [r for r in results if not r["success"] and not r["skipped"]]
    if failed:
        sys.exit(1)


def cmd_agent_check(args):
    from .agent.dedup import DedupIndex, check_file, check_batch
    setup_logging("escan")

    input_path = args.input

    if os.path.isdir(input_path):
        index = DedupIndex(POC_DIR)
        results = check_batch(input_path, index)

        if not results:
            print(f"目录下未找到 .md 文件: {input_path}")
            return

        skip_count = 0
        warn_count = 0
        new_count = 0
        for r in results:
            basename = os.path.basename(r["file"])
            if should_skip(r["match"]):
                skip_count += 1
                print(f"[{r['match']['level_name']}] {basename} → {r['match']['matched_id']} ({r['match']['reason']})")
            elif r["match"]["level"] > 0:
                warn_count += 1
                print(f"[{r['match']['level_name']} - 仅警告] {basename} → {r['match']['matched_id']} ({r['match']['reason']})")
            else:
                new_count += 1
                print(f"[无匹配] {basename}")

        print(f"\n查重结果: {skip_count} 跳过 / {warn_count} 仅警告 / {new_count} 新增")
    else:
        index = DedupIndex(POC_DIR)
        result = check_file(input_path, index)
        match = result["match"]

        print(f"文档: {result['title']}")
        print(f"FOFA: {result['fofa'][:80]}")

        if match["level"] > 0:
            print(f"\n匹配结果: {match['level_name']}")
            print(f"匹配模板: {match['matched_id']}")
            print(f"文件:     {match['matched_file']}")
            print(f"原因:     {match['reason']}")
        else:
            print("\n未匹配到现有模板，可安全转换")


def _latest_output_dir() -> Path | None:
    """查找最新的 output/pipeline/ 时间戳目录。"""
    from .config import OUTPUT_DIR

    pipeline_dir = Path(OUTPUT_DIR) / "pipeline"
    if not pipeline_dir.is_dir():
        return None
    dirs = sorted(
        [d for d in pipeline_dir.iterdir() if d.is_dir()],
        reverse=True,
    )
    return dirs[0] if dirs else None


def _parse_step_arg(value: str) -> list[int]:
    """解析 --step 参数，支持逗号和范围语法。

    Examples: "3" -> [3], "3,4" -> [3,4], "3-4" -> [3,4], "1,3-4" -> [1,3,4]
    """
    steps: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo.strip()), int(hi.strip())
            if not (1 <= lo <= hi <= 4):
                raise ValueError(f"步骤范围无效: {part}（允许 1-4）")
            steps.update(range(lo, hi + 1))
        else:
            s = int(part)
            if s < 1 or s > 4:
                raise ValueError(f"步骤无效: {s}（允许 1-4）")
            steps.add(s)
    return sorted(steps)


def cmd_pipeline_categorized(args):
    from .pipeline.orchestrator import (
        run_categorized,
        run_categorized_step1,
        run_categorized_step2,
        run_categorized_step3,
        run_categorized_step4,
    )
    setup_logging("escan")
    poc = args.poc or POC_DIR
    engine = getattr(args, "engine", "fofa")
    step = getattr(args, "step", None)
    out_dir_str = getattr(args, "dir", None)
    do_resume = getattr(args, "resume", False)

    if do_resume and (step or out_dir_str):
        print("错误: --resume 不能与 --step/--dir 同时使用")
        sys.exit(1)

    # --resume：从最新输出目录恢复
    if do_resume:
        latest = _latest_output_dir()
        if not latest:
            print("错误: 未找到已有的输出目录")
            sys.exit(1)
        from .pipeline.checkpoint import load_checkpoint, infer_checkpoint, get_resume_step
        cp = load_checkpoint(latest)
        if cp:
            resume_step = get_resume_step(cp)
            if resume_step is None:
                print(f"所有步骤已完成: {latest}")
                return
            print(f"恢复扫描 ({engine}): {latest} (从 Step {resume_step} 继续)")
        else:
            cp = infer_checkpoint(latest, "categorized", engine, poc)
            resume_step = get_resume_step(cp)
            if resume_step is None:
                print(f"所有步骤已完成 (推断): {latest}")
                return
            print(f"恢复扫描 ({engine}): {latest} (推断: 从 Step {resume_step} 继续)")
        filter_val = getattr(args, 'filter', '')
        results = run_categorized(poc, engine, resume_from_dir=latest, region=args.region, filter_str=filter_val)
        print(f"分类扫描完成: 资产 {results['step1']}, 漏洞 {results['step2']}, "
              f"主机 {results['step3']}, ICP {results['step4']}")
        return

    # 指定目录 → 在该目录上执行单步
    if out_dir_str:
        out_dir = Path(out_dir_str)
        if not out_dir.is_dir():
            print(f"错误: 目录不存在: {out_dir}")
            sys.exit(1)

        step_map = {
            1: lambda: run_categorized_step1(poc, out_dir, engine, region=args.region),
            2: lambda: run_categorized_step2(poc, out_dir),
            3: lambda: run_categorized_step3(out_dir),
            4: lambda: run_categorized_step4(out_dir),
        }

        if step:
            step_names = {1: "资产收集", 2: "Nuclei 扫描", 3: "Host 提取", 4: "ICP 查询"}
            steps = _parse_step_arg(step)
            last_count = 0
            for s in steps:
                last_count = step_map[s]()
                print(f"Step {s} ({step_names[s]}) 完成: {last_count} 条")
        else:
            print("未指定 --step，请指定步骤: --step 1|2|3|4")
        return

    # 指定 step 但无 dir → 找最新输出目录
    if step:
        latest = _latest_output_dir()
        if not latest:
            print("错误: 未找到已有的输出目录，请先执行一次全量分类扫描")
            sys.exit(1)

        out_dir = latest
        print(f"使用最新输出目录: {out_dir}")

        step_map = {
            1: lambda: run_categorized_step1(poc, out_dir, engine, region=args.region),
            2: lambda: run_categorized_step2(poc, out_dir),
            3: lambda: run_categorized_step3(out_dir),
            4: lambda: run_categorized_step4(out_dir),
        }
        step_names = {1: "资产收集", 2: "Nuclei 扫描", 3: "Host 提取", 4: "ICP 查询"}
        steps = _parse_step_arg(step)
        for s in steps:
            count = step_map[s]()
            print(f"Step {s} ({step_names[s]}) 完成: {count} 条")
        return

    # 无 step 无 dir 无 resume → 完整分类扫描
    print(f"分类扫描 ({engine}): 每个模板独立查询+扫描 → {poc}")
    filter_val = getattr(args, 'filter', '')
    results = run_categorized(poc, engine, region=args.region, filter_str=filter_val)
    print(f"分类扫描完成: 资产 {results['step1']}, 漏洞 {results['step2']}, "
          f"主机 {results['step3']}, ICP {results['step4']}")


def cmd_pipeline_categorized_incremental(args):
    from .pipeline.orchestrator import run_categorized_incremental
    setup_logging("escan")
    poc = args.poc or POC_DIR
    engine = getattr(args, "engine", "fofa")
    do_resume = getattr(args, "resume", False)

    if do_resume:
        latest = _latest_output_dir()
        if not latest:
            print("错误: 未找到已有的输出目录")
            sys.exit(1)
        from .pipeline.checkpoint import load_checkpoint, infer_checkpoint, get_resume_step
        cp = load_checkpoint(latest)
        if cp:
            resume_step = get_resume_step(cp)
            if resume_step is None:
                print(f"所有步骤已完成: {latest}")
                return
            print(f"恢复增量扫描 ({engine}): {latest} (从 Step {resume_step} 继续)")
        else:
            cp = infer_checkpoint(latest, "categorized_incremental", engine, poc)
            resume_step = get_resume_step(cp)
            if resume_step is None:
                print(f"所有步骤已完成 (推断): {latest}")
                return
            print(f"恢复增量扫描 ({engine}): {latest} (推断: 从 Step {resume_step} 继续)")
        filter_val = getattr(args, 'filter', '')
        results = run_categorized_incremental(poc, engine, resume_from_dir=latest, region=args.region, filter_str=filter_val)
        if results["step1"] == 0:
            print("全部命中缓存，无新资产")
        else:
            print(f"增量分类扫描完成 ({engine}): 资产 {results['step1']}, 漏洞 {results['step2']}")
        return

    filter_val = getattr(args, 'filter', '')
    results = run_categorized_incremental(poc, engine, region=args.region, filter_str=filter_val)
    if results["step1"] == 0:
        print("全部命中缓存，无新资产")
    else:
        print(f"增量分类扫描完成 ({engine}): 资产 {results['step1']}, 漏洞 {results['step2']}")


def cmd_pipeline_icp_enrich(args):
    from .pipeline.icp_enrich import run_icp_enrich
    setup_logging("escan")
    results = run_icp_enrich(
        only_missing=not getattr(args, "all", False),
        vuln_only=not getattr(args, "no_vuln_only", False),
        category=getattr(args, "category", "") or "",
        province=getattr(args, "province", "") or "",
        limit=getattr(args, "limit", None),
        resume=getattr(args, "resume", False),
    )
    print(f"ICP 补全完成: 处理 {results['processed']}/{results['total']} 个主机, "
          f"写入 {results['hits']} 条备案, 失败 {results['failed']}")
    if results["failed"]:
        print(f"断点文件: {results['checkpoint']}（--resume 续跑）")


def cmd_pipeline_status(args):
    from .pipeline.orchestrator import get_status
    setup_logging("escan")
    stats = get_status()
    print("=== 扫描缓存状态 ===")
    print(f"FOFA 缓存查询:  {stats['fofa_cached_queries']} 条")
    print(f"Hunter 缓存查询: {stats.get('hunter_cached_queries', 0)} 条")
    print(f"已扫描模板:     {stats['templates_scanned']} 个")
    print(f"去重资产:       {stats['unique_assets']} 个")
    print(f"累计命中:       {stats['total_hits']} 条漏洞")

    from .database.connection import get_cursor
    from .database.dao import get_db_stats
    with get_cursor() as cur:
        if cur is not None:
            s = get_db_stats(cur)
            if s:
                print(f"\n=== 数据库统计 ===")
                print(f"POC 模板:     {s.get('template_count', 0)} 条")
                print(f"扫描任务:     {s.get('task_count', 0)} 条")
                print(f"发现资产:     {s.get('asset_count', 0)} 条")
                print(f"扫描结果:     {s.get('vuln_count', 0)} 条")
                print(f"ICP 备案:     {s.get('icp_count', 0)} 条")
                print(f"查询缓存:     {s.get('active_cache_count', 0)} 条活跃 / {s.get('cache_count', 0)} 总计")
                sd = s.get("severity_dist", {})
                if sd:
                    print(f"漏洞分布:     {sd}")
                print(f"Schema 版本: v{s.get('schema_version', 0)}")


def cmd_pipeline_search(args):
    from .pipeline.orchestrator import _resolve_single_query_fn
    from .utils.files import write_output

    from .pipeline.orchestrator import _build_region_clause

    setup_logging("escan")
    engine = args.engine
    query_fn = _resolve_single_query_fn(engine)

    query = args.query
    region_clause = _build_region_clause(args.region)
    if region_clause:
        query = f"{query} && {region_clause}"

    assets = query_fn(query, args.size)
    ts = time.strftime("%Y%m%d_%H%M%S")
    content = "\n".join(assets) + "\n"
    path = write_output(engine, f"query_{ts}.txt", content)
    print(f"[{engine.upper()}] 查询: {args.query}")
    print(f"结果: {len(assets)} 条资产 → {path}")


def cmd_intel_sync(args):
    """escan intel sync — 拉取外部来源 → 清洗 → 入库（增量 + 幂等）。"""
    from .intel import clean as intel_clean
    from .intel import store as intel_store
    from .intel.sources import build_source, known_sources
    from .agent.dedup import DedupIndex
    from .database.connection import get_cursor
    from .intel.models import STATUS_IMPORTED, STATUS_PENDING

    setup_logging("escan")
    # 默认来源：official（自带查询优先）+ md-dir（本地归档）。
    # awesome-poc 为全量 MD 文章库（数千篇、AI 转换耗时），需显式 --source 指定。
    sources = ([s.strip() for s in args.source.split(",") if s.strip()]
               if args.source else ["official", "md-dir"])
    if not sources:
        print("没有可用的情报来源")
        sys.exit(1)

    opts = intel_clean.CleanOptions(auto_approve=args.auto_approve,
                                    dry_run=args.dry_run,
                                    backfill_ai=args.backfill_ai)
    index = DedupIndex(POC_DIR)
    grand = {"imported": 0, "pending": 0, "duplicate": 0, "invalid": 0, "items": 0}

    for name in sources:
        adapter = build_source(name)
        if adapter is None:
            print(f"[{name}] 未注册，可用来源: {', '.join(known_sources())}")
            continue

        with get_cursor() as cur:
            since = intel_store.get_intel_cursor(cur, name)
            try:
                items, next_cursor = adapter.fetch(since=since, limit=args.limit)
            except Exception as e:
                print(f"[{name}] 拉取失败: {e}")
                continue

            if not items:
                print(f"[{name}] 无新增（游标: {since}）")
                continue

            results = intel_clean.clean_batch(items, index, opts, cursor=cur)
            if next_cursor and not args.dry_run:
                intel_store.set_intel_cursor(cur, name, next_cursor)

        counts = {}
        for r in results:
            counts[r.status] = counts.get(r.status, 0) + 1
            grand["items"] += 1
            if r.status in (STATUS_IMPORTED, STATUS_PENDING):
                grand[r.status] += 1
            elif r.status in ("duplicate", "invalid", "rejected"):
                grand[r.status] += 1
        print(f"[{name}] 处理 {len(items)} 条: " +
              ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        for r in results:
            if r.status in (STATUS_PENDING, "duplicate", "invalid"):
                print(f"  - [{r.status}] {r.title or r.source_id[:60]} → {r.reason[:100]}")

    print(f"\n合计: {grand['items']} 条（入库 {grand['imported']} / 待审 {grand['pending']} / "
          f"重复 {grand['duplicate']} / 无效 {grand['invalid']}）"
          + (" [dry-run 未落库]" if args.dry_run else ""))


def cmd_intel_list(args):
    """escan intel list — 查看情报条目/审阅队列。"""
    from .database.connection import get_cursor
    from .intel.store import list_intel_entries

    setup_logging("escan")
    with get_cursor() as cur:
        if cur is None:
            print("数据库不可用")
            sys.exit(1)
        rows, total = list_intel_entries(cur, status=args.status,
                                         source=args.source, limit=args.limit)
    print(f"共 {total} 条（status={args.status or '全部'} source={args.source or '全部'}）")
    for r in rows:
        print(f"#{r['id']} [{r['status']}] {r['source']}/{r['source_id'][:50]} "
              f"→ {r['title'][:40]} tpl={r['template_id'] or '-'} {r['error'] or ''}")


def cmd_intel_backfill(args):
    """escan intel backfill-fofa — 为无查询模板 AI 生成 FOFA 语法。"""
    from .intel.ai_backfill import backfill_missing

    setup_logging("escan")
    report = backfill_missing(limit=args.limit, dry_run=args.dry_run)
    print(f"无查询模板: {report['missing']}/{report['total']}"
          + (f"（本次处理 {len(report['items'])} 个）" if args.limit else ""))
    for tid, query in report["items"]:
        tag = "dry-run" if args.dry_run else "写入"
        print(f"  [{tag}] {tid} → {query}")
    print(f"\n完成: 生成 {report['generated']} 条查询"
          + (" [dry-run 未写入]" if args.dry_run else ""))


def main():
    def cmd_server(args):
        from .web.launcher import launch
        launch()

    parser = argparse.ArgumentParser(
        description="eScan — 漏洞扫描工具链 v2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
子命令:
  escan agent convert <md>        单文件转换（默认跳过已有 POC）
  escan agent convert <md> --force  强制重新生成
  escan agent check <md|dir>      查重检测（支持单文件或目录）
  escan agent batch <dir>         批量转换（默认增量，跳过重复）
  escan agent batch <dir> --force   强制全量生成
  escan pipeline categorized [<poc_dir>]  分类扫描（每模板独立查询+扫描）
  escan pipeline categorized --step 4     对最新结果执行 ICP 分类
  escan pipeline categorized --step 4 --dir <dir>  指定目录执行 ICP
  escan pipeline categorized-incremental [<poc_dir>] 增量分类扫描
  escan pipeline search <query>   单条资产查询（支持 --engine fofa|hunter）
  escan pipeline status           查看扫描缓存状态
  escan server                    启动 Web 服务（API :5050 + 前端 :3000）
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # --- agent ---
    agent_parser = sub.add_parser("agent", help="AI 模板生成")
    agent_sub = agent_parser.add_subparsers(dest="agent_cmd")

    convert_parser = agent_sub.add_parser("convert", help="单文件转换")
    convert_parser.add_argument("input", help="Markdown 漏洞报告")
    convert_parser.add_argument("-o", "--output", default=POC_DIR, help="输出目录")
    convert_parser.add_argument("--force", action="store_true", help="强制重新生成（忽略查重）")
    convert_parser.set_defaults(func=cmd_agent_convert)

    check_parser = agent_sub.add_parser("check", help="查重检测（不生成 POC）")
    check_parser.add_argument("input", help="Markdown 漏洞报告")
    check_parser.set_defaults(func=cmd_agent_check)

    batch_parser = agent_sub.add_parser("batch", help="批量目录转换")
    batch_parser.add_argument("dir", help="包含 .md 文件的目录")
    batch_parser.add_argument("-o", "--output", default=POC_DIR, help="输出目录")
    batch_parser.add_argument("-c", "--concurrency", type=int, default=3, help="并行数")
    batch_parser.add_argument("--force", action="store_true", help="强制全量重新生成（忽略查重）")
    batch_parser.set_defaults(func=cmd_agent_batch)

    # --- pipeline ---
    pipe_parser = sub.add_parser("pipeline", help="扫描流水线")
    pipe_sub = pipe_parser.add_subparsers(dest="pipeline_cmd")

    engine_help = "资产搜索引擎（fofa / hunter），默认 fofa"

    search_parser = pipe_sub.add_parser("search", help="单条资产查询")
    search_parser.add_argument("query", help="查询语句")
    search_parser.add_argument("-s", "--size", type=int, default=100, help="返回数量")
    search_parser.add_argument("--engine", choices=["fofa", "hunter"], default="fofa", help=engine_help)
    search_parser.add_argument("--region", default="", help="地域筛选，如 CN/北京/Shanghai，留空查全部")
    search_parser.set_defaults(func=cmd_pipeline_search)

    cat_parser = pipe_sub.add_parser("categorized", help="分类扫描（每模板独立查询+扫描）")
    cat_parser.add_argument("poc", nargs="?", help="POC 模板目录（默认 nuclei-poc/）")
    cat_parser.add_argument("--engine", choices=["fofa", "hunter"], default="fofa", help=engine_help)
    cat_parser.add_argument("--region", default="", help="地域筛选，如 CN/北京/Shanghai，留空查全部")
    cat_parser.add_argument("--step", type=str,
                            help="步骤编号（单个/逗号/范围，如 3,4 或 3-4）"
                                 " 1:资产 2:Nuclei 3:Host 4:ICP")
    cat_parser.add_argument("--dir", help="指定已有输出目录（配合 --step 使用）")
    cat_parser.add_argument("--filter", default="", help="只处理匹配关键词的模板（逗号分隔，匹配 FOFA 查询或模板字段）")
    cat_parser.add_argument("--resume", action="store_true", help="从最新输出目录自动恢复中断的扫描")
    cat_parser.set_defaults(func=cmd_pipeline_categorized)

    cat_incr_parser = pipe_sub.add_parser(
        "categorized-incremental", help="增量分类扫描（跳过缓存）"
    )
    cat_incr_parser.add_argument("poc", nargs="?", help="POC 模板目录（默认 nuclei-poc/）")
    cat_incr_parser.add_argument("--engine", choices=["fofa", "hunter"], default="fofa", help=engine_help)
    cat_incr_parser.add_argument("--region", default="", help="地域筛选，如 CN/北京/Shanghai，留空查全部")
    cat_incr_parser.add_argument("--filter", default="", help="只处理匹配关键词的模板（逗号分隔，匹配 FOFA 查询或模板字段）")
    cat_incr_parser.add_argument("--resume", action="store_true", help="从最新输出目录自动恢复中断的增量扫描")
    cat_incr_parser.set_defaults(func=cmd_pipeline_categorized_incremental)

    status_parser = pipe_sub.add_parser("status", help="查看扫描缓存状态")
    status_parser.set_defaults(func=cmd_pipeline_status)

    enrich_parser = pipe_sub.add_parser("icp-enrich", help="资产库 ICP 备案补全")
    enrich_parser.add_argument("--all", action="store_true",
                               help="重查全部主机（默认仅无备案的）")
    enrich_parser.add_argument("--no-vuln-only", action="store_true",
                               help="不过滤漏洞：包含无漏洞的资产（默认仅查有漏洞的主机）")
    enrich_parser.add_argument("--category", default="", help="仅补全指定系统类型")
    enrich_parser.add_argument("--province", default="", help="仅补全指定备案省份")
    enrich_parser.add_argument("--limit", type=int, default=None, help="最多处理主机数")
    enrich_parser.add_argument("--resume", action="store_true", help="从断点续跑")
    enrich_parser.set_defaults(func=cmd_pipeline_icp_enrich)

    # --- server ---
    server_parser = sub.add_parser("server", help="启动 Web 服务（API + 前端）")
    server_parser.set_defaults(func=cmd_server)

    # --- intel ---
    intel_parser = sub.add_parser("intel", help="漏洞情报统一接入（多源同步 + 清洗）")
    intel_sub = intel_parser.add_subparsers(dest="intel_cmd")

    sync_parser = intel_sub.add_parser("sync", help="同步外部漏洞来源")
    sync_parser.add_argument("--source", default="",
                             help="来源名（逗号分隔），留空 = official + md-dir（awesome-poc 需显式指定）")
    sync_parser.add_argument("--all", action="store_true",
                             help="官方模板源放开全量（默认仅收自带 FOFA/Hunter 查询的模板）")
    sync_parser.add_argument("--limit", type=int, default=None, help="每个来源最多处理条目数")
    sync_parser.add_argument("--auto-approve", action="store_true",
                             help="无查询的模板也入库（默认进 pending）")
    sync_parser.add_argument("--backfill-ai", action="store_true",
                             help="缺查询时调用 DeepSeek 兜底生成 FOFA 查询")
    sync_parser.add_argument("--dry-run", action="store_true", help="只清洗不入库")
    sync_parser.set_defaults(func=cmd_intel_sync)

    list_parser = intel_sub.add_parser("list", help="查看情报条目（审阅队列）")
    list_parser.add_argument("--status", default="", help="过滤状态: pending/imported/duplicate/invalid/rejected")
    list_parser.add_argument("--source", default="", help="过滤来源")
    list_parser.add_argument("--limit", type=int, default=50, help="返回条数")
    list_parser.set_defaults(func=cmd_intel_list)

    backfill_parser = intel_sub.add_parser(
        "backfill-fofa", help="AI 批量补全无查询模板的 FOFA 语法（写入 fofa_queries.yaml）")
    backfill_parser.add_argument("--limit", type=int, default=None, help="最多处理模板数")
    backfill_parser.add_argument("--dry-run", action="store_true", help="只打印生成的查询，不写 store")
    backfill_parser.set_defaults(func=cmd_intel_backfill)

    args = parser.parse_args()
    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
