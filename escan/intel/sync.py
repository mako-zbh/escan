"""情报同步编排 — CLI 与 Web 后台线程共用。"""

from __future__ import annotations

import threading
from collections.abc import Callable

from ..logging_config import get_logger
from . import clean as intel_clean
from . import store as intel_store
from .models import STATUS_IMPORTED, STATUS_PENDING

logger = get_logger("intel.sync")

LogFn = Callable[[str, str], None]  # (level, message)


def _default_log(level: str, message: str) -> None:
    print(f"[{level}] {message}")


def run_sync(
    sources: list[str],
    limit: int | None = None,
    auto_approve: bool = False,
    backfill_ai: bool = False,
    dry_run: bool = False,
    log_fn: LogFn | None = None,
    stop_event: threading.Event | None = None,
) -> dict:
    """逐来源拉取 → 清洗 → 落库；返回汇总统计。

    log_fn: 进度日志回调（Web 场景写入 scan_logs + SSE）。
    """
    log = log_fn or _default_log
    from ..agent.dedup import DedupIndex
    from ..config import POC_DIR
    from ..database.connection import get_cursor
    from .sources import build_source, known_sources

    opts = intel_clean.CleanOptions(auto_approve=auto_approve,
                                    dry_run=dry_run, backfill_ai=backfill_ai)
    index = DedupIndex(POC_DIR)
    grand: dict = {"imported": 0, "pending": 0, "duplicate": 0, "invalid": 0,
                   "rejected": 0, "items": 0, "sources": {}}

    for name in sources:
        if stop_event is not None and stop_event.is_set():
            log("WARNING", "情报同步已停止")
            break
        adapter = build_source(name)
        if adapter is None:
            log("WARNING", f"[{name}] 未注册，可用来源: {', '.join(known_sources())}")
            continue

        log("INFO", f"[{name}] 开始拉取（limit={limit}, dry_run={dry_run}）")
        with get_cursor() as cur:
            since = intel_store.get_intel_cursor(cur, name)
            try:
                items, next_cursor = adapter.fetch(since=since, limit=limit,
                                                  stop_event=stop_event)
            except Exception as e:
                log("ERROR", f"[{name}] 拉取失败: {e}")
                continue

            if not items:
                log("INFO", f"[{name}] 无新增（游标: {since}）")
                continue

            # 逐条清洗 + 逐条提交：AI 转换可能单条耗时数分钟，
            # 避免长时间持有连接（idle-in-transaction / 连接占用）
            results = []
            if cur is None:
                results = intel_clean.clean_batch(items, index, opts, cursor=None)
            else:
                for item in items:
                    if stop_event is not None and stop_event.is_set():
                        break
                    results.append(intel_clean.clean_batch(
                        [item], index, opts, cursor=cur)[0])
                    try:
                        cur.connection.commit()
                    except Exception:
                        pass
            if next_cursor and not dry_run:
                intel_store.set_intel_cursor(cur, name, next_cursor)

        counts: dict[str, int] = {}
        for r in results:
            counts[r.status] = counts.get(r.status, 0) + 1
            grand["items"] += 1
            if r.status in (STATUS_IMPORTED, STATUS_PENDING, "duplicate",
                            "invalid", "rejected"):
                grand[r.status] += 1
        grand["sources"][name] = counts
        log("INFO", f"[{name}] 处理 {len(items)} 条: "
            + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        for r in results:
            if r.status != STATUS_IMPORTED:
                log("INFO", f"  - [{r.status}] {r.title or r.source_id[:60]}"
                            f" → {r.reason[:120]}")

    summary = (f"合计 {grand['items']} 条：入库 {grand['imported']} / "
               f"待审 {grand['pending']} / 重复 {grand['duplicate']} / "
               f"无效 {grand['invalid']}" + (" [dry-run 未落库]" if dry_run else ""))
    log("INFO", summary)
    return grand
