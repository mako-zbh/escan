"""资产库 ICP 全量补全 — 对资产库主机批量重查备案并更新数据。

查询策略（按约定）：
- IP 反查域名：ip138 接口（query_ip138）
- ICP 备案查询：内置 icp_query 引擎（MIIT 官方 API，含滑块识别）
- 爱站（aizhan）作为备用：内置引擎失败/无反查域名时兜底

结果写回 icp_results（按补全任务的 task_id 隔离，同 run 覆盖更新），
完成后刷新 asset_library 让资产库 ICP 维度即时更新。

支持断点续跑（output/icp_enrich/{task_id}.json）、节流（ICP_DELAY +
随机抖动）与连接失败熔断（连续失败进入冷却，避免刷封禁）。
"""

from __future__ import annotations

import json
import random
import threading
import time
from pathlib import Path

from .. import config
from ..logging_config import get_logger
from ..utils.network import is_ipv4

# query_ip138/_query_aizhan 在 _query_host_icp 内惰性导入：
# 保持晚绑定（测试 monkeypatch 与循环依赖防护均依赖此设计）
from .icp import _build_session

logger = get_logger("pipeline.icp_enrich")

CHECKPOINT_DIR = Path(config.OUTPUT_DIR) / "icp_enrich"

# 节流与熔断（与 FOFA 侧同思路）
_throttle_lock = threading.Lock()
_last_query_ts = 0.0
_fail_lock = threading.Lock()
_consec_fails = 0
_cooldown_until = 0.0
_MAX_CONSEC_FAILS = 3


def _throttle() -> None:
    """相邻查询最小间隔（ICP_DELAY）+ 随机抖动。"""
    delay = config.getfloat("ICP_DELAY", "5.0")
    if delay <= 0:
        return
    global _last_query_ts
    with _throttle_lock:
        now = time.monotonic()
        wait = delay - (now - _last_query_ts)
        _last_query_ts = now + max(wait, 0.0)
    if wait > 0:
        time.sleep(wait + random.uniform(0, delay * 0.6))


def _note_failure() -> None:
    """连续连接级失败 → 冷却 60s 再继续（避免刷出封禁）。"""
    global _consec_fails, _cooldown_until
    with _fail_lock:
        _consec_fails += 1
        if _consec_fails >= _MAX_CONSEC_FAILS:
            _cooldown_until = time.monotonic() + 60.0
            _consec_fails = 0
            logger.warning("ICP 连续 %d 次失败，冷却 60s 后继续", _MAX_CONSEC_FAILS)


def _wait_cooldown() -> None:
    with _fail_lock:
        wait = _cooldown_until - time.monotonic()
    if wait > 0:
        logger.warning("ICP 冷却中，等待 %.0fs...", wait)
        time.sleep(wait)


def _note_success() -> None:
    global _consec_fails, _cooldown_until
    with _fail_lock:
        _consec_fails = 0
        _cooldown_until = 0.0


def _log_event(task_id: str | None, level: str, message: str) -> None:
    """写入任务日志并推 SSE（失败静默）。"""
    try:
        from ..database.connection import get_cursor
        from ..database.dao import insert_scan_log
        if task_id:
            with get_cursor() as cur:
                if cur is not None:
                    insert_scan_log(cur, task_id, None, level, message)
    except Exception:
        pass
    try:
        from ..web.sse import sse_manager
        sse_manager.publish_sync(f"{task_id}:logs", "log", {
            "id": None, "step": None, "level": level,
            "message": message, "created_at": None,
        })
    except Exception:
        pass


def _checkpoint_path(task_id: str | None) -> Path:
    CHECKPOINT_DIR.mkdir(parents=True, exist_ok=True)
    return CHECKPOINT_DIR / f"{task_id or 'cli'}.json"


def _load_checkpoint(task_id: str | None) -> dict:
    cp = _checkpoint_path(task_id)
    if cp.is_file():
        try:
            return json.loads(cp.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            logger.warning("ICP 补全断点文件损坏，重新开始")
    return {"processed": [], "failed": []}


def _save_checkpoint(task_id: str | None, data: dict) -> None:
    cp = _checkpoint_path(task_id)
    tmp = cp.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    tmp.replace(cp)


def _query_host_icp(host: str, session, stop_event: threading.Event | None = None) -> list[dict]:
    """查询单个主机的备案，返回 [{ip, domain, icp_number, icp_api, source}]。

    策略：IP 反查用 ip138；备案查询用内置 icp_query（MIIT），
    失败/无反查结果时爱站兜底（仅 IPv4）。
    各子步骤之间响应停止信号（单条 MIIT 查询本身仍会跑完当前请求）。
    """
    from .icp import _query_aizhan, query_ip138
    from .miit_icp import query_icp_single

    entries: list[dict] = []

    def _stopped() -> bool:
        return stop_event is not None and stop_event.is_set()

    def _append_miit_results(miit: dict, ip: str | None, fallback_domain: str) -> None:
        for r in miit.get("results") or []:
            entries.append({
                "ip": ip,
                "domain": r.get("domain") or fallback_domain,
                "icp_number": r.get("icp"),
                "icp_api": r.get("icp_api"),
                "source": "miit",
            })

    if is_ipv4(host):
        # 1) IP → 域名反查（ip138）
        domains: list[str] = []
        try:
            rev = query_ip138(host, session)
            domains = [d for d in (rev.get("domains") or []) if d][:3]
        except Exception as e:
            logger.debug("ip138 反查失败 %s: %s", host, e)

        # 2) 内置 icp_query（MIIT）按反查域名查询
        for domain in domains:
            if _stopped():
                return entries
            try:
                _append_miit_results(query_icp_single(domain), host, domain)
            except Exception as e:
                logger.debug("MIIT 查询失败 %s（%s）: %s", domain, host, e)
        if entries or _stopped():
            return entries

        # 3) 爱站兜底（IP 直查备案；无反查域名或 MIIT 全失败时）
        try:
            res = _query_aizhan(host, session)
            for r in res.get("results") or []:
                entries.append({
                    "ip": host,
                    "domain": r.get("domain") or "",
                    "icp_number": r.get("icp"),
                    "icp_api": None,
                    "source": "aizhan",
                })
        except Exception as e:
            logger.debug("爱站兜底查询失败 %s: %s", host, e)
        return entries

    # 域名资产 → 内置 icp_query（MIIT）。
    # MIIT 仅按注册域名（根域）匹配：子域名直查恒为 0 条，
    # 因此子域查不到时自动回退根域查询，结果挂在根域名下
    # （asset_library 按「host 精确匹配或 *.根域 后缀匹配」关联）。
    from ..utils.network import get_main_domain
    try:
        _append_miit_results(query_icp_single(host), None, host)
        if not entries:
            root = get_main_domain(host)
            if root and root != host:
                logger.info("子域 %s 无备案，回退根域 %s 查询", host, root)
                _append_miit_results(query_icp_single(root), None, root)
    except Exception as e:
        logger.warning("MIIT 查询失败 %s: %s", host, e)
    return entries


def run_icp_enrich(task_id: str | None = None, only_missing: bool = True,
                   vuln_only: bool = True,
                   category: str = "", province: str = "",
                   limit: int | None = None,
                   stop_event: threading.Event | None = None,
                   resume: bool = False) -> dict:
    """执行资产库 ICP 补全，返回统计 dict。

    默认范围：有漏洞命中且无备案的资产（vuln_only=True + only_missing=True）。
    进度写入 scan_logs + SSE（{task_id}:logs 通道），断点自动保存。
    """
    from ..database.connection import get_cursor
    from ..database.dao import (
        complete_scan_task,
        create_scan_task,
        insert_icp_enrich_results,
        list_asset_library_hosts,
        refresh_asset_library,
    )

    # icp_results 有 task_id 外键：无任务时自动创建（icp-enrich 类型）
    with get_cursor() as cur:
        if task_id is None and cur is not None:
            task_id = create_scan_task(cur, "icp-enrich", "fofa", str(CHECKPOINT_DIR))

    cp = _load_checkpoint(task_id) if resume else {"processed": [], "failed": []}
    if resume and cp.get("params"):
        # 续跑恢复原始范围参数
        p = cp["params"]
        only_missing = p.get("only_missing", only_missing)
        vuln_only = p.get("vuln_only", vuln_only)
        category = p.get("category", category)
        province = p.get("province", province)
        limit = p.get("limit", limit)
    processed: set[str] = set(cp.get("processed", []))
    failed: list[str] = list(cp.get("failed", []))

    # 首轮保存时附带参数快照，供 --resume / 前端继续恢复范围
    cp.setdefault("params", {
        "only_missing": only_missing, "vuln_only": vuln_only,
        "category": category, "province": province, "limit": limit,
    })

    with get_cursor() as cur:
        if cur is not None:
            hosts = list_asset_library_hosts(
                cur, only_missing=only_missing, vuln_only=vuln_only,
                category=category,
                province=province, limit=limit, exclude_hosts=processed,
            )
        else:
            hosts = []
            _log_event(task_id, "ERROR", "数据库不可用，无法枚举资产")

    total = len(hosts)
    _log_event(task_id, "INFO",
               f"ICP 补全开始：待查 {total} 个主机（有漏洞={vuln_only}，仅无备案={only_missing}，"
               f"分类={category or '全部'}，省份={province or '全部'}）")

    session = _build_session()
    ok_count = 0
    hit_count = 0
    stopped = False
    processed_list = list(processed)
    checked_hosts: list[str] = []  # 已成功查询（含无结果）的主机，批量打标记

    def _flush_marks() -> None:
        """把已查主机批量写入 icp_checked_at（下次补全过滤）。"""
        nonlocal checked_hosts
        if not checked_hosts:
            return
        from ..database.dao import mark_assets_icp_checked
        try:
            with get_cursor() as cur:
                if cur is not None:
                    mark_assets_icp_checked(cur, checked_hosts)
        except Exception as e:
            logger.warning("标记 ICP 已查失败: %s", e)
        checked_hosts = []

    for i, host in enumerate(hosts, start=1):
        if stop_event is not None and stop_event.is_set():
            _flush_marks()
            stopped = True
            _log_event(task_id, "WARNING", f"ICP 补全已停止（{i - 1}/{total}），进度已保存，可继续/--resume 续跑")
            break

        _wait_cooldown()
        _throttle()
        try:
            entries = _query_host_icp(host, session, stop_event=stop_event)
            if stop_event is not None and stop_event.is_set():
                # 主机查询中途被停止：当前主机结果不再入库，直接收尾
                _flush_marks()
                stopped = True
                _log_event(task_id, "WARNING", f"ICP 补全已停止（处理到 {i}/{total}），进度已保存，可继续/--resume 续跑")
                break
            if entries:
                with get_cursor() as cur:
                    if cur is not None and task_id is not None:
                        insert_icp_enrich_results(cur, task_id, entries)
                hit_count += len(entries)
            ok_count += 1
            checked_hosts.append(host)  # 查询成功即标记（无论是否查到备案）
            _note_success()
            _log_event(task_id, "INFO",
                       f"[{i}/{total}] {host} → {len(entries)} 条备案")
        except Exception as e:
            _note_failure()
            failed.append(host)
            _log_event(task_id, "ERROR", f"[{i}/{total}] {host} 查询失败: {e}")
            if i % 10 == 0:
                logger.warning("ICP 补全进度 %d/%d（失败 %d）", i, total, len(failed))

        processed_list.append(host)
        if i % 10 == 0 or i == total:
            _flush_marks()
            _save_checkpoint(task_id, {"processed": processed_list, "failed": failed})
            logger.info("ICP 补全进度: %d/%d（命中 %d 条备案）", i, total, hit_count)

    _flush_marks()

    # 收尾：刷新资产库；任务状态 —— 停止的任务保持 stopped（不覆盖回 completed）
    with get_cursor() as cur:
        if cur is not None:
            refresh_asset_library(cur)
            if task_id and not stopped:
                complete_scan_task(cur, task_id, "completed", {
                    "step1_assets": total,
                    "step4_icp": hit_count,
                })

    if not stopped:
        _log_event(task_id, "INFO",
                   f"ICP 补全完成：处理 {ok_count}/{total} 个主机，写入 {hit_count} 条备案")
    _save_checkpoint(task_id, {"processed": processed_list, "failed": failed})

    return {
        "total": total, "processed": ok_count, "hits": hit_count,
        "failed": len(failed), "stopped": stopped,
        "checkpoint": str(_checkpoint_path(task_id)),
    }
