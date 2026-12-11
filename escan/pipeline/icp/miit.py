"""MIIT ICP 备案查询 — DIRECT CONNECTION ONLY.

政府网站 (beian.miit.gov.cn) 强制直连，不走代理池。
内部使用 ymicp IPv6 本地绑定实现轮换。

ymicp 核心同步自上游 ICP_Query（https://github.com/HG-ha/ICP_Query，v0.7.5），
本层为嵌入适配：ICP_QUERY_CONFIG 注入、单例串行化、跨事件循环锁重建。

用法:
    from .miit_icp import query_icp_batch, format_output

    # IP 查询
    results = query_icp_batch(["1.2.3.4", "example.com"])
    # results: [{"ip": "1.2.3.4", "results": [{"domain": "...", "icp": "...", ...}], "error": None}]

    # 格式化
    print(format_output(results, label="模板名"))
"""

import asyncio
import os
import sys
import threading
import time
from pathlib import Path

from ...logging_config import get_logger

logger = get_logger("pipeline.miit_icp")

# 内嵌的 ICP_Query 目录
_ICP_QUERY_DIR = Path(__file__).resolve().parent.parent / "icp_query"

if str(_ICP_QUERY_DIR) not in sys.path:
    sys.path.insert(0, str(_ICP_QUERY_DIR))

os.environ.setdefault("ICP_QUERY_CONFIG", str(_ICP_QUERY_DIR / "config.yml"))

_beian_instance = None
# 串行锁：asyncio.run 每次新建事件循环，而 beian 是进程级单例 ——
# 并发调用会跨循环共享 asyncio 原语与 token 状态，故整体串行化
# （ICP 查询本身受 ICP_THREADS 与政府站限流约束，串行影响可控）。
# 注意：threading.Lock 非重入 —— 此锁在 asyncio.run 期间被持有，
# _get_beian 及其调用链（_query_single_async）运行在同一锁内，
# 因此 _get_beian 内部绝不能再获取本锁（曾导致自死锁，见历史提交）。
_miit_lock = threading.Lock()


def _get_beian():
    """延迟初始化 beian 实例（内置 IPv6 轮换）。

    不再通过 os.chdir 切换工作目录：配置文件经 ICP_QUERY_CONFIG 环境变量
    定位（load_config 读取），避免进程级 cwd 副作用与并发竞态。

    线程安全约定：调用方（query_icp_single/batch）始终在持有 _miit_lock
    期间调用本函数（asyncio.run 被锁串行化），因此这里不再加锁；
    在锁内二次获取非重入锁会造成自死锁。
    """
    global _beian_instance
    if _beian_instance is not None:
        return _beian_instance

    from ymicp import beian
    _beian_instance = beian()
    return _beian_instance


async def _query_single_async(name: str, page_size: int = 20) -> dict:
    """异步查询单个域名/IP/单位的 ICP 备案信息。"""
    myicp = _get_beian()
    return await myicp.ymWeb(name, pageNum=1, pageSize=str(page_size), proxy="")


def _parse_miit_results(data: dict, query_name: str) -> list[dict]:
    """将 MIIT API 返回解析为统一格式。"""
    results = []
    if data.get("code") == 200 and data.get("params"):
        for item in data["params"].get("list", []):
            unit_name = item.get("unitName", "")
            nature_name = item.get("natureName", "")
            leader_name = item.get("leaderName", "")
            icp_api_info: dict | None = None
            if unit_name or nature_name or leader_name:
                icp_api_info = {
                    "company_name": unit_name,
                    "nature_name": nature_name,
                    "leader_name": leader_name,
                }
            results.append({
                "domain": item.get("domain", ""),
                "icp": item.get("mainLicence", ""),
                "source": "miit",
                "unitName": unit_name,
                "natureName": nature_name,
                "leaderName": leader_name,
                "serviceLicence": item.get("serviceLicence", ""),
                "limitAccess": item.get("limitAccess", ""),
                "contentTypeName": item.get("contentTypeName", ""),
                "updateRecordTime": item.get("updateRecordTime", ""),
                "domainId": item.get("domainId"),
                "mainId": item.get("mainId"),
                "serviceId": item.get("serviceId"),
                "total": data["params"].get("total", 0),
                "icp_api": icp_api_info,
            })
    return results


def _registrable_domain(host: str) -> str:
    """子域名 → 可注册主域（MIIT 备案库只索引主域，子域直接查必空）。

    实测：qq.com → 粤B2-20090059；mail.qq.com → 0 条。
    常见二级后缀（com.cn/net.cn/...）取三段，其余取两段。
    """
    host = (host or "").strip().lower()
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    second_level = {
        "com", "net", "org", "gov", "edu", "ac", "co",
    }
    second_tlds = {
        f"{a}.{b}"
        for a in second_level
        for b in ("cn", "jp", "uk", "hk", "tw", "au", "kr", "sg")
    }
    tail2 = ".".join(labels[-2:])
    if tail2 in second_tlds:
        return ".".join(labels[-3:])
    return tail2


def _is_ip(host: str) -> bool:
    import re
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host))


def query_icp_single(name: str) -> dict:
    """同步查询单个域名/IP 的 ICP 备案信息。"""
    try:
        with _miit_lock:
            raw = asyncio.run(_query_single_async(name))
        results = _parse_miit_results(raw, name)
        return {
            "code": raw.get("code", 500),
            "params": raw.get("params", {}),
            "results": results,
        }
    except Exception as e:
        logger.error("MIIT ICP 查询失败: %s → %s", name, e)
        return {"code": 500, "message": str(e), "results": []}


def query_icp_batch(hosts: list[str], concurrency: int = 3) -> list[dict]:
    """批量查询 IP/域名，返回格式兼容旧的 aizhan batch_query_icp。

    Returns:
        [{"ip": host, "results": [{"domain": ..., "icp": ..., ...}], "error": None}, ...]
    """
    if not hosts:
        return []

    semaphore = asyncio.Semaphore(concurrency)

    async def _query_one(host: str) -> dict:
        async with semaphore:
            try:
                base = _registrable_domain(host)
                raw = await _query_single_async(base)
                results = _parse_miit_results(raw, base)
                if base != host:
                    logger.debug("MIIT 子域归一: %s → %s", host, base)
                return {
                    "ip": host,
                    "queried_domain": base,
                    "results": results,
                    "error": None,
                }
            except Exception as e:
                logger.error("MIIT ICP 查询失败 [%s]: %s", host, e)
                return {"ip": host, "results": [], "error": str(e)}

    async def _batch():
        tasks = [_query_one(h) for h in hosts]
        return await asyncio.gather(*tasks)

    try:
        with _miit_lock:
            domain_results = asyncio.run(_batch())
        return list(domain_results)
    except Exception as e:
        logger.error("MIIT ICP 批量查询失败: %s", e)
        return [{"ip": h, "results": [], "error": str(e)} for h in hosts]


# ---------------------------------------------------------------------------
# 格式化输出（兼容旧的 format_output）
# ---------------------------------------------------------------------------

def format_output(all_results: list[dict], label: str = "") -> str:
    """格式化 ICP 查询结果。"""
    lines = [
        "=" * 70,
        f"模板: {label}" if label else "",
        f"ICP 备案查询结果（{time.strftime('%Y-%m-%d %H:%M:%S')}）",
        "数据源: MIIT 官方 API (ICP_Query)",
        "=" * 70,
    ]
    total_domains = 0
    total_icp = 0
    valid_count = 0

    for item in all_results:
        if item.get("error") or not item.get("results"):
            continue
        valid_count += 1
        lines.append(f"\n> {item['ip']}")
        for entry in item["results"]:
            domain = entry.get("domain") or "-"
            icp = entry.get("icp") or "-"
            unit = entry.get("unitName") or "-"
            nature = entry.get("natureName") or ""
            update_time = entry.get("updateRecordTime") or ""
            lines.append(f"  域名: {domain:<35s}  备案号: {icp}")
            lines.append(f"  {' ' * 5} 主办单位: {unit}")
            if nature:
                lines.append(f"  {' ' * 5} 单位性质: {nature}")
            if update_time:
                lines.append(f"  {' ' * 5} 审核时间: {update_time}")
            total_domains += 1
            if icp != "-":
                total_icp += 1

    lines += [
        "",
        "=" * 70,
        f"统计: 查询 {len(all_results)} 个 host | 有数据 {valid_count} | "
        f"域名 {total_domains} | 有备案号 {total_icp}",
        "=" * 70,
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 旧接口兼容别名
# ---------------------------------------------------------------------------

def batch_query_icp(hosts: list[str], concurrency: int = 3) -> list[dict]:
    """兼容旧 icp.batch_query_icp 调用。"""
    return query_icp_batch(hosts, concurrency)


def enrich_icp_with_api(all_results: list[dict]) -> list[dict]:
    """兼容旧接口 — MIIT API 已包含完整数据，无需额外补充。"""
    return all_results
