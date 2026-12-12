"""Hunter 资产查询 — 奇安信鹰图平台，支持官方 API key 和代理 Cookie 两种模式。

优先级：HUNTER_API_KEY（官方 API）> HUNTER_PROXY_COOKIE（代理接口）

查询语法自动从 FOFA 翻译为 Hunter 兼容格式。
"""

import base64
import random
import re
import threading
import time

import requests

from .. import config
from ..config import HUNTER_API, HUNTER_PROXY_API
from ..logging_config import get_logger
from ..utils.proxy import get_proxy, proxy_guard
from ..utils.retry import retry
from .fofa import FofaAsset, _parse_url_parts

logger = get_logger("pipeline.hunter")

# HTTP 连接复用（与 fofa._SESSION 同型；官方 API 与代理接口共用）
_SESSION = requests.Session()

# ---------------------------------------------------------------------------
# 查询节流：进程内全局最小间隔 + 随机抖动（与 fofa._throttle_fofa 同型）。
# Hunter 官方 API 配额按 key 计费、代理接口有动态频控；step1 跨模板并行时
# 若无全局间隔，多路并发只会换来 429 重试风暴。运行时读取，热重载生效。
# ---------------------------------------------------------------------------
_rate_lock = threading.Lock()
_last_query_ts = 0.0


def _throttle_hunter() -> None:
    """查询前节流：保证相邻查询最小间隔（HUNTER_DELAY，默认 3.0s）+ 抖动。

    - 首个查询不等待；
    - 间隔 = max(0, HUNTER_DELAY - 距上次查询时长) + uniform(0, HUNTER_DELAY*0.6)
    - HUNTER_DELAY <= 0 时完全禁用。
    """
    delay = config.getfloat("HUNTER_DELAY", "3.0")
    if delay <= 0:
        return
    global _last_query_ts
    with _rate_lock:
        now = time.monotonic()
        wait = delay - (now - _last_query_ts)
        _last_query_ts = now + max(wait, 0.0)
    if wait > 0:
        jitter = random.uniform(0, delay * 0.6)
        time.sleep(wait + jitter)

# FOFA → Hunter 字段名映射
_FIELD_MAP = {
    "body": "web.body",
    "title": "web.title",
    "header": "header",
    "domain": "domain",
    "port": "port",
    "protocol": "protocol",
    "server": "header",
    "cert": "cert",
    "country": "country",
    "ip": "ip",
    "banner": "web.body",
    "icp": "icp",
}

# Hunter 值内部不能包含这些模式（会被误解析为操作符/注释符）
_HUNTER_UNSAFE_VALUE_RE = re.compile(r'"[^"]*(?:=\s*[($]|\$\(|#\w)[^"]*"')


def _use_official_api() -> bool:
    return bool(config.get("HUNTER_API_KEY"))


def _parse_hunter_components(raw: object) -> list[str] | None:
    """Hunter 官方 API 的 component 字段 → 组件名列表（升序去重，无证据返回 None）。

    component 形如 [["组件名", "版本"], ...]；版本不参与指纹——同组件不同版本
    视为同一指纹（严格查重口径：无确凿差异不判异）。兼容字符串元素与脏数据。
    """
    if not raw or not isinstance(raw, (list, tuple)):
        return None
    names: set[str] = set()
    for c in raw:
        if isinstance(c, str) and c.strip():
            names.add(c.strip())
        elif isinstance(c, (list, tuple)) and c and isinstance(c[0], str) and c[0].strip():
            names.add(c[0].strip())
    if not names:
        return None
    return sorted(names)


def _is_hunter_safe_term(term: str) -> bool:
    """检查单个查询 term 的值是否兼容 Hunter 解析器。"""
    return not _HUNTER_UNSAFE_VALUE_RE.search(term)


def translate_fofa_to_hunter(query: str) -> str:
    """将 FOFA 查询语法翻译为 Hunter 兼容语法。

    1. 字段名映射：body → web.body, title → web.title ...
    2. 过滤含 Hunter 不兼容字符的查询片段
    3. 如果所有片段都被过滤，返回简化后的基础查询
    """
    if re.search(r"\bweb\.(body|title)\b", query, re.IGNORECASE):
        return query

    def _replace_field(match):
        fofa_field = match.group(1)
        hunter_field = _FIELD_MAP.get(fofa_field)
        if hunter_field is not None:
            return f"{hunter_field}="
        return match.group(0)

    translated = re.sub(
        r"\b(" + "|".join(map(re.escape, _FIELD_MAP)) + r")=",
        _replace_field,
        query,
    )

    terms = re.split(r"\s*\|\|\s*", translated)
    safe_terms = []
    dropped = False

    for term in terms:
        sub_terms = re.split(r"\s*&&\s*", term)
        safe_sub = [st for st in sub_terms if _is_hunter_safe_term(st)]

        if len(safe_sub) == len(sub_terms):
            safe_terms.append(term)
        elif safe_sub:
            safe_terms.append(" && ".join(safe_sub))
            dropped = True
        else:
            dropped = True

    if not safe_terms:
        logger.warning("Hunter 查询完全无法兼容，降级为 domain 搜索: %s", query[:80])
        return ""

    if dropped:
        result = " || ".join(safe_terms)
        logger.debug("Hunter 清理查询: %d → %d 片段", len(terms), len(safe_terms))
        return result

    return translated


def _query_official(query: str, size: int | None = None) -> list[FofaAsset]:
    """通过 Hunter 官方 API 查询，使用 API key 认证。"""
    if size is None:
        size = config.getint("HUNTER_SIZE", "100")
    hunter_query = translate_fofa_to_hunter(query)

    if not hunter_query:
        logger.warning("Hunter 查询为空（所有片段不兼容），返回空结果")
        return []

    query_b64 = base64.urlsafe_b64encode(hunter_query.encode("utf-8")).decode("utf-8")

    # Hunter 对 page_size 有下限要求（实测 <10 返回「页大小不合法」），
    # 夹取到 [10, 20]：过小的 size 只多取少量资产，无副作用
    page_size = max(10, min(size, 20))
    page = 1
    seen: dict[tuple, FofaAsset] = {}

    while len(seen) < size:
        # 翻页间隔
        if page > 1:
            time.sleep(config.getfloat("HUNTER_DELAY", "3.0"))

        params = {
            "api-key": config.get("HUNTER_API_KEY"),
            "search": query_b64,
            "page": page,
            "page_size": page_size,
            "is_web": 1,
        }

        # 429 重试（指数退避）
        max_retries = 3
        data = None
        for attempt in range(max_retries):
            proxies = get_proxy(config.getbool("PROXY_ENABLED_HUNTER"))
            try:
                with proxy_guard(proxies):
                    resp = _SESSION.get(HUNTER_API, params=params, timeout=30,
                                        proxies=proxies)
                resp.raise_for_status()
                data = resp.json()
                if data.get("code") == 429:
                    wait = config.getfloat("HUNTER_RETRY_DELAY", "10.0") * (2 ** attempt)
                    logger.warning("Hunter 429 限流，等待 %.0fs 后重试 (%d/%d)", wait, attempt + 1, max_retries)
                    time.sleep(wait)
                    continue
                if data.get("code") != 200:
                    raise RuntimeError(
                        f"Hunter API 错误 ({data.get('code')}): {data.get('message', '未知错误')}"
                    )
                break  # 成功
            except requests.HTTPError as e:
                if e.response is not None and e.response.status_code == 429:
                    wait = config.getfloat("HUNTER_RETRY_DELAY", "10.0") * (2 ** attempt)
                    logger.warning("Hunter HTTP 429 限流，等待 %.0fs 后重试 (%d/%d)", wait, attempt + 1, max_retries)
                    time.sleep(wait)
                    continue
                raise

        if data is None:
            raise RuntimeError(f"Hunter API 429 重试 {max_retries} 次后仍失败")

        arr = data.get("data", {}).get("arr", [])
        if not arr:
            break

        for item in arr:
            url = item.get("url", "")
            if not url:
                continue
            scheme = "https" if url.startswith("https://") else "http"
            host_part = url.split("://")[1].split("/")[0] if "://" in url else url.split("/")[0]
            if ":" in host_part:
                host, port_str = host_part.rsplit(":", 1)
                try:
                    port = int(port_str)
                except ValueError:
                    port = 443 if scheme == "https" else 80
            else:
                host = host_part
                port = 443 if scheme == "https" else 80
            asset = FofaAsset(
                url=url, host=host, ip=item.get("ip"), port=port,
                title=item.get("web_title") or item.get("title"),
                components=_parse_hunter_components(item.get("component")),
                icp=(item.get("number") or "").strip() or None,
                scheme=scheme,
            )
            key = asset.dedup_key
            if key not in seen:
                seen[key] = asset

        total = data.get("data", {}).get("total", 0)
        if page * page_size >= total or page * page_size >= size:
            break
        page += 1

    result = list(seen.values())
    logger.info("Hunter 官方查询: %s... → %d 条", query[:60], len(result))
    return result


def _query_proxy(query: str, size: int | None = None) -> list[FofaAsset]:
    """通过代理接口查询 Hunter，使用 Cookie 认证。"""
    if size is None:
        size = config.getint("HUNTER_SIZE", "100")
    from urllib.parse import urlencode

    hunter_query = translate_fofa_to_hunter(query)
    if not hunter_query:
        return []

    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.7060.96 Safari/537.36",
        "Accept": "application/json, text/javascript, */*; q=0.01",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Cookie": config.get("HUNTER_PROXY_COOKIE"),
    }

    body = urlencode({
        "search": hunter_query,
        "size": str(size),
    })

    proxies = get_proxy(config.getbool("PROXY_ENABLED_HUNTER"))
    max_rate_limit_retries = 3
    for rate_attempt in range(max_rate_limit_retries + 1):
        with proxy_guard(proxies):
            resp = _SESSION.post(
                HUNTER_PROXY_API,
                data=body,
                headers=headers,
                timeout=180,
                proxies=proxies,
            )
        resp.raise_for_status()
        result = resp.json()

        if result.get("error"):
            errmsg = result.get("errmsg", "未知错误")
            # 解析 "请等待 N 秒" 限流提示并精确等待（与 fofa 代理同策略）
            m = re.search(r'请等待\s*(\d+)\s*秒', errmsg)
            if m and rate_attempt < max_rate_limit_retries:
                wait_sec = int(m.group(1))
                logger.warning(
                    "Hunter 代理频率限制，等待 %ds 后重试 (第 %d/%d 次)",
                    wait_sec, rate_attempt + 1, max_rate_limit_retries,
                )
                time.sleep(wait_sec)
                continue
            raise RuntimeError(f"Hunter 代理接口错误: {errmsg}")
        break
    else:
        raise RuntimeError("Hunter 代理接口错误: 频率限制重试次数耗尽")

    # 代理接口返回 results 格式: [["host", "ip", "port", ...], ...]
    seen: dict[tuple, FofaAsset] = {}
    for row in result.get("results", []):
        if not row:
            continue
        raw_host = row[0] or ""
        ip = row[1] if len(row) > 1 else None
        raw_port = row[2] if len(row) > 2 else None
        try:
            fofa_port = int(raw_port) if raw_port not in (None, "") else None
        except (ValueError, TypeError):
            fofa_port = None

        if not raw_host.startswith(("http://", "https://")):
            raw_host = f"http://{raw_host}"

        scheme, hostname, url_port = _parse_url_parts(raw_host)
        # 优先使用 FOFA 返回的 port，其次从 URL 解析，最后用默认值
        port = fofa_port if fofa_port is not None else url_port
        if port is None:
            port = 443 if scheme == "https" else 80

        url = f"{scheme}://{hostname}:{port}"
        asset = FofaAsset(
            url=url, host=hostname, ip=ip, port=port,
            scheme=scheme,
        )
        key = asset.dedup_key
        if key not in seen:
            seen[key] = asset

    result = list(seen.values())
    logger.info("Hunter 代理查询: %s... → %d 条", query[:60], len(result))
    return result


def query_hunter(query: str, size: int | None = None,
                label: str = "") -> list[FofaAsset]:
    """查询 Hunter 资产，返回去重后的 FofaAsset 列表。

    自动选择模式：HUNTER_API_KEY 存在 → 官方 API，否则 → 代理接口。
    自动将 FOFA 语法翻译为 Hunter 语法，过滤不兼容片段。
    HUNTER_ICP_ONLY 开启时追加 `icp.number="*"`，仅保留有备案的资产
    （整体括号包住再与，避免与翻译结果中的 || 优先级混淆）。
    label: 可选模板名，错误日志附带。

    与 query_fofa 对齐：整体带指数退避重试（瞬态网络错误）。
    """
    try:
        if config.getbool("HUNTER_ICP_ONLY", "1"):
            query = f'({query}) && icp.number="*"'
        _throttle_hunter()
        if _use_official_api():
            return _query_official(query, size)
        return _query_proxy(query, size)
    except Exception as e:
        if label:
            logger.error("Hunter 查询失败 [%s]: %s... → %s", label, query[:60], e)
        raise


query_hunter = retry(max_retries=2, base_delay=2.0)(query_hunter)


def query_hunter_multiple(queries: list[str], size: int | None = None,
                         label: str = "") -> list[FofaAsset]:
    """批量查询多条 Hunter 语句，按去重键合并。label: 可选模板名。"""
    seen: dict[tuple, FofaAsset] = {}
    for i, query in enumerate(queries):
        if i > 0:
            time.sleep(config.getfloat("HUNTER_DELAY", "3.0"))
        try:
            assets = query_hunter(query, size, label=label)
            logger.info("Hunter 查询: %s... → %d 条", query[:60], len(assets))
            for a in assets:
                key = a.dedup_key
                if key not in seen:
                    seen[key] = a
        except Exception as e:
            logger.error("Hunter 查询失败 [%s]: %s... → %s", label or "-", query[:60], e)

    merged = list(seen.values())
    logger.info("Hunter 批量查询完成: %d 条查询 → %d 条去重资产", len(queries), len(merged))
    return merged
