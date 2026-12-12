"""FOFA 资产查询 — 支持官方 API key 和代理 cookie 两种模式。

优先级：FOFA_KEY（官方 API）> FOFA_PROXY_COOKIE（代理接口）
"""

from __future__ import annotations

import base64
import random
import re
import threading
import time
from dataclasses import dataclass

import requests

from .. import config
from ..logging_config import get_logger
from ..utils.proxy import get_proxy, proxy_guard
from ..utils.retry import retry
from .icp.ratelimit import CircuitBreaker

# 官方 API 连接复用：模块级 Session 复用 TCP/TLS 连接池（代理路径的 _proxy_session
# 独立存在，因其管理授权 Cookie，两者互不污染）。超时/重试/proxy_guard 语义不变。
_SESSION = requests.Session()

logger = get_logger("pipeline.fofa")

# ---------------------------------------------------------------------------
# 查询节流：进程内全局最小间隔 + 随机抖动
# FOFA 代理对高频连打（同秒内多次查询）会触发反爬，直接掐断连接。
# 所有查询路径（categorized / incremental / search）共用同一节流器。
# ---------------------------------------------------------------------------
_rate_lock = threading.Lock()
_last_query_ts = 0.0


def _throttle_fofa() -> None:
    """查询前节流：保证相邻查询最小间隔（FOFA_DELAY）+ 随机抖动。

    - 首个查询不等待；
    - 间隔 = max(0, FOFA_DELAY - 距上次查询时长) + uniform(0, FOFA_DELAY*0.6)
    - FOFA_DELAY <= 0 时完全禁用（直连官方 API 且自认可控时可关）
    """
    delay = config.getfloat("FOFA_DELAY", "2.5")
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


# ---------------------------------------------------------------------------
# 连接失败熔断：连续 N 次连接级失败（断连/重置）说明已进入代理 WAF 封禁
# 窗口。此时继续重试会不断刷新封禁计时，应等待冷却结束再恢复。
# 实现收敛于 icp/ratelimit.py（CircuitBreaker）；FOFA 代理端点持有独立
# 实例 —— 与 ICP 补全（icp_enrich）的熔断状态互不共享。
# ---------------------------------------------------------------------------
_breaker = CircuitBreaker(
    max_fails=2,
    cooldown_key="FOFA_COOLDOWN",
    default_cooldown=300.0,
    trip_message=(
        "FOFA 代理连续 %d 次连接失败，进入熔断冷却 %.0fs"
        "（避免在 WAF 封禁窗口内连打刷新封禁计时）"
    ),
    wait_message="FOFA 熔断冷却中，等待 %.0fs 后恢复查询...",
    log=logger,
)

# 兼容别名：模块级函数名绑定到独立实例（调用方与测试零改动）
_note_conn_failure = _breaker.note_failure
_note_conn_success = _breaker.note_success
_wait_circuit = _breaker.wait_cooldown


@dataclass
class FofaAsset:
    """FOFA 查询返回的单条资产。"""
    url: str               # 完整 URL（由 host 字段构造）
    host: str              # FOFA 返回的 host 字段（IP 或域名，可能含端口）
    ip: str | None = None  # FOFA 返回的直接 IP
    port: int = 80            # 端口号（构造时已归一化，始终为 int）
    title: str | None = None  # 页面标题
    fid: str | None = None   # FOFA 指纹 ID
    icp: str | None = None   # ICP 备案号（官方 API fields 带 icp 时才有）
    components: list[str] | None = None  # 技术组件指纹（hunter 官方 API 才有；约定升序去重）
    scheme: str = "http"
    query_used: str = ""

    @property
    def dedup_key(self) -> tuple[str, str, int]:
        """归一化去重键: (scheme, host, port)。"""
        return _normalize_dedup_key(self.scheme, self.host, self.port)


def _normalize_dedup_key(scheme: str, host: str, port: int | None) -> tuple[str, str, int]:
    """将 (scheme, host, port) 归一化为去重键。

    - scheme 小写，缺失默认 http
    - host 小写
    - port 归一化：http 默认 80，https 默认 443
    """
    scheme = (scheme or "http").lower()
    host = (host or "").lower().strip()
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _parse_url_parts(raw_host: str) -> tuple[str, str, int | None]:
    """从 FOFA host 字段解析 (scheme, hostname, port)。"""
    if raw_host.startswith("https://"):
        scheme = "https"
        host_part = raw_host[len("https://"):]
    elif raw_host.startswith("http://"):
        scheme = "http"
        host_part = raw_host[len("http://"):]
    else:
        scheme = "http"
        host_part = raw_host

    host_part = host_part.split("/")[0]
    if ":" in host_part:
        hostname, port_str = host_part.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            port = None
        return scheme, hostname, port
    return scheme, host_part, None


def _use_official_api() -> bool:
    return bool(config.get("FOFA_KEY"))


def _proxy_origin() -> str:
    """从 FOFA_API 推导站点 Origin（scheme://host）。"""
    from urllib.parse import urlparse
    parsed = urlparse(config.get("FOFA_API"))
    return f"{parsed.scheme}://{parsed.hostname}"


def _proxy_headers(extra: dict | None = None) -> dict:
    """构造代理请求通用头 —— 对齐真实浏览器请求特征（反爬检测）。

    实测（浏览器 DevTools）该代理会拦截特征不符的客户端：
    - Accept 必须是 text/html 系（AJAX 风格 application/json 会被掐断）
    - 不能带 X-Requested-With: XMLHttpRequest
    - 需带 Cache-Control / Upgrade-Insecure-Requests
    Cookie 由 requests.Session 管理，不在这里写死。
    """
    origin = _proxy_origin()
    h = {
        "User-Agent": ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/151.0.0.0 Safari/537.36 Edg/151.0.0.0"),
        "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
                   "image/avif,image/webp,image/apng,*/*;q=0.8,"
                   "application/signed-exchange;v=b3;q=0.7"),
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8,en-GB;q=0.7,en-US;q=0.6",
        "Cache-Control": "max-age=0",
        "Upgrade-Insecure-Requests": "1",
        "Origin": origin,
        # 会话级默认 Referer 保持授权页（fancypig 授权流程用）；
        # 查询类请求在各自函数内显式覆盖为 fofa1.php
        "Referer": f"{origin}/fofa-vip",
    }
    if extra:
        h.update(extra)
    return h


def _is_password_gate(text: str) -> bool:
    """识别 fancypig 页面加密的拦截页（命中需重新授权）。"""
    head = text[:2048].lower()
    return "pagepwd" in head or "fancypig" in head or "该页面已加密" in text[:2048]


# ---------------------------------------------------------------------------
# 代理会话管理 —— 复用 Cookie + 失效自动重授权
# ---------------------------------------------------------------------------

# 进程级单例 session：复用 mk_encrypt_* 授权 Cookie，避免每次查询都重新登录。
# fancypig 授权 Cookie 通常长期有效，只在服务端清理或换部署时才失效。
_proxy_session: requests.Session | None = None
_proxy_session_initialized: bool = False
_proxy_auth_lock = __import__("threading").Lock()


def _get_proxy_session() -> requests.Session:
    """获取（必要时初始化）代理会话。

    初始化时把 .env.local 里的 FOFA_PROXY_COOKIE 灌入会话，作为授权态起点；
    后续命中密码页时会触发 _auth_proxy_session() 重新授权。
    """
    global _proxy_session, _proxy_session_initialized
    with _proxy_auth_lock:
        if _proxy_session is None:
            sess = requests.Session()
            sess.headers.update(_proxy_headers())
            # 灌入配置中的 Cookie（可能是 mk_encrypt_* 授权态或 PHPSESSID）
            configured = config.get("FOFA_PROXY_COOKIE")
            if configured:
                for pair in configured.split(";"):
                    pair = pair.strip()
                    if "=" in pair:
                        k, v = pair.split("=", 1)
                        sess.cookies.set(k.strip(), v.strip())
            _proxy_session = sess
            _proxy_session_initialized = True
            logger.debug("FOFA 代理会话已初始化，已加载配置 Cookie（%d 个）", len(sess.cookies))
        return _proxy_session


def _reset_proxy_session() -> None:
    """重置会话（保留底层对象，清掉所有 Cookie）。"""
    global _proxy_session
    with _proxy_auth_lock:
        if _proxy_session is not None:
            _proxy_session.cookies.clear()


def _auth_proxy_session() -> bool:
    """模拟浏览器走 fancypig 页面加密授权流程（健壮版）。

    流程：清空旧 Cookie → GET 授权页 → POST pagepwd → 校验。
    - 清 Cookie：失效的 mk_encrypt_*/PHPSESSID 可能干扰服务端对 POST 的判定，
      导致「密码正确但仍返回拦截页」（历史线上问题）。
    - 授权路径双候选：FOFA_API 相对路径（function.php/fofa-vip）优先，
      origin 根路径（/fofa-vip）兜底 —— 两种部署形态都覆盖。

    需要 FOFA_PROXY_PAGEPWD 配置项（页面密码）。Returns: True 表示授权成功。
    """
    pagepwd = config.get("FOFA_PROXY_PAGEPWD")
    if not pagepwd:
        logger.error(
            "FOFA 代理会话失效（命中页面密码拦截），但 FOFA_PROXY_PAGEPWD 未配置，"
            "无法自动重新授权。请在 .env.local 配置 FOFA_PROXY_PAGEPWD=<页面密码>"
        )
        return False

    sess = _get_proxy_session()
    api = config.get("FOFA_API")
    origin = _proxy_origin()
    urls: list[str] = []
    if api:
        urls.append(api.rstrip("/") + "/fofa-vip")
    root_url = f"{origin}/fofa-vip"
    if root_url not in urls:
        urls.append(root_url)

    last_body = ""
    for attempt, url in enumerate(urls):
        if attempt == 0:
            # 清空旧 Cookie（含失效的授权态），从干净会话开始授权
            _reset_proxy_session()
        try:
            # 1) 先 GET 一次确保拿到 PHPSESSID（fancypig 需要 session 上下文）
            sess.get(url, allow_redirects=False, timeout=20)
            # 2) POST 页面密码完成授权（Referer 与授权页保持一致）
            resp = sess.post(url, data={"pagepwd": pagepwd},
                             allow_redirects=False, timeout=20,
                             headers={"Referer": url})
        except Exception as e:
            logger.error("FOFA 代理授权请求失败 (%s): %s", url, e)
            return False

        last_body = resp.text or ""
        if _is_password_gate(last_body):
            logger.warning(
                "FOFA 代理授权 POST %s 仍返回拦截页（%d 字节），尝试下一条授权路径",
                url, len(last_body))
            continue

        has_auth_cookie = any(k.lower().startswith("mk_encrypt")
                              for k in sess.cookies.keys())
        if has_auth_cookie:
            keys = [k for k in sess.cookies.keys()
                    if k.lower().startswith("mk_encrypt")]
            logger.info("FOFA 代理授权成功 (%s): %s", url, ", ".join(keys))
            pairs = "; ".join(f"{k}={sess.cookies.get(k)}" for k in keys)
            logger.info(
                "授权 Cookie 可固化到 .env.local 的 FOFA_PROXY_COOKIE 以减少重复授权: %s",
                pairs)
            return True

        # 非密码页但无 mk_encrypt_* Cookie：授权态不确定，放行查询由结果判定
        logger.warning("FOFA 代理授权响应无 mk_encrypt_* Cookie，授权态不确定（继续尝试查询）")
        return True

    logger.error(
        "FOFA 代理授权失败：所有授权路径均返回拦截页（长度=%d, body=%r）",
        len(last_body), last_body[:160])
    return False


def _parse_results(data: dict) -> list[FofaAsset]:
    """解析 API 返回的 results 为 FofaAsset 列表，按去重键去重。

    results 格式::

        [["host", "ip", "title", "port", ...], ...]

    fields 请求为 "host,ip,port,title,icp"，对应 row[0..4]。
    """
    seen: dict[tuple, FofaAsset] = {}
    for row in data.get("results", []):
        if not row:
            continue
        raw_host = row[0] or ""
        ip = row[1] if len(row) > 1 else None
        raw_port = row[2] if len(row) > 2 else None
        try:
            fofa_port = int(raw_port) if raw_port not in (None, "") else None
        except (ValueError, TypeError):
            fofa_port = None
        title = row[3] if len(row) > 3 else None
        icp = (row[4] or "").strip() if len(row) > 4 else None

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
            title=title, icp=icp or None, scheme=scheme,
        )
        key = asset.dedup_key
        if key not in seen:
            seen[key] = asset

    return list(seen.values())


# ---------------------------------------------------------------------------
# shenxd 代理（map.shenxd.top/fofa/fofa1.php）— HTML 表格接口
# 与 hacktwohub 代理协议完全不同：
#   - 请求体：query=<FOFA语句>&fofa_ts=<数量>（非 action=fofa_cx&fofa_yf=）
#   - 响应：  HTML 表格（非 JSON），每行 <td>序号</td><td><a href="URL">URL</a></td><td>IP</td><td>端口</td>
#   - 鉴权：  PHPSESSID + user_key Cookie，cookie 失效返回 302
# ---------------------------------------------------------------------------

# 表格行：<tr><td>序号</td><td><a href="URL" ...>URL</a></td><td>IP</td><td>端口</td></tr>
_HTML_ROW_RE = re.compile(
    r'<tr>\s*<td>\d+</td>\s*<td>(.*?)</td>\s*<td>(.*?)</td>\s*<td>(.*?)</td>\s*</tr>',
    re.S,
)
# alert 提示框（info/warning/danger），提取"共查询到 N 条结果"或错误信息
_HTML_ALERT_RE = re.compile(
    r'class="alert\s+alert-(\w+)"[^>]*>(.*?)</div>', re.S,
)


def _parse_html_table_results(html: str) -> list[FofaAsset]:
    """解析 shenxd 代理返回的 HTML 表格为 FofaAsset 列表。

    表格结构::

        <tr><td>1</td><td><a href="https://x.com">https://x.com</a></td><td>1.2.3.4</td><td>443</td></tr>

    返回的 FofaAsset 的 title/fid 为 None（该接口不提供）。
    """
    seen: dict[tuple, FofaAsset] = {}
    for url_cell, ip_cell, port_cell in _HTML_ROW_RE.findall(html):
        # URL 在 <a href="..."> 里，取不到则用 cell 文本
        url_match = re.search(r'href="([^"]+)"', url_cell)
        raw_url = (url_match.group(1) if url_match else re.sub(r"<[^>]+>", "", url_cell)).strip()
        ip = re.sub(r"<[^>]+>", "", ip_cell).strip() or None
        port_str = re.sub(r"<[^>]+>", "", port_cell).strip()
        if not raw_url:
            continue
        if not raw_url.startswith(("http://", "https://")):
            raw_url = f"http://{raw_url}"

        scheme, hostname, url_port = _parse_url_parts(raw_url)
        try:
            port = int(port_str) if port_str else (url_port if url_port is not None else (443 if scheme == "https" else 80))
        except ValueError:
            port = url_port if url_port is not None else (443 if scheme == "https" else 80)

        url = f"{scheme}://{hostname}:{port}"
        asset = FofaAsset(url=url, host=hostname, ip=ip, port=port, scheme=scheme)
        key = asset.dedup_key
        if key not in seen:
            seen[key] = asset

    return list(seen.values())


def _extract_html_alert(html: str) -> tuple[str | None, str | None]:
    """从 HTML 提取第一个 alert 提示，返回 (类型, 纯文本内容)。"""
    m = _HTML_ALERT_RE.search(html)
    if not m:
        return None, None
    kind = m.group(1)
    content = re.sub(r"<[^>]+>", "", m.group(2)).strip()
    return kind, content


def _detect_proxy_type() -> str:
    """根据 FOFA_API 特征自动识别代理类型。

    - shenxd（HTML 表格）：URL 含 fofa1.php / fofa2.php 等 .php 查询端点
    - hacktwohub（JSON + fancypig）：function.php / /fofa-vip 等（默认）
    """
    api = config.get("FOFA_API", "").lower()
    # shenxd 系列特征：fofaN.php（N 为数字）查询端点
    if re.search(r'/fofa\d*\.php', api):
        return "shenxd"
    return "hacktwohub"


def _query_shenxd(query: str, size: int | None = None) -> list[FofaAsset]:
    """通过 shenxd 代理（HTML 表格接口）查询。

    协议：POST query=<FOFA语句>&fofa_ts=<数量>，返回 HTML 表格。
    Cookie 失效时服务端返回 302（到登录页）。
    """
    if size is None:
        size = config.getint("FOFA_SIZE", "100")
    from urllib.parse import urlencode
    api_url = config.get("FOFA_API")
    sess = _get_proxy_session()

    max_rate_limit_retries = 3
    body = urlencode({"query": query, "fofa_ts": str(size)})

    for rate_attempt in range(max_rate_limit_retries + 1):
        proxies = get_proxy(config.getbool("PROXY_ENABLED_FOFA"))
        _wait_circuit()  # 处于熔断冷却期时先等冷却结束
        try:
            with proxy_guard(proxies):
                resp = sess.post(
                    api_url, data=body,
                    headers={"Content-Type": "application/x-www-form-urlencoded",
                             "Referer": f"{_proxy_origin()}/fofa/fofa1.php"},
                    timeout=180, proxies=proxies,
                    allow_redirects=False,
                )
        except requests.exceptions.ConnectionError:
            _note_conn_failure()
            raise
        _note_conn_success()
        text = resp.text or ""

        # cookie 失效：302 重定向到登录页
        if resp.is_redirect or resp.is_permanent_redirect:
            loc = resp.headers.get("Location", "?")
            raise RuntimeError(
                f"FOFA 代理(shenxd) 会话失效（302 → {loc}），请更新 FOFA_PROXY_COOKIE（PHPSESSID + user_key）"
            )

        # 非 HTML 响应：异常
        ctype = resp.headers.get("Content-Type", "")
        if "html" not in ctype.lower() and text.strip() and not text.lstrip().startswith("<"):
            snippet = text.strip().replace("\n", " ")[:120]
            raise RuntimeError(
                f"FOFA 代理(shenxd) 返回非 HTML（content-type={ctype}）| 响应片段: {snippet!r}"
            )

        resp.raise_for_status()

        # 检查 alert 错误提示（alert-danger / alert-warning 表示查询失败）
        kind, content = _extract_html_alert(text)
        if kind in ("danger", "warning") and content:
            # 频率限制类：尝试解析等待秒数重试
            m = re.search(r'请等待\s*(\d+)\s*秒', content)
            if m and rate_attempt < max_rate_limit_retries:
                wait_sec = int(m.group(1))
                logger.warning("FOFA 代理(shenxd) 频率限制，等待 %ds 后重试 (第 %d/%d 次)",
                               wait_sec, rate_attempt + 1, max_rate_limit_retries)
                time.sleep(wait_sec)
                continue
            raise RuntimeError(f"FOFA 代理(shenxd) 接口错误: {content[:200]}")

        assets = _parse_html_table_results(text)
        logger.info("FOFA 代理(shenxd) 查询: %s... → %d 条", query[:60], len(assets))
        return assets

    raise RuntimeError("FOFA 代理(shenxd) 接口错误: 频率限制重试次数耗尽")


def _query_official(query: str, size: int | None = None) -> list[FofaAsset]:
    """通过 FOFA 官方 API 查询，使用 API key 认证。

    GET https://fofa.info/api/v1/search/all
    """
    if size is None:
        size = config.getint("FOFA_SIZE", "100")
    qbase64 = base64.b64encode(query.encode()).decode()
    params = {
        "key": config.get("FOFA_KEY"),
        "qbase64": qbase64,
        "size": size,
        "fields": "host,ip,port,title,icp",
    }

    proxies = get_proxy(config.getbool("PROXY_ENABLED_FOFA"))
    _wait_circuit()
    try:
        with proxy_guard(proxies):
            resp = _SESSION.get(
                config.get("FOFA_OFFICIAL_API"),  # 运行时读取，热重载生效
                params=params, timeout=180, proxies=proxies,
            )
    except requests.exceptions.ConnectionError:
        _note_conn_failure()
        raise
    _note_conn_success()
    resp.raise_for_status()
    result = resp.json()

    if result.get("error"):
        errmsg = result.get("errmsg", "未知错误")
        raise RuntimeError(f"FOFA 官方 API 错误: {errmsg}")

    assets = _parse_results(result)
    logger.info("FOFA 官方查询: %s... → %d 条", query[:60], len(assets))
    return assets


def _post_query(query: str, size: int) -> tuple[requests.Response, str]:
    """向代理发送一次查询请求，返回 (response, 状态)。

    状态: "json" | "gate"(命中页面密码拦截页) | "redirect" | "empty" | "other"
    """
    from urllib.parse import urlencode
    body = urlencode({"action": "fofa_cx", "fofa_yf": query, "fofa_ts": str(size)})
    api_url = config.get("FOFA_API")
    sess = _get_proxy_session()
    proxies = get_proxy(config.getbool("PROXY_ENABLED_FOFA"))
    _wait_circuit()
    try:
        with proxy_guard(proxies):
            resp = sess.post(
                api_url, data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
                         "Referer": f"{_proxy_origin()}/fofa/fofa1.php"},
                timeout=180, proxies=proxies,
                allow_redirects=False,
            )
    except requests.exceptions.ConnectionError:
        _note_conn_failure()
        raise
    _note_conn_success()
    text = resp.text or ""
    ctype = resp.headers.get("Content-Type", "")
    first_char = text.lstrip()[:1]
    if "json" in ctype.lower() or first_char in "{[":
        return resp, "json"
    if _is_password_gate(text):
        return resp, "gate"
    if resp.is_redirect or resp.is_permanent_redirect:
        return resp, "redirect"
    if not text.strip():
        return resp, "empty"
    return resp, "other"


def _query_proxy(query: str, size: int | None = None) -> list[FofaAsset]:
    """通过代理接口查询，自动维护会话授权。

    会话策略：
    - 复用进程级 Session（含 mk_encrypt_* 授权 Cookie），避免每次查询都重新登录
    - 命中 fancypig 页面密码拦截页时，用 FOFA_PROXY_PAGEPWD 自动重新授权后重试一次
    """
    if size is None:
        size = config.getint("FOFA_SIZE", "100")
    auth_retried = False
    max_rate_limit_retries = 3
    for rate_attempt in range(max_rate_limit_retries + 1):
        resp, status = _post_query(query, size)
        text = resp.text or ""

        if status == "gate":
            # 命中页面密码拦截页：尝试自动重新授权后重试（只授权一次，避免循环）
            if not auth_retried:
                auth_retried = True
                logger.warning("FOFA 代理会话已失效（命中页面密码拦截），尝试重新授权...")
                if _auth_proxy_session():
                    continue  # 授权成功，重新查询
                # 授权失败：给出明确错误
                raise RuntimeError(
                    "FOFA 代理会话失效且自动授权失败（检查 FOFA_PROXY_PAGEPWD 是否正确）"
                )
            raise RuntimeError(
                "FOFA 代理重新授权后仍命中拦截页（页面密码可能已变更）"
            )

        if status != "json":
            # 兜底：非 JSON 且非密码页，给出可定位原因
            if status == "redirect":
                reason = f"被重定向（location={resp.headers.get('Location', '?')}）"
            elif status == "empty":
                reason = "代理返回空响应（会话失效或被拦截）"
            else:
                title = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
                hint = f"（标题: {title.group(1).strip()[:40]}）" if title else ""
                reason = f"代理返回非 JSON{hint}（content-type={resp.headers.get('Content-Type', '空')}）"
            snippet = text.strip().replace("\n", " ")[:120]
            raise RuntimeError(f"FOFA 代理接口异常: {reason} | 响应片段: {snippet!r}")

        resp.raise_for_status()
        result = resp.json()

        if result.get("error"):
            errmsg = result.get("errmsg", "未知错误")
            # 解析 "请等待 N 秒" 并精确等待
            m = re.search(r'请等待\s*(\d+)\s*秒', errmsg)
            if m and rate_attempt < max_rate_limit_retries:
                wait_sec = int(m.group(1))
                logger.warning(
                    "FOFA 代理频率限制，等待 %ds 后重试 (第 %d/%d 次)",
                    wait_sec, rate_attempt + 1, max_rate_limit_retries,
                )
                time.sleep(wait_sec)
                continue
            raise RuntimeError(f"FOFA 代理接口错误: {errmsg}")

        assets = _parse_results(result)
        logger.info("FOFA 代理查询: %s... → %d 条", query[:60], len(assets))
        return assets

    raise RuntimeError("FOFA 代理接口错误: 频率限制重试次数耗尽")


# 代理服务存在间歇性空响应/断连，重试次数与退避适当放宽
def _apply_icp_filter(assets: list[FofaAsset], *, official: bool) -> list[FofaAsset]:
    """FOFA_ICP_ONLY：仅保留返回了备案号（icp 字段非空）的资产。

    仅官方 API 返回 icp 字段，可精确过滤；代理接口（HTML/JSON 表格）
    不提供备案信息，无法判断 —— 提示走官方 API，原样返回不丢弃。
    """
    if not config.getbool("FOFA_ICP_ONLY", "1"):
        return assets
    if not official:
        logger.warning(
            "FOFA_ICP_ONLY 开启但当前走代理接口（不返回备案字段），无法过滤；"
            "建议配置 FOFA_KEY 走官方 API"
        )
        return assets
    kept = [a for a in assets if (a.icp or "").strip()]
    if len(kept) != len(assets):
        logger.info("FOFA 有备案筛选: %d → %d 条", len(assets), len(kept))
    return kept


@retry(max_retries=3, base_delay=3.0)
def query_fofa(query: str, size: int | None = None, label: str = "") -> list[FofaAsset]:
    """查询 FOFA 资产，返回去重后的 FofaAsset 列表。
    自动选择模式：FOFA_KEY 存在 → 官方 API，否则 → 代理接口。
    FOFA_ICP_ONLY 开启时仅保留有 ICP 备案的资产（仅官方 API 路径生效）。
    label: 可选模板名，错误日志附带。
    """
    if size is None:
        size = config.getint("FOFA_SIZE", "100")
    _throttle_fofa()  # 全局节流 + 随机抖动，抑制代理反爬（高频连打触发掐断）
    try:
        if _use_official_api():
            return _apply_icp_filter(_query_official(query, size), official=True)
        # 代理接口：按 FOFA_API 特征自动选择协议（shenxd HTML 表格 / hacktwohub JSON）
        if _detect_proxy_type() == "shenxd":
            return _apply_icp_filter(_query_shenxd(query, size), official=False)
        return _apply_icp_filter(_query_proxy(query, size), official=False)
    except Exception as e:
        if label:
            logger.error("FOFA 查询失败 [%s]: %s... → %s", label, query[:60], e)
        raise


def query_fofa_multiple(queries: list[str], size: int | None = None,
                         label: str = "") -> list[FofaAsset]:
    """批量查询多条 FOFA 语句，按去重键合并。label: 可选模板名。"""
    if size is None:
        size = config.getint("FOFA_SIZE", "100")
    seen: dict[tuple, FofaAsset] = {}
    for i, query in enumerate(queries):
        if i > 0:
            time.sleep(3.0)
        try:
            assets = query_fofa(query, size, label=label)
            logger.info("FOFA 查询: %s... → %d 条", query[:60], len(assets))
            for a in assets:
                key = a.dedup_key
                if key not in seen:
                    seen[key] = a
        except Exception as e:
            logger.error("FOFA 查询失败 [%s]: %s... → %s", label or "-", query[:60], e)

    merged = list(seen.values())
    logger.info("FOFA 批量查询完成: %d 条查询 → %d 条去重资产", len(queries), len(merged))
    return merged
