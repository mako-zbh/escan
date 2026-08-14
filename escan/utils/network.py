"""网络工具 — IP 校验、URL 解析"""

import os
import re
import shutil
from .. import config
from ..logging_config import get_logger


def is_ipv4(s: str) -> bool:
    """校验字符串是否为合法 IPv4 地址。"""
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except (ValueError, TypeError):
        return False


def is_unsafe_proxy_host(host: str) -> bool:
    """判断主机名是否为不安全的代理目标（SSRF 防护）。

    阻断：回环（127.0.0.0/8、::1）、链路本地/云元数据（169.254.0.0/16、
    fe80::/10，含 169.254.169.254）、未指定（0.0.0.0/::）、组播、
    保留段，以及 localhost / *.localhost / *.local 主机名。

    放行：RFC1918 私网（10/8、172.16/12、192.168/16）与 IPv6 ULA ——
    局域网代理是代理池的合法使用场景；需要更严格策略时在此收紧。

    非 IP 字面量的域名返回 False；调用方应知晓存在 DNS 重绑定残余风险。
    """
    import ipaddress

    host = (host or "").strip().lower()
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False  # 域名：不做解析判定
    return (
        addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
        or addr.is_reserved
    )


def validate_proxy_url(url: str) -> str | None:
    """校验代理 URL 的格式与安全性，返回错误信息；合法时返回 None。

    用于 Web 代理测试接口的 SSRF 防护：仅接受 http/https 且主机
    非不安全目标（见 is_unsafe_proxy_host）。
    """
    from urllib.parse import urlsplit

    if not url or not url.strip():
        return "代理地址为空"
    parts = urlsplit(url.strip())
    if parts.scheme.lower() not in ("http", "https"):
        return f"仅支持 http/https 代理，收到: {parts.scheme or '(无 scheme)'}"
    if not parts.hostname:
        return "代理地址缺少主机名"
    if is_unsafe_proxy_host(parts.hostname):
        return f"拒绝不安全的目标地址: {parts.hostname}"
    return None


def extract_host_port(url: str) -> tuple[str, str, int]:
    """从 URL 中提取 (scheme, hostname, port)。

    >>> extract_host_port("https://example.com:8443/path")
    ('https', 'example.com', 8443)
    >>> extract_host_port("192.168.1.1:8080")
    ('http', '192.168.1.1', 8080)
    """
    if "://" not in url:
        url = f"http://{url}"

    scheme = url.split("://")[0].lower()
    host_part = url.split("://")[1].split("/")[0]

    if ":" in host_part:
        host, port_str = host_part.rsplit(":", 1)
        port = int(port_str)
    else:
        host = host_part
        port = 443 if scheme == "https" else 80

    return scheme, host, port


def find_nuclei() -> str:
    """定位 nuclei 二进制路径，兼容 Windows/Linux/macOS。

    查找顺序：
    1. NUCLEI_PATH 环境变量（.env.local）
    2. 系统 PATH
    3. 常见安装位置（go install 默认路径）
    """
    import sys

    nuclei_path = config.get("NUCLEI_PATH")
    if nuclei_path:
        path = nuclei_path
        if sys.platform == "win32" and not path.lower().endswith(".exe"):
            if os.path.isfile(path + ".exe"):
                path += ".exe"
        if os.path.isfile(path):
            return path
        import logging as _logging
        _logging.getLogger(__name__).warning(
            "NUCLEI_PATH 指向的文件不存在 (%s)，尝试系统 PATH...", path
        )

    # 系统 PATH
    found = shutil.which("nuclei")
    if found:
        return found

    # 常见安装位置
    candidates = []
    if sys.platform == "win32":
        home = os.environ.get("USERPROFILE", "")
        candidates = [
            os.path.join(home, "go", "bin", "nuclei.exe"),
        ]
    else:
        home = os.environ.get("HOME", "")
        candidates = [
            os.path.join(home, "go", "bin", "nuclei"),
            os.path.join(home, ".local", "bin", "nuclei"),
            "/usr/local/bin/nuclei",
        ]

    for c in candidates:
        if os.path.isfile(c):
            return c

    raise FileNotFoundError(
        "无法找到 nuclei 二进制。\n"
        "请将 nuclei 加入 PATH，或设置 NUCLEI_PATH 环境变量（.env.local）。\n"
        "安装: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    )


def _strip_markdown_fence(content: str) -> str:
    """去掉可能的 markdown 代码块包裹（````yaml ... ```）。"""
    content = content.strip()
    if content.startswith("```"):
        # 去掉首行的 ```yaml 或 ```
        lines = content.split("\n")
        if lines[0].startswith("```"):
            lines = lines[1:]
        # 去掉末行的 ```
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        content = "\n".join(lines)
    return content


_TAGS_LINE_RE = re.compile(r'^\s*tags\s*:\s*(.+)', re.MULTILINE)


def _extract_tags_by_regex(content: str) -> str | None:
    """当 PyYAML 解析失败时，用正则降级提取 tags 行。"""
    m = _TAGS_LINE_RE.search(content)
    if not m:
        return None
    raw = m.group(1).strip()

    # 去掉首尾配对引号
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
        raw = raw[1:-1]

    # 处理 YAML 转义：\\" → ", \\' → '
    raw = raw.replace('\\"', '"').replace("\\'", "'")

    return raw if raw else None


_ID_LINE_RE = re.compile(r'^id\s*:\s*(.+)', re.MULTILINE)


def extract_yaml_id(filepath: str) -> str | None:
    """从 Nuclei YAML 模板提取 id 字段。先 PyYAML，失败则正则降级。"""
    import yaml

    with open(filepath, encoding="utf-8") as f:
        content = f.read()

    try:
        doc = yaml.safe_load(content)
        if isinstance(doc, dict) and isinstance(doc.get("id"), str):
            return doc["id"].strip()
    except yaml.YAMLError:
        pass

    # 正则降级
    clean = _strip_markdown_fence(content)
    m = _ID_LINE_RE.search(clean)
    if m:
        raw = m.group(1).strip()
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ('"', "'"):
            raw = raw[1:-1]
        return raw if raw else None
    return None


def _looks_like_fofa_query(tags: str) -> bool:
    """快速判断 tags 值是 FOFA 查询语法还是系统指纹。

    FOFA 语法特征：包含 = 或 "（如 app="nginx"）
    系统指纹特征：纯小写+连字符（如 bigant-im）
    """
    return "=" in tags or '"' in tags or "'" in tags


def extract_tags_from_yaml(filepath: str) -> str | None:
    """从 Nuclei YAML 模板提取 FOFA 查询语法。

    新版逻辑：
    1. 读取 info.tags（现为系统指纹）和 id
    2. 如果 tags 仍为旧格式（含 = 或 " 等 FOFA 语法），兼容处理
    3. 否则从 FOFA store 查询（按 template_id → fingerprint 顺序）
    """
    import yaml
    from .fofa_store import get_fofa_by_template_id, get_fofa_by_fingerprint

    with open(filepath, encoding="utf-8") as f:
        content = f.read()

    template_id = None
    fingerprint = None

    # 1. 尝试 PyYAML 标准解析
    try:
        doc = yaml.safe_load(content)
    except yaml.YAMLError:
        doc = None

    if isinstance(doc, dict):
        template_id = doc.get("id")
        if isinstance(template_id, str):
            template_id = template_id.strip()

        info = doc.get("info", {})
        if isinstance(info, dict):
            tags = info.get("tags")
            if tags is not None:
                if isinstance(tags, str):
                    tags = tags.strip()
                    # 旧格式兼容：tags 仍为 FOFA 语法
                    if _looks_like_fofa_query(tags):
                        return _normalize_fofa_query(tags)
                    fingerprint = tags
                elif isinstance(tags, list):
                    # 列表格式 → 取第一个元素作为指纹
                    for t in tags:
                        s = str(t).strip()
                        if s and not _looks_like_fofa_query(s):
                            fingerprint = s
                            break

    # 2. PyYAML 失败或未提取到 tags → 正则降级
    if fingerprint is None and template_id is None:
        clean_content = _strip_markdown_fence(content) if doc is None else content
        raw_tags = _extract_tags_by_regex(clean_content)
        if raw_tags:
            if _looks_like_fofa_query(raw_tags):
                return _normalize_fofa_query(raw_tags)
            fingerprint = raw_tags
        raw_id = extract_yaml_id(filepath)
        if raw_id and template_id is None:
            template_id = raw_id

    # 3. 指纹模式：从 FOFA store 查询
    #    store 里的查询也过一遍 _normalize_fofa_query 清洗（HTML 标签、
    #    转义引号、== 等），防止历史脏数据直接打到 FOFA 报语法错误
    if template_id:
        fofa = get_fofa_by_template_id(template_id)
        if fofa:
            normalized = _normalize_fofa_query(fofa)
            if normalized:
                return normalized

    if fingerprint:
        fofa = get_fofa_by_fingerprint(fingerprint)
        if fofa:
            normalized = _normalize_fofa_query(fofa)
            if normalized:
                return normalized

    return None


# FOFA 字段操作符模式，用于区分合法查询和分类标签
_FOFA_FIELD_RE = re.compile(
    r'(?:^|[|&()\s])('
    r'body|title|header|cert|domain|host|ip|port|protocol|server'
    r'|country|region|city|os|app|banner|base_protocol|icon_hash'
    r'|product|product_version|icp|asn|org'
    r')\s*[=!]',
    re.IGNORECASE,
)

# 逗号分隔的纯标识符（分类标签，非 FOFA 查询）
_TAG_LIST_RE = re.compile(r'^[a-zA-Z0-9\-_.]+(\s*,\s*[a-zA-Z0-9\-_.]+)*$')

# 完整引号包裹（FOFA 全局字符串搜索）
_QUOTED_RE = re.compile(r'^["\'].*["\']$')


def _escape_semicolons_in_field_values(query: str) -> str:
    """将 FOFA 字段值内的 ; 替换为 %3B，防止 FOFA 误解析为子查询分隔符。

    正确处理值内的转义引号 (\")，不会提前截断。
    """
    def _replace(m: re.Match) -> str:
        field = m.group(1)
        quote = m.group(2)
        value = m.group(3).replace(";", "%3B")
        return f'{field}={quote}{value}{quote}'

    # 匹配 field="value" 或 field='value'，正确处理值内的 \"
    # (?:(?!\2|\\\2).|\\.)*  = 非闭合引号字符 或 转义序列
    return re.sub(
        r'(body|title|header|cert|domain|host|app|banner|protocol|server'
        r'|product|icp|org)'
        r'\s*=\s*'
        r'(["\'])'
        r'((?:(?!\2|\\\2).|\\.)*)'
        r'\2',
        _replace,
        query,
        flags=re.IGNORECASE,
    )


def _sanitize_fofa_query(query: str) -> str:
    """清洗 FOFA 查询中的常见脏数据（从网页复制粘贴混入的）。

    - HTML 标签污染（<font>/<span> 等富文本）→ 剥离标签
    - 内嵌转义引号 \\" / \\' → 转为单引号 '（FOFA 不支持反斜杠转义，
      body="...\\"x" 会让引号提前闭合，破坏语法）

    在 _normalize_fofa_query 最前面调用，确保所有来源（模板 tags、
    FOFA store、手动输入）的查询都经过清洗。
    """
    if not query:
        return query
    # 1. 剥离 HTML 标签（<font style="...">, </font>, <span> 等）
    if "<" in query and ">" in query:
        query = re.sub(r"<[^>]+>", "", query).strip()
    # 2. 转义引号 → 单引号（FOFA 值内嵌套用单引号合法）
    if '\\"' in query or "\\'" in query:
        query = query.replace('\\"', "'").replace("\\'", "'")
    return query


def _normalize_fofa_query(tags: str) -> str | None:
    """将 tags 值标准化为合法的 FOFA 查询语法。

    - 含 FOFA 字段操作符（body=, title= 等） → 修正后返回
    - 引号包裹的搜索字符串（如 "D-Link-DIR"） → 原样返回
    - 逗号分隔的分类标签（cve,sqli） → 转为 body="cve" || body="sqli"
    - 空白标签 → 返回 None
    - 纯文本（BMC Footprints） → 包装为 body="..." 查询
    """
    if not tags or not tags.strip():
        return None

    tags = tags.strip()

    # 空引号或占位文本
    if tags in ('""', "''", "暂无", "无", "null", "NULL", "暂无FOFA"):
        return None

    # 清洗脏数据（HTML 标签、转义引号）—— 所有查询统一过这道防线
    tags = _sanitize_fofa_query(tags)
    if not tags:
        return None

    # 修正常见 FOFA 语法错误：== → =
    _DOUBLE_EQ_RE = re.compile(
        r'(body|title|header|cert|domain|host|ip|port|protocol|server'
        r'|country|region|city|os|app|banner|base_protocol|icon_hash'
        r'|product|product_version|icp|asn|org'
        r')\s*==',
        re.IGNORECASE,
    )
    if _DOUBLE_EQ_RE.search(tags):
        tags = _DOUBLE_EQ_RE.sub(r'\1=', tags)

    # 已包含 FOFA 字段操作符，是合法查询
    if _FOFA_FIELD_RE.search(tags):
        # 转义字段值内的 ; 防止 FOFA 误解析为子查询分隔符
        return _escape_semicolons_in_field_values(tags)

    # 完整引号包裹的搜索字符串
    if _QUOTED_RE.match(tags):
        return tags

    # 逗号分隔的分类标签 → 转为 || 分隔的 body 查询
    if "," in tags and _TAG_LIST_RE.match(tags):
        parts = [p.strip().strip('"').strip("'") for p in tags.split(",") if p.strip()]
        if not parts:
            return None
        if len(parts) == 1:
            return f'body="{parts[0]}"'
        return " || ".join(f'body="{p}"' for p in parts)

    # 包含空格或含有内层引号 → 用 FOFA 全局搜索包裹
    if " " in tags or '"' in tags:
        # 内层双引号会破坏 FOFA 语法，移除后包裹
        clean = tags.replace('"', '')
        return f'"{clean}"'

    # 单个关键字 → 包装为 body 查询
    return f'body="{tags}"'


# 已知的二级+TLD 后缀（.com.cn, .co.uk 等），用于提取主域名
_MULTI_PART_TLDS = frozenset({
    # 中国
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "mil.cn",
    "ac.cn", "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn",
    "gz.cn", "gx.cn", "ha.cn", "hb.cn", "he.cn", "hi.cn", "hk.cn",
    "hl.cn", "hn.cn", "jl.cn", "js.cn", "jx.cn", "ln.cn", "mo.cn",
    "nm.cn", "nx.cn", "qh.cn", "sc.cn", "sd.cn", "sh.cn", "sn.cn",
    "sx.cn", "tj.cn", "tw.cn", "xj.cn", "xz.cn", "yn.cn", "zj.cn",
    # 香港/澳门/台湾
    "com.hk", "net.hk", "org.hk", "gov.hk", "edu.hk",
    "com.mo", "net.mo", "org.mo", "gov.mo", "edu.mo",
    "com.tw", "net.tw", "org.tw", "gov.tw", "edu.tw",
    # 其他常见
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
    "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ed.jp",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.br", "net.br", "org.br", "gov.br",
    "co.kr", "or.kr", "ne.kr", "go.kr", "re.kr",
    "com.sg", "net.sg", "org.sg", "gov.sg", "edu.sg",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.mx", "net.mx", "org.mx", "gob.mx",
    "co.il", "org.il", "net.il", "gov.il", "ac.il",
    "com.ru", "net.ru", "org.ru", "gov.ru",
})


def get_main_domain(host: str) -> str:
    """从主机名中提取主域名（用于 ICP 备案查询）。

    >>> get_main_domain("www.qq.com")
    'qq.com'
    >>> get_main_domain("szshort.weixin.qq.com")
    'qq.com'
    >>> get_main_domain("example.com.cn")
    'example.com.cn'
    >>> get_main_domain("www.example.com.cn")
    'example.com.cn'
    >>> get_main_domain("192.168.1.1")
    '192.168.1.1'
    """
    if is_ipv4(host):
        return host

    # 去掉端口
    host = host.split(":")[0].lower()

    parts = host.split(".")

    if len(parts) <= 2:
        return host

    # 检查最后 2 个部分是否为已知二级 TLD (如 com.cn)
    tld2 = ".".join(parts[-2:])
    if tld2 in _MULTI_PART_TLDS:
        if len(parts) <= 3:
            return host
        return ".".join(parts[-3:])

    # 普通 TLD：返回最后 2 个部分
    return ".".join(parts[-2:])


def load_targets(filepath: str) -> list[str]:
    """读取目标列表文件，跳过空行和 # 注释行。"""
    lines = []
    with open(filepath, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                lines.append(line)
    return lines
