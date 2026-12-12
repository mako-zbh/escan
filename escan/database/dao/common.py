"""dao 包内共享件：统一 logger、行映射助手与列常量。

原 dao.py 拆包后各子模块共用的私有助手集中于此（Phase01 Wave3，D-08）。
"""

import re
from typing import Any

from ...logging_config import get_logger

# 包内统一 logger 名，保持拆包前后日志输出通道不变
logger = get_logger("database.dao")


def _ok(rowcount: int) -> bool:
    return rowcount > 0


def _asset_row(row: Any) -> dict:
    return dict(zip(
        ("asset_id", "template_id", "url", "host", "port", "scheme", "title", "engine", "discovered_at"), row
    ))


_ASSET_LIB_COLUMNS = (
    "host", "port", "scheme", "title", "fingerprints", "category", "engines",
    "icp_number", "icp_company", "icp_province", "icp_nature",
    "template_count", "url_count", "task_count", "vuln_count", "severity_max",
    "first_seen_at", "last_seen_at", "icp_checked_at",
)


def _row_to_asset(row: Any) -> dict:
    return dict(zip(_ASSET_LIB_COLUMNS, row))


# --- 资产指纹证据（主域提取 / 通用标题黑名单 / 严重度权重），SQL 与 Python 同源 ---

# 两级公有后缀（近似 PSL，仅覆盖本项目数据常见 TLD 形态，无第三方依赖）：
# 命中时主域取末三段，否则取末两段；IPv4 原样返回。
_ROOT_SUFFIX_FIRST = ("com", "net", "org", "gov", "edu", "ac", "co")
_ROOT_SUFFIX_SECOND = ("cn", "uk", "jp", "hk", "tw", "kr", "mo", "au", "in", "br",
                       "sg", "my", "id", "ph", "th", "vn", "za", "nz")

# 通用标题黑名单（前缀匹配，小写）：以这些词开头的 title 视为"无指纹证据"。
# 通用登录页/目录页/默认页标题不具备区分度，拿它当指纹会把同实体下不同的
# 系统误合并（实测 47.105.182.69 的 20 个端口 title 全是"用户登录"）。
GENERIC_ASSET_TITLES: tuple[str, ...] = (
    "用户登录", "登录", "login", "log in", "sign in", "index", "首页", "home",
    "welcome", "403", "404", "未命名", "untitled", "test page", "it works",
    "default", "...",
)


def is_generic_asset_title(title: str | None) -> bool:
    """Python 侧判定（与 generic_title_expr 共用同一常量源）：通用标题=无指纹证据。

    空标题同样视为无证据。
    """
    t = (title or "").strip().lower()
    return not t or t.startswith(GENERIC_ASSET_TITLES)


def generic_title_expr(title_sql: str) -> str:
    """SQL 侧判定表达式：输入须已 lower+btrim 的 title 表达式，前缀匹配黑名单。"""
    terms = "|".join(re.escape(t) for t in GENERIC_ASSET_TITLES)
    return f"({title_sql}) ~ '^(?:{terms})'"


def root_domain_expr(host_sql: str) -> str:
    """SQL 主域提取（近似 PSL）：IP 原样返回；两级公有后缀取末三段；其余取末两段。

    __HOST__ 为 token 注入（不用 f-string/format：表达式含 '{}'、'^' 等易冲突字符）。
    results.py 的漏洞列表 root_domain 与 asset_library 的资产分组共用同一份后缀表。
    """
    expr = """CASE
    WHEN __HOST__ ~ '^\\d{1,3}(\\.\\d{1,3}){3}$' THEN __HOST__
    WHEN lower(__HOST__) ~ '\\.(F)\\.(S)$'
        THEN (regexp_match(__HOST__, '[^.]+\\.[^.]+\\.[^.]+$'))[1]
    ELSE (regexp_match(__HOST__, '[^.]+\\.[^.]+$'))[1]
END"""
    first = "|".join(_ROOT_SUFFIX_FIRST)
    second = "|".join(_ROOT_SUFFIX_SECOND)
    return (expr
            .replace("__HOST__", host_sql)
            .replace("(F)", f"({first})")
            .replace("(S)", f"({second})"))


def severity_max_text_expr(sev_sql: str) -> str:
    """文本最高严重度表达式：按等级权重排序取顶。

    文本 MAX 按字母序（'medium' > 'low' > 'high' > 'critical'），会把 critical
    盖成 medium——必须显式权重排序。NULL 严重度权重为 0，有非空值时永不当选。
    """
    rank = ("CASE __SEV__ WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3"
            " WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END").replace("__SEV__", sev_sql)
    return f"(array_agg({sev_sql} ORDER BY {rank} DESC NULLS LAST))[1]"
