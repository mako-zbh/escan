"""扫描结果（scan_results）与主机提取（host_results）数据访问。"""

import uuid
from typing import Any


def insert_scan_results(cursor: Any, task_id: str, template_id: str,
                         lines: list[str]) -> int:
    """批量插入 nuclei 扫描结果。返回实际插入行数。

    兼容两种行格式：
    - nuclei -j（JSONL，当前管线默认）：按 matched-at/type/info.severity 取值
    - 旧文本格式 `[template] [protocol] [severity] url`（resume 读历史结果文件）

    事故背景：曾长期按文本格式解析 JSONL 行，severity/matched_url 全为 JSON
    碎片 —— 行已入库但页面按 severity/URL 检索时等于不存在。
    """
    if cursor is None or not lines:
        return 0

    import json as _json

    rows = []
    for line in lines:
        line = line.strip()
        if not line:
            continue
        protocol: str | None = None
        severity: str | None = None
        matched_url = line
        if line.startswith("{"):
            # JSONL：一字段一字义，不猜位置
            try:
                j = _json.loads(line)
                protocol = j.get("type") or None
                info = j.get("info") or {}
                if isinstance(info, dict):
                    severity = info.get("severity") or None
                matched_url = (j.get("matched-at") or j.get("url")
                               or j.get("host") or line)
            except _json.JSONDecodeError:
                pass  # 半行/截断 JSON：整行进 raw_line，字段留空
        else:
            # 旧文本格式: [template-name] [protocol] [severity] url
            # （nuclei v3 文本输出 url 也带 []，一并剥掉）
            parts = line.split(" ", 3)
            protocol = parts[1].strip("[]") if len(parts) > 1 else None
            severity = parts[2].strip("[]") if len(parts) > 2 else None
            matched_url = (parts[3] if len(parts) > 3
                           else (parts[0] if len(parts) == 1 else line))
            matched_url = matched_url.strip("[]")
        rows.append((
            str(uuid.uuid4()), task_id, template_id,
            protocol, severity, matched_url, line,
        ))

    if not rows:
        return 0

    from psycopg2.extras import execute_values

    execute_values(cursor, """
        INSERT INTO scan_results
            (result_id, task_id, template_id, protocol, severity, matched_url, raw_line)
        VALUES %s
        ON CONFLICT (task_id, template_id, matched_url) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


def list_task_hosts(cursor: Any, task_id: str) -> list[str]:
    """某任务全部去重 host（资产库增量刷新的触碰集）。"""
    if cursor is None:
        return []
    cursor.execute(
        "SELECT DISTINCT host FROM host_results WHERE task_id = %s", (task_id,)
    )
    return [row[0] for row in cursor.fetchall()]


def count_scan_results(cursor: Any, task_id: str) -> int:
    """某任务的漏洞结果行数（完成后入库核验用）。"""
    if cursor is None:
        return 0
    cursor.execute(
        "SELECT COUNT(*) FROM scan_results WHERE task_id = %s", (task_id,)
    )
    return cursor.fetchone()[0]


def get_scan_results_by_task(cursor: Any, task_id: str) -> list[dict]:
    if cursor is None:
        return []
    cursor.execute("""
        SELECT r.result_id, r.template_id, r.protocol, r.severity, r.matched_url, r.raw_line, r.scanned_at
        FROM scan_results r WHERE r.task_id = %s ORDER BY r.scanned_at
    """, (task_id,))
    return [dict(zip(
        ("result_id", "template_id", "protocol", "severity", "matched_url", "raw_line", "scanned_at"), row
    )) for row in cursor.fetchall()]


def insert_host_results(cursor: Any, task_id: str, template_name: str,
                        hosts: list[str], template_id: str | None = None) -> int:
    """批量插入 host 提取结果，按 (task_id, template_name, host) 去重。"""
    if cursor is None or not hosts:
        return 0
    from psycopg2.extras import execute_values

    tid = template_id or template_name
    rows = [
        (str(uuid.uuid4()), task_id, template_name, h, tid, False)
        for h in hosts
    ]
    execute_values(cursor, """
        INSERT INTO host_results
            (host_result_id, task_id, template_name, host, template_id, is_ip)
        VALUES %s
        ON CONFLICT (task_id, template_name, host) DO NOTHING
    """, rows, page_size=200)
    return cursor.rowcount


# --- 漏洞查询（自 web/routes/_common.py 收拢，D-09）---

# 从 matched_url 提取 host 的 SQL 表达式（漏洞列表/导出共用）
_VULN_HOST_EXPR = "(regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]"

# ICP 关联（全库 host 口径，不再限定同任务）：漏洞 host 按 ip 相等 / 域名相等 /
# 子域回退（RIGHT 后缀匹配，避开 psycopg2 裸 %）匹配任意任务的 icp_results。
# 依据：备案是资产属性而非任务属性——补全任务（icp_enrich）写入的备案同样生效，
# 否则「有备案」筛选项恒为空（同任务口径下实测 18 对命中 0）。
_VULN_ICP_EXISTS_SQL = f"""EXISTS (
    SELECT 1 FROM icp_results ir_sub
    WHERE (ir_sub.ip_address = {_VULN_HOST_EXPR}
           OR ir_sub.domain = {_VULN_HOST_EXPR}
           OR RIGHT({_VULN_HOST_EXPR}, LENGTH(ir_sub.domain) + 1) = '.' || ir_sub.domain)
      AND (ir_sub.icp_number IS NOT NULL OR ir_sub.icp_api IS NOT NULL)
)"""

_VULN_ICP_NOT_EXISTS_SQL = _VULN_ICP_EXISTS_SQL.replace("EXISTS (", "NOT EXISTS (", 1)

# 主查询的 ICP 关联 LATERAL 子查询（漏洞列表/导出的 SELECT 列表共用）
# 口径与 EXISTS 一致（全库 host 匹配）；优先级与 asset_library 的 icp_dedup 一致：
# 有备案号 > 有主体名，域名更具体（更长）> 更新
_VULN_ICP_LATERAL = f"""LEFT JOIN LATERAL (
    SELECT ir2.domain AS icp_domain,
           ir2.icp_number,
           ir2.icp_api ->> 'company_name' AS icp_company
    FROM icp_results ir2
    WHERE (ir2.ip_address = {_VULN_HOST_EXPR}
           OR ir2.domain = {_VULN_HOST_EXPR}
           OR RIGHT({_VULN_HOST_EXPR}, LENGTH(ir2.domain) + 1) = '.' || ir2.domain)
      AND (ir2.icp_number IS NOT NULL OR ir2.icp_api IS NOT NULL)
    ORDER BY (ir2.icp_number IS NULL) ASC,
             (ir2.icp_api ->> 'company_name' IS NULL
              OR ir2.icp_api ->> 'company_name' = '') ASC,
             LENGTH(ir2.domain) DESC NULLS LAST,
             ir2.queried_at DESC
    LIMIT 1
) ir ON true"""

# 漏洞列表/导出的 SELECT 列（列名与行值按序配对）
_VULN_ROW_COLUMNS = ("vuln_name", "severity", "asset", "scanned_at",
                     "icp_domain", "icp_number", "icp_company", "hit_count")

# 主域提取（近似 PSL）：IP 原样返回；二级公有后缀（com.cn / co.uk 等）取末三段；
# 其余取末两段。仅覆盖本项目数据常见 TLD 形态，无第三方 PSL 依赖。
# __HOST__ 为 token 注入（不用 f-string/format：表达式含 '{}'、'^' 等易冲突字符）
_ROOT_DOMAIN_EXPR = """CASE
    WHEN __HOST__ ~ '^\\d{1,3}(\\.\\d{1,3}){3}$' THEN __HOST__
    WHEN lower(__HOST__) ~ '\\.(com|net|org|gov|edu|ac)\\.(cn|uk|jp|hk|tw|kr|mo)$'
        THEN (regexp_match(__HOST__, '[^.]+\\.[^.]+\\.[^.]+$'))[1]
    ELSE (regexp_match(__HOST__, '[^.]+\\.[^.]+$'))[1]
END""".replace("__HOST__", _VULN_HOST_EXPR)

# 组内严重度取最高（文本 MAX 会按字母序，需显式映射等级）
_SEVERITY_RANK_EXPR = """CASE sr.severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4
    WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END"""

_SEVERITY_DECODE_EXPR = """CASE MAX(severity_rank) WHEN 5 THEN 'critical' WHEN 4 THEN 'high'
    WHEN 3 THEN 'medium' WHEN 2 THEN 'low' WHEN 1 THEN 'info' END"""


def _vuln_base_sql(where_clause: str) -> str:
    """漏洞行基础查询（去重前的行级数据，列表/导出/计数共用）。

    过滤条件在行级生效（has_icp=1 先筛出有备案的行，再按组折叠）。
    """
    return f"""
        SELECT pt.name AS vuln_name,
               -- 合并键用去空白归一化名：孪生模板名字常差几个空格/不可见字符
               -- （实测 35 vs 39 字符），精确名字当键合并不了它们
               regexp_replace(pt.name, '\\s+', '', 'g') AS vuln_key,
               sr.severity,
               {_SEVERITY_RANK_EXPR} AS severity_rank,
               sr.matched_url AS asset,
               sr.scanned_at,
               ir.icp_domain,
               ir.icp_number,
               ir.icp_company,
               {_ROOT_DOMAIN_EXPR} AS root_domain
        FROM scan_results sr
        JOIN poc_templates pt ON pt.template_id = sr.template_id
        {_VULN_ICP_LATERAL}
        {where_clause}
    """


def _build_vuln_where(severity: str, search: str, has_icp: str) -> tuple[str, list]:
    """构建漏洞列表的 WHERE 子句及参数（列表/导出共用）。

    消除原先两处复制粘贴、别名不一致（hr3/hr2）的 WHERE 构造逻辑。

    Returns:
        (where_clause, params): where_clause 形如 "WHERE ... AND ..." 或空串
    """
    where: list[str] = []
    params: list = []

    if severity:
        where.append("sr.severity = %s")
        params.append(severity)

    if search:
        where.append("(pt.name ILIKE %s OR sr.matched_url ILIKE %s)")
        params.extend([f"%{search}%", f"%{search}%"])

    if has_icp == "1":
        where.append(_VULN_ICP_EXISTS_SQL)
    elif has_icp == "0":
        where.append(_VULN_ICP_NOT_EXISTS_SQL)

    where_clause = "WHERE " + " AND ".join(where) if where else ""
    return where_clause, params


def list_vulnerabilities(cursor: Any, limit: int, offset: int, severity: str = "",
                         search: str = "", has_icp: str = "") -> tuple[list[dict], int]:
    """漏洞列表（筛选 + 分组去重 + 分页），返回 (items, total)。

    去重口径（用户规则）：同一主域 × 同一漏洞（模板）× 同一备案号只出一行。
    组内取最新 URL 作代表、严重度取最高，hit_count 为被折叠的原始命中数；
    过滤（severity/search/has_icp）在行级生效后再折叠。
    """
    if cursor is None:
        return [], 0
    where_clause, params = _build_vuln_where(severity, search, has_icp)

    cursor.execute(f"""
        SELECT COUNT(*) FROM (
            SELECT DISTINCT {_ROOT_DOMAIN_EXPR} AS root_domain,
                   regexp_replace(pt.name, '\\s+', '', 'g') AS vuln_key, ir.icp_number
            FROM scan_results sr
            JOIN poc_templates pt ON pt.template_id = sr.template_id
            {_VULN_ICP_LATERAL}
            {where_clause}
        ) t
    """, params)
    total = cursor.fetchone()[0]

    cursor.execute(f"""
        WITH base AS ({_vuln_base_sql(where_clause)})
        SELECT (array_agg(vuln_name ORDER BY scanned_at DESC NULLS LAST, vuln_name ASC))[1] AS vuln_name,
               {_SEVERITY_DECODE_EXPR} AS severity,
               (array_agg(asset ORDER BY scanned_at DESC NULLS LAST, asset ASC))[1] AS asset,
               MAX(scanned_at) AS scanned_at,
               MAX(icp_domain) AS icp_domain,
               icp_number,
               MAX(icp_company) AS icp_company,
               COUNT(*) AS hit_count
        FROM base
        GROUP BY root_domain, vuln_key, icp_number
        ORDER BY MAX(scanned_at) DESC NULLS LAST
        LIMIT %s OFFSET %s
    """, params + [limit, offset])

    items = [dict(zip(_VULN_ROW_COLUMNS, row)) for row in cursor.fetchall()]
    return items, total


def export_vulnerabilities(cursor: Any, severity: str = "", search: str = "",
                           has_icp: str = "", limit: int = 0) -> list[dict]:
    """漏洞全量导出行（CSV 导出用，去重口径与列表一致）。

    limit > 0 时按 scanned_at 倒序截断前 N 组（EXPORT_MAX_ROWS 内存上限）。
    """
    if cursor is None:
        return []
    where_clause, params = _build_vuln_where(severity, search, has_icp)

    limit_clause = "LIMIT %s" if limit and limit > 0 else ""
    cursor.execute(f"""
        WITH base AS ({_vuln_base_sql(where_clause)})
        SELECT (array_agg(vuln_name ORDER BY scanned_at DESC NULLS LAST, vuln_name ASC))[1] AS vuln_name,
               {_SEVERITY_DECODE_EXPR} AS severity,
               (array_agg(asset ORDER BY scanned_at DESC NULLS LAST, asset ASC))[1] AS asset,
               MAX(scanned_at) AS scanned_at,
               MAX(icp_domain) AS icp_domain,
               icp_number,
               MAX(icp_company) AS icp_company,
               COUNT(*) AS hit_count
        FROM base
        GROUP BY root_domain, vuln_key, icp_number
        ORDER BY MAX(scanned_at) DESC NULLS LAST
        {limit_clause}
    """, params + [limit] if limit_clause else params)

    return [dict(zip(_VULN_ROW_COLUMNS, row)) for row in cursor.fetchall()]
