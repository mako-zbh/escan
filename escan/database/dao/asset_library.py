"""资产库（asset_library）数据访问。"""

from typing import Any

from .common import (
    _ASSET_LIB_COLUMNS,
    _row_to_asset,
    generic_title_expr,
    root_domain_expr,
    severity_max_text_expr,
)


def refresh_asset_library(cursor: Any, hosts: list[str] | None = None) -> int:
    """刷新资产库（服务级资产 host+port+scheme 聚合）。

    聚合来源：discovered_assets（URL/标题/指纹/类别/引擎/计数/时间），
    icp_results（备案号/主体/省份/性质，按 IP 或域名关联），
    host_results×scan_results（主机漏洞数与最高危等级）。有漏洞但缺
    discovered_assets 行的 host（续扫/增量缓存回灌的历史命中）也会以
    matched_url 解析出的 host+port+scheme 进入资产库，保证「有漏洞主机」
    与漏洞概览口径一致。

    hosts=None 时全量重建（小时级兜底/手动）；传入主机列表时**增量刷新**：
    仅重算这些 host 的行（扫描/补全完成后调用，成本与任务规模成正比，
    消除快照陈旧窗口）。主机统一按 lower 归一匹配。

    返回资产库行数（全量）或刷新后总数（增量）。
    """
    if cursor is None:
        return 0

    host_params: list[str] | None = None
    if hosts:
        host_params = sorted({h.strip().lower() for h in hosts if h and h.strip()})
        if not host_params:
            host_params = None

    # 1) 资产主聚合（__HF_*__ token：增量模式注入主机过滤，全量替换为空。
    #    不用 f-string —— SQL 里的 '{}' 数组字面量会被当作插值）
    hf_da = "AND lower(da.host) = ANY(%(hosts)s)" if host_params else ""
    hf_hr = "AND lower(hr.host) = ANY(%(hosts)s)" if host_params else ""
    sql = """
        WITH asset_agg AS (
            SELECT lower(da.host) AS host, da.port, lower(da.scheme) AS scheme,
                   MAX(da.title) FILTER (WHERE da.title IS NOT NULL AND da.title <> '') AS title,
                   ARRAY_AGG(DISTINCT pt.tags ORDER BY pt.tags)
                       FILTER (WHERE pt.tags IS NOT NULL AND pt.tags <> '') AS fingerprints,
                   COUNT(DISTINCT da.template_id) AS template_count,
                   COUNT(DISTINCT da.url) AS url_count,
                   COUNT(DISTINCT da.task_id) AS task_count,
                   ARRAY_AGG(DISTINCT da.engine ORDER BY da.engine) AS engines,
                   MIN(da.discovered_at) AS first_seen_at,
                   MAX(da.discovered_at) AS last_seen_at
            FROM discovered_assets da
            LEFT JOIN poc_templates pt ON pt.template_id = da.template_id
            WHERE da.host IS NOT NULL
              __HF_DA__
            GROUP BY 1, 2, 3
        ),
        cat_agg AS (
            SELECT host, port, scheme, category FROM (
                SELECT lower(da.host) AS host, da.port, lower(da.scheme) AS scheme,
                       pt.category,
                       ROW_NUMBER() OVER (
                           PARTITION BY lower(da.host), da.port, lower(da.scheme)
                           ORDER BY COUNT(*) DESC
                       ) AS rn
                FROM discovered_assets da
                JOIN poc_templates pt ON pt.template_id = da.template_id
                WHERE pt.category IS NOT NULL
                  __HF_DA__
                GROUP BY 1, 2, 3, 4
            ) t WHERE rn = 1
        ),
        comp_agg AS (
            -- 组件指纹（hunter 官方 API component 名，入库时已升序去重）：
            -- 按 (host, port, scheme) 合并各发现行的组件并集，供实体×指纹查重
            SELECT lower(da.host) AS host, da.port, lower(da.scheme) AS scheme,
                   ARRAY_AGG(DISTINCT c ORDER BY c) AS components
            FROM discovered_assets da
            CROSS JOIN LATERAL unnest(da.components) AS c
            WHERE da.host IS NOT NULL
              __HF_DA__
            GROUP BY 1, 2, 3
        ),
        icp_agg AS (
            SELECT lower(x.host) AS host,
                   x.icp_number,
                   x.icp_api ->> 'company_name' AS icp_company,
                   x.icp_province,
                   COALESCE(x.icp_api ->> 'nature_name', x.icp_api ->> 'company_type') AS icp_nature,
                   x.queried_at
            FROM (
                SELECT ip_address AS host, icp_number, icp_api, icp_province, queried_at
                FROM icp_results WHERE ip_address IS NOT NULL
                UNION ALL
                SELECT domain AS host, icp_number, icp_api, icp_province, queried_at
                FROM icp_results WHERE domain IS NOT NULL
            ) x
            WHERE (x.icp_number IS NOT NULL OR x.icp_api IS NOT NULL)
        ),
        icp_dedup AS (
            SELECT DISTINCT ON (host) host, icp_number, icp_company, icp_province,
                   icp_nature, queried_at
            FROM icp_agg
            WHERE icp_number IS NOT NULL OR icp_company IS NOT NULL
            -- 优先有备案号的行，其次有主体名的（MIIT 信息更全），同质量下取最新
            ORDER BY host, (icp_number IS NULL) ASC,
                     (icp_company IS NULL OR icp_company = '') ASC, queried_at DESC
        ),
        vuln_hits AS (
            -- 三环命中行：host × (port, scheme 从 matched_url 解析，缺省按 scheme 默认端口)。
            -- 续扫/增量缓存会把历史结果行回灌 scan_results，其 host 从未走过 step1
            -- 资产采集（discovered_assets 无行）——若仅以 asset_agg 驱动，这类 host
            -- 的漏洞计数会凭空丢失（资产库「有漏洞主机」< 漏洞概览，事故档案
            -- .planning/notes/asset-library-stale-snapshot-debug.md）。
            SELECT lower(hr.host) AS host,
                   COALESCE(
                       (regexp_match(sr.matched_url, '^https?://[^/:]+(?::(\\d+))?'))[1]::int,
                       CASE WHEN LEFT(sr.matched_url, 8) = 'https://' THEN 443 ELSE 80 END
                   ) AS port,
                   CASE WHEN LEFT(sr.matched_url, 8) = 'https://' THEN 'https' ELSE 'http' END AS scheme,
                   sr.severity
            FROM host_results hr
            JOIN scan_results sr
              ON sr.task_id = hr.task_id AND sr.template_id = hr.template_id
             AND lower((regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]) = lower(hr.host)
            __HF_HR__
        ),
        vuln_agg AS (
            SELECT host, port, scheme, COUNT(*) AS vuln_count,
                   -- 文本 MAX 按字母序（'medium' 会盖过 'critical'），按权重取顶
                   __SEVMAX__ AS severity_max
            FROM vuln_hits
            GROUP BY 1, 2, 3
        )
        INSERT INTO asset_library
            (host, port, scheme, title, fingerprints, components, category, engines,
             icp_number, icp_company, icp_province, icp_nature,
             template_count, url_count, task_count, vuln_count, severity_max,
             first_seen_at, last_seen_at)
        SELECT u.host, u.port, u.scheme, a.title,
               COALESCE(a.fingerprints, '{}'), COALESCE(comp.components, '{}'),
               c.category, COALESCE(a.engines, '{}'),
               i.icp_number, i.icp_company, i.icp_province, i.icp_nature,
               COALESCE(a.template_count, 0), COALESCE(a.url_count, 0), COALESCE(a.task_count, 0),
               COALESCE(v.vuln_count, 0), v.severity_max,
               a.first_seen_at, a.last_seen_at
        FROM (
            -- 驱动集 = 已发现资产 ∪ 有漏洞主机（vuln-only 行保住历史回灌命中的计数）
            SELECT host, port, scheme FROM asset_agg
            UNION
            SELECT host, port, scheme FROM vuln_agg
        ) u
        LEFT JOIN asset_agg a
               ON a.host = u.host AND a.port = u.port AND a.scheme = u.scheme
        LEFT JOIN cat_agg c
               ON c.host = u.host AND c.port = u.port AND c.scheme = u.scheme
        LEFT JOIN comp_agg comp
               ON comp.host = u.host AND comp.port = u.port AND comp.scheme = u.scheme
        LEFT JOIN LATERAL (
            SELECT i.* FROM icp_dedup i
            -- 子域回退匹配用 RIGHT() 实现（等价于通配符后缀匹配）：
            -- psycopg2 带参执行时 SQL 里的裸百分号会被当格式化字符，曾致增量刷新隐性失败
            WHERE i.host = u.host OR RIGHT(u.host, LENGTH(i.host) + 1) = '.' || i.host
            -- 优先有备案号的行，其次有主体名，再取更具体（更长）域名，最后最新
            ORDER BY (i.icp_number IS NULL) ASC,
                     (i.icp_company IS NULL OR i.icp_company = '') ASC,
                     length(i.host) DESC,
                     i.queried_at DESC
            LIMIT 1
        ) i ON true
        LEFT JOIN vuln_agg v
               ON v.host = u.host AND v.port = u.port AND v.scheme = u.scheme
        ON CONFLICT (host, port, scheme) DO UPDATE SET
            title = EXCLUDED.title,
            fingerprints = EXCLUDED.fingerprints,
            components = EXCLUDED.components,
            category = EXCLUDED.category,
            engines = EXCLUDED.engines,
            icp_number = EXCLUDED.icp_number,
            icp_company = EXCLUDED.icp_company,
            icp_province = EXCLUDED.icp_province,
            icp_nature = EXCLUDED.icp_nature,
            template_count = EXCLUDED.template_count,
            url_count = EXCLUDED.url_count,
            task_count = EXCLUDED.task_count,
            vuln_count = EXCLUDED.vuln_count,
            severity_max = EXCLUDED.severity_max,
            first_seen_at = EXCLUDED.first_seen_at,
            last_seen_at = EXCLUDED.last_seen_at,
            -- 查询完成标记不在聚合里产生，刷新时保留既有值（不冲掉已查记录）
            icp_checked_at = asset_library.icp_checked_at
    """
    sql = (sql
           .replace("__HF_DA__", hf_da)
           .replace("__HF_HR__", hf_hr)
           .replace("__SEVMAX__", severity_max_text_expr("severity")))
    if host_params:
        cursor.execute(sql, {"hosts": host_params})
    else:
        cursor.execute(sql)

    # 2) 清理过期资产行：discovered_assets 无对应行、且当前也没有漏洞命中的行。
    #    vuln-only 行必须豁免（同 vuln_hits 的端口解析口径），否则上面 UNION 的
    #    保活会被这里删掉；增量模式下删除范围限缩到触碰主机，避免误删其他主机。
    hf_al = "AND lower(al.host) = ANY(%(hosts)s)" if host_params else ""
    cleanup = """
        DELETE FROM asset_library al
        WHERE NOT EXISTS (
            SELECT 1 FROM discovered_assets da
            WHERE lower(da.host) = al.host AND da.port = al.port
              AND lower(da.scheme) = al.scheme
        )
        AND NOT EXISTS (
            SELECT 1
            FROM host_results hr
            JOIN scan_results sr
              ON sr.task_id = hr.task_id AND sr.template_id = hr.template_id
             AND lower((regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]) = al.host
            WHERE COALESCE(
                      (regexp_match(sr.matched_url, '^https?://[^/:]+(?::(\\d+))?'))[1]::int,
                      CASE WHEN LEFT(sr.matched_url, 8) = 'https://' THEN 443 ELSE 80 END
                  ) = al.port
              AND (CASE WHEN LEFT(sr.matched_url, 8) = 'https://' THEN 'https' ELSE 'http' END)
                  = al.scheme
        )
        __HF_AL__
    """
    cleanup = cleanup.replace("__HF_AL__", hf_al)
    if host_params:
        cursor.execute(cleanup, {"hosts": host_params})
    else:
        cursor.execute(cleanup)

    cursor.execute("SELECT COUNT(*) FROM asset_library")
    return cursor.fetchone()[0]


# --- 实体×指纹查重（读取层分组，资产库列表/导出/统计共用） ---

# 资产库行物理键是 (host, port, scheme)；列表层按「实体×指纹」合并为逻辑资产。
# 口径（2026-12-12 用户决策）：同一实体（IP 或主域）下，指纹确凿相同的行合并
# 为一条——指纹 = title（非通用名，优先）或组件集；指纹为空或仅通用标题
# （如"用户登录"）视为无证据，保持独立行（无确凿差异不判异）。
_ASSET_LIB_GROUPED_COLUMNS = (
    "host", "port", "scheme", "title", "fingerprints", "category", "components",
    "engines", "icp_number", "icp_company", "icp_province", "icp_nature",
    "template_count", "url_count", "task_count", "vuln_count", "severity_max",
    "entity_type", "entity", "member_count", "member_hosts", "member_ports",
    "first_seen_at", "last_seen_at", "icp_checked_at",
)

_HOST_IS_IP = "host ~ '^\\d{1,3}(\\.\\d{1,3}){3}$'"
# 实体：IP 即实体本身；域名取主域（与漏洞列表 root_domain 同源表达式）
_ASSET_ENTITY_EXPR = (f"CASE WHEN {_HOST_IS_IP} THEN host "
                      f"ELSE {root_domain_expr('host')} END")
# 指纹证据：非通用 title 优先；其次组件集（SQL 侧再排序一次——防御性归一，
# 不依赖写入侧的升序约定）；两者皆无 = NULL。
# 通用标题（如"用户登录"）只是 title 不构成证据——落到组件分支继续判，
# 不把整行判成无证据（title 通用 + 组件集相同仍是确凿的同一指纹）。
_ASSET_FP_EXPR = f"""CASE
    WHEN NOT ({generic_title_expr("btrim(COALESCE(title, ''))")})
         AND btrim(COALESCE(title, '')) <> '' THEN 't:' || btrim(COALESCE(title, ''))
    WHEN COALESCE(array_length(components, 1), 0) > 0
        THEN 'c:' || array_to_string(
                 (SELECT array_agg(x ORDER BY x) FROM unnest(components) AS x), ',')
    ELSE NULL
END"""
# 指纹为空 → 行自身 (host, port, scheme) 当组键（保持独立行）；否则实体×指纹
_ASSET_GROUP_KEY_EXPR = """CASE WHEN b.fp IS NULL
        THEN 'u:' || b.host || ':' || b.port::text || ':' || b.scheme
        ELSE b.entity || '|' || b.fp END"""
# 代表成员：同实体多行时取 host 最短（IP 实体等长 → 最低端口），确定性排序
_ASSET_REP_ORDER = "length(host) ASC, host ASC, port ASC, scheme ASC"

# 行内 text[] 列（fingerprints/components/engines）的组级去重合并：
# PG 无真正嵌套数组，array_agg(text[]) 得二维数组、unnest 直接吐标量——
# 必须在独立 CTE 里以一维 unnest 展平后 GROUP BY 去重，再 JOIN 回分组主查询
_ARRAY_AGG_CTE = """    {alias}_agg AS (
        SELECT group_key, array_agg(DISTINCT x ORDER BY x) AS {out}
        FROM keyed, unnest({column}) AS x
        WHERE x IS NOT NULL{not_blank}
        GROUP BY group_key
    )"""


def _asset_lib_base_sql(where_clause: str) -> str:
    """实体×指纹查重的 base/keyed CTE（列表/计数/统计共用）。

    过滤条件在行级生效（任一成员命中筛选即整组入结果，与漏洞列表同口径）。
    """
    return f"""
        WITH base AS (
            SELECT al.host, al.port, al.scheme, al.title, al.fingerprints,
                   al.components, al.category, al.engines,
                   al.icp_number, al.icp_company, al.icp_province, al.icp_nature,
                   al.template_count, al.url_count, al.task_count, al.vuln_count,
                   al.severity_max, al.first_seen_at, al.last_seen_at,
                   al.icp_checked_at,
                   CASE WHEN {_HOST_IS_IP} THEN 'ip' ELSE 'domain' END AS entity_type,
                   {_ASSET_ENTITY_EXPR} AS entity,
                   {_ASSET_FP_EXPR} AS fp
            FROM asset_library al
            {where_clause}
        ),
        keyed AS (
            SELECT b.*, {_ASSET_GROUP_KEY_EXPR} AS group_key
            FROM base b
        )
    """


def list_asset_library(cursor: Any, limit: int = 50, offset: int = 0,
                       category: str = "", icp_province: str = "",
                       has_icp: str = "", engine: str = "",
                       vuln_only: bool = False, q: str = "") -> tuple[list[dict], int]:
    """资产库列表（实体×指纹查重 + 筛选 + 搜索 + 分页），返回 (items, total)。

    合并行的计数口径：漏洞数/模板数/URL数/任务数 = 成员 SUM，严重度按权重
    取最高；成员明细在 member_hosts / member_ports；host/port/scheme 为代表
    成员（可进详情页）；total = 逻辑资产组数（与 stats.logical_total 同口径）。
    """
    if cursor is None:
        return [], 0

    where: list[str] = []
    params: list = []
    if category:
        where.append("category = %s")
        params.append(category)
    if icp_province:
        where.append("icp_province = %s")
        params.append(icp_province)
    if has_icp == "1":
        where.append("icp_number IS NOT NULL")
    elif has_icp == "0":
        where.append("icp_number IS NULL")
    elif has_icp == "checked":
        # 已查过备案但无备案号（区别于从未查询）
        where.append("icp_checked_at IS NOT NULL AND icp_number IS NULL")
    if engine:
        where.append("%s = ANY(engines)")
        params.append(engine)
    if vuln_only:
        where.append("vuln_count > 0")
    if q:
        like = f"%{q}%"
        where.append(
            "(host ILIKE %s OR title ILIKE %s OR icp_company ILIKE %s "
            "OR icp_number ILIKE %s OR %s = ANY(fingerprints))"
        )
        params.extend([like, like, like, like, q])

    where_clause = ("WHERE " + " AND ".join(where)) if where else ""
    base_sql = _asset_lib_base_sql(where_clause)

    cursor.execute(
        base_sql + " SELECT COUNT(DISTINCT group_key) FROM keyed", params,
    )
    total = cursor.fetchone()[0]

    cursor.execute(
        base_sql + f"""
        , {_ARRAY_AGG_CTE.format(alias="fp", out="fingerprints", column="fingerprints", not_blank=" AND x <> ''")}
        , {_ARRAY_AGG_CTE.format(alias="comp", out="components", column="components", not_blank="")}
        , {_ARRAY_AGG_CTE.format(alias="eng", out="engines", column="engines", not_blank="")}
        , groups AS (
            SELECT
                group_key,
                (array_agg(host ORDER BY {_ASSET_REP_ORDER}))[1] AS host,
                (array_agg(port ORDER BY {_ASSET_REP_ORDER}))[1] AS port,
                (array_agg(scheme ORDER BY {_ASSET_REP_ORDER}))[1] AS scheme,
                MAX(title) AS title,
                MAX(category) AS category,
                (array_agg(icp_number ORDER BY icp_number NULLS LAST))[1] AS icp_number,
                (array_agg(icp_company ORDER BY icp_company NULLS LAST))[1] AS icp_company,
                (array_agg(icp_province ORDER BY icp_province NULLS LAST))[1] AS icp_province,
                (array_agg(icp_nature ORDER BY icp_nature NULLS LAST))[1] AS icp_nature,
                SUM(template_count) AS template_count,
                SUM(url_count) AS url_count,
                SUM(task_count) AS task_count,
                SUM(vuln_count) AS vuln_count,
                {severity_max_text_expr("severity_max")} AS severity_max,
                MAX(entity_type) AS entity_type,
                MAX(entity) AS entity,
                COUNT(*) AS member_count,
                (SELECT array_agg(DISTINCT h) FROM unnest(array_agg(host)) AS h) AS member_hosts,
                (SELECT array_agg(DISTINCT p ORDER BY p)
                   FROM unnest(array_agg(port)) AS p) AS member_ports,
                MIN(first_seen_at) AS first_seen_at,
                MAX(last_seen_at) AS last_seen_at,
                MAX(icp_checked_at) AS icp_checked_at
            FROM keyed
            GROUP BY group_key
        )
        SELECT
            g.host, g.port, g.scheme, g.title,
            fp.fingerprints, g.category, comp.components, eng.engines,
            g.icp_number, g.icp_company, g.icp_province, g.icp_nature,
            g.template_count, g.url_count, g.task_count, g.vuln_count,
            g.severity_max, g.entity_type, g.entity, g.member_count,
            g.member_hosts, g.member_ports,
            g.first_seen_at, g.last_seen_at, g.icp_checked_at
        FROM groups g
        LEFT JOIN fp_agg fp ON fp.group_key = g.group_key
        LEFT JOIN comp_agg comp ON comp.group_key = g.group_key
        LEFT JOIN eng_agg eng ON eng.group_key = g.group_key
        ORDER BY g.last_seen_at DESC NULLS LAST, g.host
        LIMIT %s OFFSET %s
        """,
        params + [limit, offset],
    )
    return [dict(zip(_ASSET_LIB_GROUPED_COLUMNS, r)) for r in cursor.fetchall()], total


def get_asset_library_stats(cursor: Any) -> dict:
    """资产库聚类统计（总量 + 各分类维度分布）。"""
    if cursor is None:
        return {}
    stats: dict = {}

    cursor.execute("""
        SELECT COUNT(*),
               COUNT(*) FILTER (WHERE icp_number IS NOT NULL),
               COUNT(*) FILTER (WHERE vuln_count > 0),
               COUNT(DISTINCT category) FILTER (WHERE category IS NOT NULL),
               COUNT(DISTINCT icp_province) FILTER (WHERE icp_province IS NOT NULL),
               COUNT(*) FILTER (WHERE icp_checked_at IS NOT NULL AND icp_number IS NULL)
        FROM asset_library
    """)
    total, with_icp, with_vuln, cat_count, prov_count, checked_no_icp = cursor.fetchone()
    stats.update({
        "total": total, "with_icp": with_icp, "with_vuln": with_vuln,
        "category_count": cat_count, "province_count": prov_count,
        "checked_no_icp": checked_no_icp,
    })

    # 逻辑资产数（实体×指纹合并口径，与 list_asset_library 的 total 一致）
    cursor.execute(_asset_lib_base_sql("") + " SELECT COUNT(DISTINCT group_key) FROM keyed")
    stats["logical_total"] = cursor.fetchone()[0]

    cursor.execute("""
        SELECT category, COUNT(*) AS cnt,
               COUNT(*) FILTER (WHERE icp_number IS NOT NULL) AS with_icp
        FROM asset_library WHERE category IS NOT NULL
        GROUP BY category ORDER BY cnt DESC
    """)
    stats["by_category"] = [dict(zip(("category", "count", "with_icp"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT icp_province, COUNT(*) AS cnt
        FROM asset_library WHERE icp_province IS NOT NULL
        GROUP BY icp_province ORDER BY cnt DESC LIMIT 15
    """)
    stats["top_provinces"] = [dict(zip(("province", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT f, COUNT(*) AS cnt FROM asset_library, unnest(fingerprints) AS f
        WHERE f IS NOT NULL AND f <> ''
        GROUP BY f ORDER BY cnt DESC LIMIT 15
    """)
    stats["top_fingerprints"] = [dict(zip(("fingerprint", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT icp_company, COUNT(*) AS cnt
        FROM asset_library WHERE icp_company IS NOT NULL AND icp_company <> ''
        GROUP BY icp_company ORDER BY cnt DESC LIMIT 10
    """)
    stats["top_companies"] = [dict(zip(("company", "count"), r)) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT severity_max, COUNT(*) AS cnt
        FROM asset_library WHERE severity_max IS NOT NULL
        GROUP BY severity_max ORDER BY cnt DESC
    """)
    stats["severity_dist"] = dict(cursor.fetchall())

    cursor.execute("""
        SELECT e, COUNT(*) AS cnt FROM asset_library, unnest(engines) AS e
        GROUP BY e ORDER BY cnt DESC
    """)
    stats["engine_dist"] = dict(cursor.fetchall())

    return stats


def list_asset_host_ports(cursor: Any, host: str) -> list[dict]:
    """同主机的全部端口资产行（端口概览展开用）。"""
    if cursor is None:
        return []
    cols = ", ".join(_ASSET_LIB_COLUMNS)
    cursor.execute(
        f"SELECT {cols} FROM asset_library WHERE host = %s ORDER BY port",
        (host.strip().lower(),),
    )
    return [_row_to_asset(r) for r in cursor.fetchall()]


def get_asset_library_detail(cursor: Any, host: str, port: int, scheme: str) -> dict | None:
    """资产详情画像：基础行 + URL 明细 + 指纹/类别 + ICP + 漏洞命中 + 任务时间线。"""
    if cursor is None:
        return None
    host = host.strip().lower()
    cols = ", ".join(_ASSET_LIB_COLUMNS)
    cursor.execute(
        f"SELECT {cols} FROM asset_library "
        "WHERE host = %s AND port = %s AND scheme = %s",
        (host, port, scheme),
    )
    row = cursor.fetchone()
    if not row:
        return None
    detail = _row_to_asset(row)

    # URL 明细（去重）
    cursor.execute("""
        SELECT DISTINCT ON (url) url, title, template_id, engine, discovered_at
        FROM discovered_assets
        WHERE lower(host) = %s AND port = %s AND lower(scheme) = %s
        ORDER BY url, discovered_at DESC
        LIMIT 200
    """, (host, port, scheme))
    detail["urls"] = [dict(zip(("url", "title", "template_id", "engine", "discovered_at"), r))
                      for r in cursor.fetchall()]

    # 指纹与类别
    cursor.execute("""
        SELECT DISTINCT pt.tags, pt.category, COUNT(*) AS cnt
        FROM discovered_assets da JOIN poc_templates pt ON pt.template_id = da.template_id
        WHERE lower(da.host) = %s AND da.port = %s AND lower(da.scheme) = %s
          AND pt.tags IS NOT NULL AND pt.tags <> ''
        GROUP BY pt.tags, pt.category ORDER BY cnt DESC
    """, (host, port, scheme))
    detail["fingerprint_rows"] = [dict(zip(("fingerprint", "category", "count"), r))
                                  for r in cursor.fetchall()]

    # ICP 明细（IP 或域名关联）
    cursor.execute("""
        SELECT ip_address, domain, icp_number, source, icp_province,
               icp_api ->> 'company_name' AS company,
               COALESCE(icp_api ->> 'nature_name', icp_api ->> 'company_type') AS nature
        FROM icp_results
        WHERE lower(ip_address) = %s OR lower(domain) = %s
           OR %s LIKE '%%.' || lower(domain)
        ORDER BY queried_at DESC LIMIT 20
    """, (host, host, host))
    detail["icp_rows"] = [dict(zip(
        ("ip", "domain", "icp_number", "source", "province", "company", "nature"), r
    )) for r in cursor.fetchall()]

    # 漏洞命中（主机级）
    cursor.execute("""
        SELECT sr.matched_url, sr.severity, pt.name, sr.scanned_at
        FROM host_results hr
        JOIN scan_results sr
          ON sr.task_id = hr.task_id AND sr.template_id = hr.template_id
         AND lower((regexp_match(sr.matched_url, '^https?://([^/:]+)'))[1]) = lower(hr.host)
        JOIN poc_templates pt ON pt.template_id = sr.template_id
        WHERE lower(hr.host) = %s
        ORDER BY sr.scanned_at DESC LIMIT 50
    """, (host,))
    detail["vulns"] = [dict(zip(("url", "severity", "template_name", "scanned_at"), r))
                       for r in cursor.fetchall()]

    # 任务时间线
    cursor.execute("""
        SELECT st.task_id, st.task_type, st.status, st.started_at, st.completed_at
        FROM scan_tasks st
        JOIN discovered_assets da ON da.task_id = st.task_id
        WHERE lower(da.host) = %s AND da.port = %s AND lower(da.scheme) = %s
        GROUP BY st.task_id, st.task_type, st.status, st.started_at, st.completed_at
        ORDER BY st.started_at DESC LIMIT 20
    """, (host, port, scheme))
    detail["tasks"] = [dict(zip(
        ("task_id", "task_type", "status", "started_at", "completed_at"), r
    )) for r in cursor.fetchall()]

    return detail


def mark_assets_icp_checked(cursor: Any, hosts: list[str]) -> int:
    """标记一批主机「ICP 已查询过」（无论是否查到备案号）。

    供 ICP 补全在主机查询完成后调用；下次补全（only_missing）据此过滤。
    """
    if cursor is None or not hosts:
        return 0
    cursor.execute(
        "UPDATE asset_library SET icp_checked_at = NOW() WHERE host = ANY(%s)",
        (list(hosts),),
    )
    return cursor.rowcount


def list_asset_library_hosts(cursor: Any, only_missing: bool = True,
                             vuln_only: bool = False, category: str = "",
                             province: str = "", limit: int | None = None,
                             exclude_hosts: set[str] | None = None) -> list[str]:
    """资产库待查 ICP 的唯一主机列表（host 级去重，避免同 IP 多端口重复查询）。

    vuln_only=True 时仅取有漏洞命中的主机（默认补全范围：有漏洞且无备案）。
    """
    if cursor is None:
        return []
    where: list[str] = []
    params: list = []
    where.append("host <> '0.0.0.0'")  # 无效解析产物，跳过
    if only_missing:
        # 无备案且未查过（查过但无备案的主机带 icp_checked_at 标记，不再反复查询）
        where.append("icp_number IS NULL AND icp_checked_at IS NULL")
    if vuln_only:
        where.append("vuln_count > 0")
    if category:
        where.append("category = %s")
        params.append(category)
    if province:
        where.append("icp_province = %s")
        params.append(province)
    if exclude_hosts:
        where.append("host != ALL(%s)")
        params.append(sorted(exclude_hosts))
    where_clause = ("WHERE " + " AND ".join(where)) if where else ""
    sql = (
        f"SELECT DISTINCT host FROM asset_library {where_clause} "
        "ORDER BY host"
    )
    if limit:
        sql += " LIMIT %s"
        params.append(limit)
    cursor.execute(sql, params)
    return [r[0] for r in cursor.fetchall()]
