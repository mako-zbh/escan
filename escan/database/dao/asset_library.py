"""资产库（asset_library）数据访问。"""

from typing import Any

from .common import _ASSET_LIB_COLUMNS, _row_to_asset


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
            SELECT host, port, scheme, COUNT(*) AS vuln_count, MAX(severity) AS severity_max
            FROM vuln_hits
            GROUP BY 1, 2, 3
        )
        INSERT INTO asset_library
            (host, port, scheme, title, fingerprints, category, engines,
             icp_number, icp_company, icp_province, icp_nature,
             template_count, url_count, task_count, vuln_count, severity_max,
             first_seen_at, last_seen_at)
        SELECT u.host, u.port, u.scheme, a.title,
               COALESCE(a.fingerprints, '{}'), c.category, COALESCE(a.engines, '{}'),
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
    sql = sql.replace("__HF_DA__", hf_da).replace("__HF_HR__", hf_hr)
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


def list_asset_library(cursor: Any, limit: int = 50, offset: int = 0,
                       category: str = "", icp_province: str = "",
                       has_icp: str = "", engine: str = "",
                       vuln_only: bool = False, q: str = "") -> tuple[list[dict], int]:
    """资产库列表（筛选 + 搜索 + 分页），返回 (items, total)。"""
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
    cols = ", ".join(_ASSET_LIB_COLUMNS)

    cursor.execute(
        f"SELECT COUNT(*) FROM asset_library {where_clause}", params,
    )
    total = cursor.fetchone()[0]

    cursor.execute(
        f"SELECT {cols} FROM asset_library {where_clause} "
        "ORDER BY last_seen_at DESC NULLS LAST, host "
        "LIMIT %s OFFSET %s",
        params + [limit, offset],
    )
    return [_row_to_asset(r) for r in cursor.fetchall()], total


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
