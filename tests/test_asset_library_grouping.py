"""资产库实体×指纹查重回归测试（2026-12-12 资产严格查重）。

口径（用户决策）：同一实体（IP 或主域）下，指纹确凿相同（非通用 title 优先、
其次组件集）的行合并为一条逻辑资产；指纹为空或仅通用标题视为无证据，
保持独立行（无确凿差异不判异）。本文件锚定：指纹判据、组键 SQL、
聚合口径（SUM/权重 severity）、hunter component 解析、入库链路。
"""

import inspect

from escan.database.dao import asset_library as al_dao
from escan.database.dao.common import (
    GENERIC_ASSET_TITLES,
    generic_title_expr,
    is_generic_asset_title,
    root_domain_expr,
    severity_max_text_expr,
)


class TestGenericTitle:
    """通用标题黑名单：以通用词开头 = 无指纹证据（防误合并的关键闸门）。"""

    def test_generic_titles_blocked(self):
        assert is_generic_asset_title("用户登录")
        assert is_generic_asset_title(" 用户登录 ")
        assert is_generic_asset_title("Login")
        assert is_generic_asset_title("INDEX OF /")
        assert is_generic_asset_title("404 Not Found")
        assert is_generic_asset_title("...")
        assert is_generic_asset_title(None)
        assert is_generic_asset_title("")

    def test_specific_titles_pass(self):
        # 产品名/系统名不是通用词——哪怕包含"用户登录"字样也不整段抹掉
        assert not is_generic_asset_title("LEAN MES - 用户登录")
        assert not is_generic_asset_title("综合安防管理平台")
        assert not is_generic_asset_title("明源地产ERP")
        assert not is_generic_asset_title("国标28181")

    def test_sql_expr_uses_same_terms(self):
        """SQL 表达式与 Python 判定共用同一常量源（防两处漂移）。"""
        import re

        expr = generic_title_expr("btrim(COALESCE(title, ''))")
        for term in GENERIC_ASSET_TITLES:
            # "..." 等含特殊字符的词会被 re.escape 成转义形式
            assert term in expr or re.escape(term) in expr
        assert expr.startswith("(")


class TestRootDomainExpr:
    """主域提取表达式：token 注入完整、两级公有后缀分支存在、IP 原样返回。"""

    def test_token_substituted(self):
        expr = root_domain_expr("al.host")
        assert "__HOST__" not in expr
        assert "al.host" in expr
        assert "WHEN" in expr  # CASE 分支结构保留

    def test_multi_level_suffix_branch(self):
        expr = root_domain_expr("host")
        # 两级公有后缀（com.cn / co.uk 等）走末三段；其余末两段
        assert "\\.(com|net|org|gov|edu|ac|co)\\.(cn|uk|jp|hk|tw|kr|mo|au|in|br" in expr
        assert "[^.]+\\.[^.]+\\.[^.]+$" in expr
        assert "[^.]+\\.[^.]+$" in expr
        # IPv4 原样返回分支
        assert "\\d{1,3}(\\.\\d{1,3}){3}" in expr

    def test_vuln_list_shares_builder(self):
        """漏洞列表 root_domain 与资产分组必须同源（防两套后缀表漂移）。"""
        from escan.database.dao import results as res_dao

        src = inspect.getsource(res_dao)
        assert "root_domain_expr(" in src


class TestSeverityMaxExpr:
    """文本 MAX(severity) 按字母序会把 critical 盖成 medium——必须权重排序取顶。"""

    def test_ranked_array_agg(self):
        expr = severity_max_text_expr("sr.severity")
        assert "(array_agg(sr.severity ORDER BY" in expr
        assert "WHEN 'critical' THEN 5" in expr
        assert "WHEN 'high' THEN 4" in expr
        assert "DESC NULLS LAST" in expr

    def test_refresh_no_text_max(self):
        """refresh 资产库的 severity_max 不再使用文本 MAX。"""
        src = inspect.getsource(al_dao.refresh_asset_library)
        assert "MAX(severity) AS severity_max" not in src
        assert "__SEVMAX__ AS severity_max" in src


class TestFingerprintGate:
    """指纹证据判据 SQL：非通用 title 优先、其次组件集、皆无 = NULL（独立行）。"""

    def test_fp_expr_structure(self):
        """非通用 title 优先、其次组件集；通用 title 落组件分支而非整行无证据。"""
        expr = al_dao._ASSET_FP_EXPR
        assert expr.index("NOT (") < expr.index("'t:'") < expr.index("'c:'")
        assert "ELSE NULL" in expr

    def test_group_key_keeps_evidenceless_rows_independent(self):
        """空指纹行以行自身键成组（用户决策：无证据不合并）；有指纹按实体×指纹。"""
        gk = al_dao._ASSET_GROUP_KEY_EXPR
        assert "'u:' || b.host || ':' || b.port::text || ':' || b.scheme" in gk
        assert "b.entity || '|' || b.fp" in gk

    def test_list_sql_grouping_and_aggregates(self):
        src = inspect.getsource(al_dao.list_asset_library)
        assert "GROUP BY group_key" in src
        assert "SUM(vuln_count)" in src
        assert "SUM(template_count)" in src
        # f-string 内以表达式形式注入权重排序取顶（防退回文本 MAX）
        assert 'severity_max_text_expr("severity_max")' in src
        assert "member_count" in src and "member_hosts" in src and "member_ports" in src
        # 代表成员确定性排序（可进详情页）——f-string 内引用模块常量
        assert "{_ASSET_REP_ORDER}" in src
        assert al_dao._ASSET_REP_ORDER == "length(host) ASC, host ASC, port ASC, scheme ASC"

    def test_base_sql_entity_branch(self):
        base = al_dao._asset_lib_base_sql("WHERE 1=1")
        assert "'ip' ELSE 'domain'" in base
        assert "FROM asset_library al" in base
        assert "WHERE 1=1" in base
        assert "AS group_key" in base


class TestRefreshComponents:
    """refresh 聚合 components 列（v15 迁移），存量 NULL、新扫描起积累。"""

    def test_comp_agg_and_upsert(self):
        src = inspect.getsource(al_dao.refresh_asset_library)
        assert "comp_agg AS" in src
        assert "ARRAY_AGG(DISTINCT c ORDER BY c) AS components" in src
        assert "components = EXCLUDED.components" in src
        assert "COALESCE(comp.components, '{}')" in src

    def test_migration_v15_exists(self):
        from escan.database.models import MIGRATIONS

        v15 = [m for m in MIGRATIONS if m[0] == 15]
        assert v15, "缺 v15 迁移（components 列）"
        assert "discovered_assets" in v15[0][2]
        assert "asset_library" in v15[0][2]
        assert MIGRATIONS[-1][0] == 15


class TestHunterComponentParsing:
    """hunter 官方 API component 字段解析：去版本、排序、容错。"""

    def test_parse_pairs(self):
        from escan.pipeline.hunter import _parse_hunter_components

        assert _parse_hunter_components([["Shiro", "1.0"], ["Nginx", ""]]) == \
            ["Nginx", "Shiro"]

    def test_parse_plain_strings(self):
        from escan.pipeline.hunter import _parse_hunter_components

        assert _parse_hunter_components(["A", " B "]) == ["A", "B"]

    def test_empty_or_junk_returns_none(self):
        from escan.pipeline.hunter import _parse_hunter_components

        assert _parse_hunter_components(None) is None
        assert _parse_hunter_components([]) is None
        assert _parse_hunter_components("junk") is None
        assert _parse_hunter_components([["", ""], [None, 1], 42]) is None

    def test_official_query_uses_components(self):
        from escan.pipeline import hunter as hunter_mod

        src = inspect.getsource(hunter_mod._query_official)
        assert "_parse_hunter_components(item.get(\"component\"))" in src


class TestInsertCarriesComponents:
    """采集入库链路：_asset_record 透传 + INSERT 清洗（去空/去重/升序/空→NULL）。"""

    def test_asset_record_passthrough(self):
        from escan.pipeline.fofa import FofaAsset
        from escan.pipeline.steps.common import _asset_record

        asset = FofaAsset(url="http://a.com", host="a.com", port=80,
                          components=["Nginx", "Shiro"])
        rec = _asset_record(asset, "hunter", "q")
        assert rec["components"] == ["Nginx", "Shiro"]

    def test_insert_normalizes_components(self):
        from escan.database.dao import assets as assets_dao

        src = inspect.getsource(assets_dao.insert_discovered_assets)
        assert "components" in src
        assert "sorted(" in src
        assert "url_hash, components" in src
