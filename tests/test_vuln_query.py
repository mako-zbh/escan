"""单元测试 — 漏洞查询 WHERE 构造（_build_vuln_where）

测试 routes.py 中抽取的 _build_vuln_where 函数，覆盖：
- 各种过滤组合（severity / search / has_icp）
- 参数化正确性（防 SQL 注入）
- EXISTS/NOT EXISTS 别名一致性（ir_sub，全库 host 口径，无 hr3/hr2 残留）

routes.py 依赖 psycopg2，通过 sys.modules stub 避免安装。
"""

import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# --- stub psycopg2 避免 import 失败 ---
if "psycopg2" not in sys.modules:
    _pg = types.ModuleType("psycopg2")
    _extras = types.ModuleType("psycopg2.extras")
    _extras.execute_values = lambda *a, **k: None
    _pg.extras = _extras
    _pool = types.ModuleType("psycopg2.pool")
    _pool.ThreadedConnectionPool = type("ThreadedConnectionPool", (), {"__init__": lambda *a, **k: None})
    _pg.pool = _pool
    sys.modules["psycopg2"] = _pg
    sys.modules["psycopg2.extras"] = _extras
    sys.modules["psycopg2.pool"] = _pool

from escan.web.routes import _build_vuln_where


class TestBuildVulnWhere:
    """测试 WHERE 子句构造"""

    def test_no_filters(self):
        """无任何过滤应返回空 WHERE"""
        clause, params = _build_vuln_where("", "", "")
        assert clause == ""
        assert params == []

    def test_severity_only(self):
        clause, params = _build_vuln_where("high", "", "")
        assert "sr.severity = %s" in clause
        assert params == ["high"]

    def test_search_only(self):
        clause, params = _build_vuln_where("", "log4j", "")
        assert "ILIKE" in clause
        assert params == ["%log4j%", "%log4j%"]

    def test_has_icp_yes(self):
        """has_icp=1 应生成 EXISTS（非 NOT EXISTS）"""
        clause, params = _build_vuln_where("", "", "1")
        assert "EXISTS" in clause
        assert "NOT EXISTS" not in clause
        assert params == []

    def test_has_icp_no(self):
        """has_icp=0 应生成 NOT EXISTS"""
        clause, params = _build_vuln_where("", "", "0")
        assert "NOT EXISTS" in clause
        assert params == []

    def test_has_icp_invalid_ignored(self):
        """has_icp 非空非1非0 应忽略"""
        clause, params = _build_vuln_where("", "", "yes")
        assert clause == ""
        assert params == []

    def test_all_filters_combined(self):
        """组合过滤应 AND 连接所有条件"""
        clause, params = _build_vuln_where("critical", "CVE-2024", "1")
        assert "sr.severity = %s" in clause
        assert "ILIKE" in clause
        assert "EXISTS" in clause
        assert " AND " in clause
        assert params == ["critical", "%CVE-2024%", "%CVE-2024%"]

    def test_severity_and_search(self):
        clause, params = _build_vuln_where("medium", "xss", "")
        assert len(params) == 3  # severity + 2个 search
        assert params[0] == "medium"

    def test_where_keyword_present(self):
        """有条件时 clause 应以 WHERE 开头"""
        clause, _ = _build_vuln_where("high", "", "")
        assert clause.startswith("WHERE ")


class TestAliasConsistency:
    """验证 EXISTS 子查询别名统一（消除 hr3/hr2 不一致）"""

    def test_no_old_aliases(self):
        """不应残留 hr3/hr2/ir3 旧别名"""
        for has_icp in ["1", "0"]:
            clause, _ = _build_vuln_where("", "", has_icp)
            assert "hr3" not in clause, f"has_icp={has_icp}: 残留 hr3"
            assert "hr2" not in clause, f"has_icp={has_icp}: 残留 hr2"
            assert "ir3" not in clause, f"has_icp={has_icp}: 残留 ir3"

    def test_uses_unified_aliases(self):
        """应使用 ir_sub 统一别名（全库 host 口径，EXISTS 只查 icp_results）"""
        clause, _ = _build_vuln_where("", "", "1")
        assert "ir_sub" in clause
        assert "icp_results" in clause
        # 全库口径：不再限定同任务（旧口径下「有备案」恒为空）
        assert "hr_sub" not in clause
        assert "task_id = sr.task_id" not in clause

    def test_exists_and_not_exists_same_body(self):
        """EXISTS 和 NOT EXISTS 除前缀外应完全相同"""
        exists_clause, _ = _build_vuln_where("", "", "1")
        not_exists_clause, _ = _build_vuln_where("", "", "0")

        # 去掉 NOT 前缀后应相同
        exists_body = exists_clause.replace("EXISTS (", "X (", 1)
        not_exists_body = not_exists_clause.replace("NOT EXISTS (", "X (", 1)
        assert exists_body == not_exists_body
