"""引擎分发与 FOFA/Hunter 查询语法构造。

monkeypatch 缝：批量/单条查询函数在本模块命名空间，
测试与调用方经 resolve_query_fn / resolve_single_query_fn 间接使用。
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .fofa import query_fofa, query_fofa_multiple


def resolve_query_fn(engine: str) -> Callable[..., list[Any]]:
    """根据引擎名返回对应的批量查询函数。"""
    if engine == "hunter":
        from .hunter import query_hunter_multiple
        return query_hunter_multiple
    return query_fofa_multiple


def resolve_single_query_fn(engine: str) -> Callable[..., list[Any]]:
    """根据引擎名返回对应的单条查询函数。"""
    if engine == "hunter":
        from .hunter import query_hunter
        return query_hunter
    return query_fofa


def build_region_clause(region: str) -> str:
    """将地域输入转为 FOFA/Hunter 地域过滤片段。

    规则：2-3 位纯大写字母 → country="XX"，其余 → region="XX"
    空字符串 → 不追加过滤。
    """
    region = (region or "").strip()
    if not region:
        return ""
    if region.isascii() and region.isupper() and 2 <= len(region) <= 3 and region.isalpha():
        return f'country="{region}"'
    return f'region="{region}"'
