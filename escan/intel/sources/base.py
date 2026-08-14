"""来源适配器注册表。"""

from __future__ import annotations

import abc
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..models import RawIntel

_SOURCE_BUILDERS: dict[str, Callable[[], SourceAdapter]] = {}
_registry_lock = threading.Lock()


def register(name: str, builder) -> None:
    """注册来源构建函数：name → SourceAdapter 实例。"""
    with _registry_lock:
        _SOURCE_BUILDERS[name] = builder


def build_source(name: str):
    """按名称构建来源适配器；未注册返回 None。"""
    builder = _SOURCE_BUILDERS.get(name)
    if builder is None:
        return None
    return builder()


def known_sources() -> list[str]:
    return sorted(_SOURCE_BUILDERS.keys())


class SourceAdapter(abc.ABC):
    """来源适配器接口。

    实现要点：
    - fetch() 返回 (items, next_cursor)：增量同步时把 next_cursor 存进
      intel_sync_state，下次 fetch(since=cursor) 只取新增内容。
    - 每条 RawIntel 的 source_id 必须在该来源内稳定唯一（如 repo 相对路径），
      否则幂等记账会失准。
    """

    name: str = ""

    @abc.abstractmethod
    def fetch(
        self,
        since: str | None = None,
        limit: int | None = None,
        stop_event: threading.Event | None = None,
    ) -> tuple[list[RawIntel], str | None]:
        """拉取增量条目。

        Returns:
            (items, next_cursor)：next_cursor 为 None 表示无增量游标概念。
        """
