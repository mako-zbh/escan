"""来源适配器：本地 MD/xray 归档 + GitHub 仓库 + 注册表入口。"""

from .base import SourceAdapter, build_source, known_sources, register  # noqa: F401
from .github_repo import register_github_sources  # noqa: F401
from .md_dir import MdDirSource  # noqa: F401
from .xray_dir import XrayDirSource  # noqa: F401

register_github_sources()
