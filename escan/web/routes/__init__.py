"""Web API 路由包（按域拆分）。

各域模块自带 APIRouter；本模块聚合为顶层 router / public_router，
保持 `from .routes import router, public_router` 的既有导入方式不变。
"""

from fastapi import APIRouter

from . import (  # noqa: F401
    assets,
    config,
    icp,
    intel,
    proxy,
    public,
    scans,
    settings,
    stats,
    tasks,
    templates,
    vulnerabilities,
)
from ._common import (  # noqa: F401
    _build_vuln_where,
    _scan_stop_events,
    _scan_threads,
    _thread_kinds,
)
from .settings import (  # noqa: F401
    SettingsSaveRequest,
    _write_env_local,
    save_settings,
)

router = APIRouter()
# 公开路由（无需鉴权）：health、auth/login、auth/check、SSE 流
public_router = APIRouter()

# 业务域（JWT 保护，由 app.py 统一挂 dependencies=[Depends(require_auth)]）
for _mod in (stats, tasks, templates, scans, icp, assets, intel,
             vulnerabilities, config, proxy, settings):
    router.include_router(_mod.router)

# 公开端点
public_router.include_router(public.public_router)
public_router.include_router(scans.public_router)
