"""FastAPI 应用入口（迁移自 Flask）。

单端口模式：后端 5050 端口同时提供 API (/api/*) 和前端静态页面 (/*)。
"""

from __future__ import annotations

import logging
import os
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .routes import public_router, router

logger = logging.getLogger("web.app")

# 后台数据治理调度间隔（秒），默认 1 小时；可通过环境变量覆盖
_MAINTENANCE_INTERVAL = int(os.environ.get("MAINTENANCE_INTERVAL", "3600"))
_SCAN_LOG_RETAIN_DAYS = int(os.environ.get("SCAN_LOG_RETAIN_DAYS", "30"))
_maintenance_stop: threading.Event | None = None
_maintenance_thread: threading.Thread | None = None

# 前端构建产物目录（相对于项目根）
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"


def _mount_frontend(app: FastAPI) -> None:
    """如果存在构建产物，挂载前端静态文件并添加 SPA 兜底路由。"""
    if not _FRONTEND_DIST.is_dir():
        return

    # 子目录静态文件挂载（只挂载包含文件的目录，避免空目录占用路由）
    for subdir in ["assets", "css", "js"]:
        p = _FRONTEND_DIST / subdir
        if p.is_dir() and any(p.iterdir()):
            app.mount(f"/{subdir}", StaticFiles(directory=str(p)), name=f"fe_{subdir}")

    # 根路径 → index.html
    @app.get("/", include_in_schema=False)
    async def root():
        return FileResponse(str(_FRONTEND_DIST / "index.html"))

    # SPA 兜底：非 /api/* 路径均返回 index.html
    # 安全：resolve 后必须仍位于 _FRONTEND_DIST 内，杜绝 ..%2f 路径遍历
    # 读取项目根配置文件（.env.local 等）——该路由无 JWT 保护。
    _dist_root = _FRONTEND_DIST.resolve()

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa_fallback(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404)
        fp = (_FRONTEND_DIST / full_path).resolve()
        if fp.is_file() and (fp == _dist_root or _dist_root in fp.parents):
            return FileResponse(str(fp))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))


def _run_startup_tasks() -> None:
    """启动时执行：DB 迁移 + 清理僵死 running 任务 + 首次数据治理。

    DB 未配置时静默跳过；任何异常仅记录日志，不阻断启动。
    """
    try:
        from ..database.connection import get_cursor
        from ..database.dao import reap_stale_tasks
        from ..database.maintenance import run_maintenance
        from ..database.models import migrate

        # 1) 增量迁移（幂等，已是最新则无操作）
        with get_cursor() as cur:
            if cur is not None:
                migrate(cur)
                # 2) 清理上次进程崩溃遗留的 running 任务
                reap_stale_tasks(cur)
                # 3) 启动时立即执行一次数据治理
                run_maintenance(retain_log_days=_SCAN_LOG_RETAIN_DAYS)
            else:
                logger.info("数据库不可用，启动任务跳过（服务正常运行，仅限无 DB 模式）")
    except Exception as e:
        logger.warning("启动任务执行失败（不阻断服务）: %s", e)


def _maintenance_loop(stop_event: threading.Event) -> None:
    """后台数据治理循环：每隔 _MAINTENANCE_INTERVAL 秒执行一次。"""
    from ..database.maintenance import run_maintenance
    while not stop_event.wait(_MAINTENANCE_INTERVAL):
        try:
            run_maintenance(retain_log_days=_SCAN_LOG_RETAIN_DAYS)
        except Exception as e:
            logger.warning("后台数据治理异常: %s", e, exc_info=True)


def _register_events_bridge() -> None:
    """订阅进程内事件总线并转发到 SSE（pipeline → events → web 单向解耦）。

    pipeline 只发布事件（escan/events），本桥是唯一把事件接入 sse_manager 的地方。
    publish_sync 在无订阅者时为 no-op，重复注册也只是幂等多一跳转发，
    lifespan 单次调用保证只注册一次。
    """
    from .. import events
    from .sse import sse_manager

    def _forward(topic: str, event: str, data: dict) -> None:
        sse_manager.publish_sync(topic, event, data)

    events.subscribe(events.WILDCARD, _forward)
    logger.info("事件总线 → SSE 桥接已注册")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期：启动时迁移 DB + 清理僵死任务 + 启动后台数据治理。"""
    global _maintenance_stop, _maintenance_thread

    # 事件总线桥接（订阅必须在任何扫描任务启动前完成）
    _register_events_bridge()

    # 启动任务（DB 迁移、数据治理）放到后台线程执行，不阻塞 HTTP 请求
    threading.Thread(
        target=_run_startup_tasks, daemon=True, name="escan-startup",
    ).start()

    # 启动后台数据治理线程（daemon，服务退出时自动结束）
    _maintenance_stop = threading.Event()
    _maintenance_thread = threading.Thread(
        target=_maintenance_loop, args=(_maintenance_stop,),
        name="escan-maintenance", daemon=True,
    )
    _maintenance_thread.start()
    logger.info("后台数据治理已启动（间隔 %ds）", _MAINTENANCE_INTERVAL)

    # 无认证 + 非回环监听的安全告警（依据 config.get("HOST") 实时读取）
    from .auth import log_auth_bind_warning
    log_auth_bind_warning(logger)

    yield

    # 关闭：通知后台线程退出
    if _maintenance_stop is not None:
        _maintenance_stop.set()


def create_app() -> FastAPI:
    app = FastAPI(
        title="eScan API",
        description="漏洞扫描工具链 — FOFA + Nuclei + ICP + AI 模板生成",
        version="2.0",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )

    # 单端口同源部署（Vite dev 也经 /api 代理），无需 CORS；
    # allow_origins=["*"] + allow_credentials=True 组合本身不合规范且扩大暴露面
    # （原配置已移除）。若确需跨域访问，按来源显式收敛后重新开启。
    # app.add_middleware(
    #     CORSMiddleware,
    #     allow_origins=["*"],
    #     allow_credentials=True,
    #     allow_methods=["*"],
    #     allow_headers=["*"],
    # )

    # API 路由注册
    # public_router: 无需鉴权（health、auth/login、auth/check、SSE 流）
    # router: 全部业务端点，需要 JWT 鉴权
    from fastapi import Depends

    from .auth import require_auth

    app.include_router(public_router, prefix="/api")
    app.include_router(router, prefix="/api", dependencies=[Depends(require_auth)])

    # 前端静态文件（兜底）
    _mount_frontend(app)

    return app


app = create_app()


def main():
    """直接启动 FastAPI（兼容旧 launcher 的 subprocess 调用）。

    监听地址默认 127.0.0.1（HOST 配置）；无认证时改为 0.0.0.0 会告警。
    """
    import uvicorn

    from .. import config as _cfg
    from .auth import log_auth_bind_warning

    host = _cfg.get("HOST", "127.0.0.1")
    log_auth_bind_warning(logger)
    uvicorn.run(app, host=host, port=5050)
