"""Web 服务启动器 — 一键启动 FastAPI 后端 + Vite 前端。

用法: uv run escan server
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from ..config import ROOT_DIR
from ..logging_config import get_logger

logger = get_logger("web.launcher")

_FRONTEND_DIR = ROOT_DIR / "frontend"


def launch():
    """启动后端 (port 5050) 和前端 Vite dev server (port 5173)。

    Ctrl+C 同时停止两个服务。
    """
    procs: dict[str, subprocess.Popen] = {}
    shutdown = False
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"

    def _shutdown(_sig=None, _frame=None):
        nonlocal shutdown
        if shutdown:
            return
        shutdown = True
        print("\n正在关闭...")
        for name, p in procs.items():
            p.terminate()
        for name, p in procs.items():
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    # 后端 — uvicorn（监听地址默认 127.0.0.1，可用 HOST 覆盖）
    from .. import config as _cfg
    from .auth import log_auth_bind_warning

    host = _cfg.get("HOST", "127.0.0.1")
    log_auth_bind_warning(logger)

    api = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "escan.web.app:app",
         "--host", host, "--port", "5050", "--log-level", "info"],
        stdout=sys.stdout, stderr=sys.stderr,
        env=env,
    )
    procs["api"] = api

    # 前端 — Vite dev server
    node_modules_dir = _FRONTEND_DIR / "node_modules"
    if node_modules_dir.is_dir():
        try:
            fe = subprocess.Popen(
                ["npm", "run", "dev"],
                cwd=str(_FRONTEND_DIR),
                stdout=sys.stdout, stderr=sys.stderr,
                env=env,
            )
            procs["frontend"] = fe
        except FileNotFoundError:
            logger.warning("npm 命令未找到，前端 Vite 开发服务器无法启动")
        except Exception as e:
            logger.warning("前端 Vite 开发服务器启动失败: %s", e)
    elif not (_FRONTEND_DIR / "dist").is_dir():
        # node_modules 和 dist 都不存在 — 前端完全不可用
        logger.warning(
            "前端依赖未安装，请执行:\n"
            "  cd frontend && npm install && npm run build"
        )

    print()
    print("  eScan v2.0")

    has_dist = (_FRONTEND_DIR / "dist").is_dir()
    has_fe = procs.get("frontend")

    if has_dist:
        print(f"  访问地址: http://localhost:5050  （单端口模式，前端内置）")
    else:
        print(f"  API 文档:  http://localhost:5050/api/docs")
    if has_fe:
        print(f"  Vite Dev:  http://localhost:5173  （热更新开发服务器）")
    print()
    # 监控子进程
    while procs and not shutdown:
        for name in list(procs):
            p = procs[name]
            rc = p.poll()
            if rc is not None:
                if not shutdown:
                    if rc != 0:
                        print(f"\n[{name}] 异常退出 (code={rc})，正在关闭...")
                    _shutdown()
                break
        time.sleep(0.5)
