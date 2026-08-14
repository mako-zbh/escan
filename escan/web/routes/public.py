"""健康检查与登录认证（public_router，无需 JWT）（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import time

from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel

from ..auth import (
    create_access_token,
    is_auth_enabled,
    verify_credentials,
    verify_token,
)
from ._common import (
    _LOGIN_MAX_FAILURES,
    _LOGIN_WINDOW_SECONDS,
    _login_failures,
    _login_lock,
)

router = APIRouter()
public_router = APIRouter()

# --- Health ---

@public_router.get("/health", tags=["System"])
async def health():
    return {"status": "ok"}


# --- Auth ---

class LoginRequest(BaseModel):
    username: str
    password: str


@public_router.post("/auth/login", tags=["Auth"])
async def login(body: LoginRequest, request: Request):
    """管理员登录，成功返回 JWT token。"""
    if not is_auth_enabled():
        raise HTTPException(status_code=403, detail="认证未启用（未配置 ADMIN_PASSWORD）")

    client_ip = getattr(request.client, "host", "unknown") if request.client else "unknown"
    now = time.monotonic()

    with _login_lock:
        # 顺带清理过期窗口，防止字典无界增长
        for ip in [k for k, (_, ws) in _login_failures.items() if now - ws > _LOGIN_WINDOW_SECONDS]:
            del _login_failures[ip]
        count, window_start = _login_failures.get(client_ip, (0, now))
        if now - window_start > _LOGIN_WINDOW_SECONDS:
            count, window_start = 0, now
        if count >= _LOGIN_MAX_FAILURES:
            raise HTTPException(status_code=429, detail="尝试次数过多，请稍后再试")

    if not verify_credentials(body.username, body.password):
        with _login_lock:
            _login_failures[client_ip] = (count + 1, window_start)
        raise HTTPException(status_code=401, detail="用户名或密码错误")

    with _login_lock:
        _login_failures.pop(client_ip, None)

    token, expires_at = create_access_token(body.username)
    return {
        "token": token,
        "expires_at": expires_at.isoformat(),
        "username": body.username,
    }


@public_router.get("/auth/check", tags=["Auth"])
async def auth_check(authorization: str | None = Header(default=None)):
    """检查当前 token 是否有效（前端路由守卫用）。"""
    if not is_auth_enabled():
        return {"valid": True, "auth_enabled": False}
    if not authorization:
        raise HTTPException(status_code=401, detail="未提供认证凭据")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="认证格式错误")
    username = verify_token(parts[1])
    if username is None:
        raise HTTPException(status_code=401, detail="token 无效或已过期")
    return {"valid": True, "auth_enabled": True, "username": username}


