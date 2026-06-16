"""JWT 认证模块 — 单管理员模式。

登录端点校验 ADMIN_USERNAME/ADMIN_PASSWORD 后签发 JWT；
业务端点通过 require_auth 依赖验证 Authorization: Bearer <token>。

ADMIN_PASSWORD 为空时禁用认证（回退无鉴权模式）。
JWT_SECRET 为空时启动时随机生成（重启后 token 失效）。
"""

from __future__ import annotations

import hmac
import logging
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Header, HTTPException

from ..config import ADMIN_PASSWORD, ADMIN_USERNAME, JWT_EXPIRE_HOURS, JWT_SECRET

logger = logging.getLogger("web.auth")

# JWT_SECRET 未配置时启动时随机生成（进程重启后失效）
_jwt_secret = JWT_SECRET or secrets.token_urlsafe(32)
if not JWT_SECRET:
    logger.warning(
        "JWT_SECRET 未配置，使用随机密钥（重启后已签发的 token 将失效）。"
        "建议在 .env.local 中设置固定 JWT_SECRET。"
    )


def is_auth_enabled() -> bool:
    """认证是否启用（ADMIN_PASSWORD 非空即启用）。"""
    return bool(ADMIN_PASSWORD)


def verify_credentials(username: str, password: str) -> bool:
    """校验用户名密码（恒定时间比较防时序攻击）。"""
    if not is_auth_enabled():
        return False
    user_ok = hmac.compare_digest(username, ADMIN_USERNAME)
    pass_ok = hmac.compare_digest(password, ADMIN_PASSWORD)
    return user_ok and pass_ok


def create_access_token(username: str) -> tuple[str, datetime]:
    """签发 JWT，返回 (token, expires_at)。"""
    expires_at = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRE_HOURS)
    payload = {
        "sub": username,
        "exp": expires_at,
        "iat": datetime.now(timezone.utc),
    }
    token = jwt.encode(payload, _jwt_secret, algorithm="HS256")
    return token, expires_at


def verify_token(token: str) -> str | None:
    """验证 JWT，返回 username 或 None。"""
    try:
        payload = jwt.decode(token, _jwt_secret, algorithms=["HS256"])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


def require_auth(authorization: str | None = Header(default=None)) -> str:
    """FastAPI 依赖：验证 Authorization: Bearer <token>。

    认证未启用时直接放行（向后兼容无密码部署）。
    """
    # 认证未启用：放行（无密码部署模式）
    if not is_auth_enabled():
        return "anonymous"

    if not authorization:
        raise HTTPException(status_code=401, detail="未提供认证凭据")

    # 提取 Bearer token
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(status_code=401, detail="认证格式错误，应为 Bearer <token>")

    username = verify_token(parts[1])
    if username is None:
        raise HTTPException(status_code=401, detail="token 无效或已过期")

    return username


def require_auth_query(token: str | None = None) -> str:
    """通过 query 参数验证 token（用于 SSE 端点，EventSource 不支持 header）。

    用法：require_auth_query(request.query_params.get("token"))
    """
    if not is_auth_enabled():
        return "anonymous"

    if not token:
        raise HTTPException(status_code=401, detail="SSE 流缺少 token 参数")

    username = verify_token(token)
    if username is None:
        raise HTTPException(status_code=401, detail="token 无效或已过期")

    return username
