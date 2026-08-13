"""JWT 认证模块 — 单管理员模式。

登录端点校验 ADMIN_USERNAME/ADMIN_PASSWORD 后签发 JWT；
业务端点通过 require_auth 依赖验证 Authorization: Bearer <token>。

ADMIN_PASSWORD 为空时禁用认证（回退无鉴权模式）。
JWT_SECRET 为空时启动时随机生成（重启后 token 失效）。

注意：不从 config.py import 模块级常量（ADMIN_PASSWORD 等），
因为那些值在 config.py 模块加载时固化，config 热重载不更新它们。
这里通过 config.get() 实时读取，确保 .env.local 修改后立即生效。
"""

from __future__ import annotations

import hmac
import logging
import os
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Header, HTTPException

from .. import config as _cfg

logger = logging.getLogger("web.auth")


def _get_admin_password() -> str:
    """实时读取管理员密码（支持 config 热重载）。"""
    return _cfg.get("ADMIN_PASSWORD") or os.environ.get("ADMIN_PASSWORD", "")


def _get_admin_username() -> str:
    return _cfg.get("ADMIN_USERNAME") or os.environ.get("ADMIN_USERNAME", "admin")


_cached_jwt_secret: str | None = None


def _get_jwt_secret() -> str:
    """获取 JWT 签名密钥。

    JWT_SECRET 非空时使用配置值（支持热重载）；
    为空时生成一个随机密钥并缓存在进程生命周期内（重启后失效）。
    """
    global _cached_jwt_secret
    secret = _cfg.get("JWT_SECRET")
    if not secret:
        if _cached_jwt_secret is None:
            _cached_jwt_secret = secrets.token_urlsafe(32)
        return _cached_jwt_secret
    return secret


def _get_expire_hours() -> int:
    try:
        return int(_cfg.get("JWT_EXPIRE_HOURS") or os.environ.get("JWT_EXPIRE_HOURS", "24"))
    except (ValueError, TypeError):
        return 24


def is_auth_enabled() -> bool:
    """认证是否启用（ADMIN_PASSWORD 非空即启用）。"""
    return bool(_get_admin_password())


def verify_credentials(username: str, password: str) -> bool:
    """校验用户名密码（恒定时间比较防时序攻击）。"""
    if not is_auth_enabled():
        return False
    admin_user = _get_admin_username()
    admin_pass = _get_admin_password()
    user_ok = hmac.compare_digest(username, admin_user)
    pass_ok = hmac.compare_digest(password, admin_pass)
    return user_ok and pass_ok


def create_access_token(username: str) -> tuple[str, datetime]:
    """签发 JWT，返回 (token, expires_at)。"""
    expires_at = datetime.now(timezone.utc) + timedelta(hours=_get_expire_hours())
    payload = {
        "sub": username,
        "exp": expires_at,
        "iat": datetime.now(timezone.utc),
    }
    token = jwt.encode(payload, _get_jwt_secret(), algorithm="HS256")
    return token, expires_at


def verify_token(token: str) -> str | None:
    """验证 JWT，返回 username 或 None。"""
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=["HS256"])
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


def is_loopback_host(host: str | None) -> bool:
    """判断监听地址是否为回环地址（用于无认证部署的安全检查）。"""
    import ipaddress

    if not host:
        return False
    host = host.strip().lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def log_auth_bind_warning(logger, host: str | None = None) -> None:
    """按认证开关与监听地址输出安全提示（服务启动时调用）。

    认证未启用（ADMIN_PASSWORD 为空）时：
    - 监听回环地址 → info 提示
    - 监听非回环地址（如 0.0.0.0）→ warning 告警，任何网络可达者都能完全管理
    """
    host = host or _cfg.get("HOST", "127.0.0.1")
    if is_auth_enabled():
        return
    if is_loopback_host(host):
        logger.info("认证未启用（无密码模式），服务仅监听回环地址 %s", host)
    else:
        logger.warning(
            "认证未启用且监听非回环地址 %s：任何能访问该地址的人都能完全管理本服务。"
            "请设置 ADMIN_PASSWORD，或将 HOST 改为 127.0.0.1",
            host,
        )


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
