"""配置文件读写（脱敏 + 热重载）（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import os
from pathlib import Path as FsPath

from fastapi import APIRouter, Header, HTTPException, Query, Request

from ..models import (
    ConfigUpdateRequest,
)
from ._common import (
    logger,
)

router = APIRouter()

# --- Config ---

_CONFIG_FILES = {
    "env": FsPath(__file__).resolve().parent.parent.parent / ".env",
    "local": FsPath(__file__).resolve().parent.parent.parent / ".env.local",
}

# 视为敏感的键名（值需脱敏）。匹配时忽略大小写 + 部分匹配。
_SENSITIVE_KEYWORDS = ("KEY", "SECRET", "PASSWORD", "PASSWD", "PWD", "TOKEN", "COOKIE", "CREDENTIAL")


def _is_sensitive_key(key: str) -> bool:
    k = key.upper()
    return any(w in k for w in _SENSITIVE_KEYWORDS)


def _redact_config_content(content: str) -> str:
    """脱敏配置内容：保留键名和注释，敏感值替换为占位符。

    保留结构（键名、注释、非敏感值、空值键）便于在配置页判断「哪些已配置」，
    敏感值统一替换为 <redacted>，避免通过 API 泄露密钥。
    空值键（KEY= 或 KEY=""）不脱敏，以免误导用户以为有值。
    """
    redacted_lines = []
    for line in content.splitlines():
        stripped = line.strip()
        # 保留空行、注释、非键值行
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            redacted_lines.append(line)
            continue
        key, sep, value = line.partition("=")
        # 空值键不脱敏（KEY= / KEY="" / KEY='' 均视为无值）
        raw_val = value.strip().strip("\"'")
        if _is_sensitive_key(key.strip()) and raw_val:
            redacted_lines.append(f"{key}=<redacted>")
        else:
            redacted_lines.append(line)
    return "\n".join(redacted_lines)


def _restore_redacted(current_path: FsPath, new_content: str) -> str:
    """恢复提交内容中的脱敏占位符为当前文件中的原值。

    前端配置页将敏感值显示为 <redacted>，用户保存时这些字段会以字面
    "<redacted>" 提交。此函数优先从当前文件读取原值恢复，若文件本身
    已被外部工具脱敏（<redacted>），则回退到 os.environ 中的值。
    """
    if "<redacted>" not in new_content:
        return new_content

    import os

    # 建立 key → original_value 映射
    # 优先级：当前文件 > os.environ（防御外部工具已将文件脱敏的场景）
    old_kv: dict[str, str] = {}
    try:
        if current_path.is_file():
            old_text = current_path.read_text(encoding="utf-8")
            for line in old_text.splitlines():
                if "=" in line and not line.strip().startswith("#"):
                    key, _, val = line.partition("=")
                    old_kv[key.strip()] = val.strip()
    except Exception:
        pass  # 读失败时继续走 os.environ 回退

    # 逐行处理新内容
    restored_lines = []
    for line in new_content.splitlines():
        stripped = line.strip()
        if "<redacted>" not in stripped or "=" not in stripped or stripped.startswith("#"):
            restored_lines.append(line)
            continue
        key, _, val = stripped.partition("=")
        key_stripped = key.strip()
        val_stripped = val.strip().strip("\"'")
        if val_stripped == "<redacted>":
            # 恢复原值：优先用文件中的值（非 <redacted>），否则从 os.environ 读取
            original = old_kv.get(key_stripped, "")
            if original and "<redacted>" not in original:
                pass  # 使用文件中的值
            else:
                original = os.environ.get(key_stripped, "")
            if original and "<redacted>" not in original:
                indent = line[:len(line) - len(line.lstrip())]
                restored_lines.append(f"{indent}{key_stripped}={original}")
                continue
        restored_lines.append(line)

    return "\n".join(restored_lines)


def _check_admin_access(request: Request | None, x_admin_token: str | None) -> None:
    """校验配置写操作权限。

    鉴权策略（满足任一即放行）：
    1. 请求头 X-Admin-Token 与环境变量 ADMIN_TOKEN 匹配（生产部署推荐）
    2. 未配置 ADMIN_TOKEN 且请求来自 localhost（本地开发友好）

    否则抛 403。
    """
    admin_token = os.environ.get("ADMIN_TOKEN", "").strip()
    client_host = getattr(request.client, "host", "") if (request is not None and request.client) else ""

    # 策略1：token 匹配（使用恒定时间比较防时序攻击）
    if admin_token and x_admin_token:
        import hmac
        if hmac.compare_digest(admin_token, x_admin_token):
            return
        raise HTTPException(status_code=403, detail="管理员 token 无效")

    # 策略2：未配置 token + localhost 放行
    if not admin_token and client_host in ("127.0.0.1", "::1", "localhost"):
        return

    # 未配置 token 且非 localhost：拒绝远程写
    if not admin_token:
        raise HTTPException(
            status_code=403,
            detail="远程访问被拒：请设置 ADMIN_TOKEN 环境变量并通过 X-Admin-Token 请求头鉴权",
        )

    # 配置了 token 但请求未带 token
    raise HTTPException(status_code=403, detail="缺少 X-Admin-Token 请求头")


@router.get("/config", tags=["Config"])
def get_config(
    source: str = Query(default="env", description="env | local"),
    request: Request = None,  # type: ignore[assignment]  # FastAPI 注入，可选默认
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    """读取配置文件内容。

    默认返回脱敏内容（敏感值替换为 <redacted>）。
    传 X-Admin-Token 且匹配 ADMIN_TOKEN 时返回明文。
    """
    try:
        config_file = _CONFIG_FILES.get(source)
        if not config_file:
            raise HTTPException(status_code=400, detail=f"无效的 source: {source}，可选: env, local")
        if config_file.is_file():
            with open(config_file, encoding="utf-8") as f:
                content = f.read()
        else:
            content = ""

        # 判断是否返回明文：仅在 token 匹配时（恒定时间比较防时序攻击）
        admin_token = os.environ.get("ADMIN_TOKEN", "").strip()
        if admin_token and x_admin_token:
            import hmac as _hmac
            reveal = _hmac.compare_digest(admin_token, x_admin_token)
        else:
            reveal = False
        if not reveal:
            content = _redact_config_content(content)

        return {"path": str(config_file), "content": content, "source": source, "redacted": not reveal}
    except HTTPException:
        raise
    except Exception as e:
        logger.error("读取配置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="读取配置失败") from None


@router.put("/config", tags=["Config"])
def update_config(
    body: ConfigUpdateRequest,
    source: str = Query(default="env", description="env | local"),
    request: Request = None,  # type: ignore[assignment]  # FastAPI 注入，可选默认
    x_admin_token: str | None = Header(default=None, alias="X-Admin-Token"),
):
    """更新配置文件（需鉴权）。

    鉴权：X-Admin-Token 匹配 ADMIN_TOKEN；或未配置 token 时仅允许 localhost。
    """
    _check_admin_access(request, x_admin_token)

    content = body.content
    if not isinstance(content, str):
        raise HTTPException(status_code=400, detail="content 必须是字符串")

    config_file = _CONFIG_FILES.get(source)
    if not config_file:
        raise HTTPException(status_code=400, detail=f"无效的 source: {source}，可选: env, local")

    try:
        backup_path = str(config_file) + ".bak"
        if config_file.is_file():
            import shutil
            shutil.copy2(str(config_file), backup_path)

        # 恢复脱敏占位符：将 <redacted> 替换为当前文件中的原值
        # 防止前端提交脱敏内容时将敏感字段覆盖为字面 "<redacted>"
        restored = _restore_redacted(config_file, content)
        if restored != content:
            logger.info("已恢复 %d 个脱敏字段的原值", sum(1 for a, b in zip(content.splitlines(), restored.splitlines()) if a != b))

        config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(config_file, "w", encoding="utf-8") as f:
            f.write(restored)

        from ...config import reload_env
        reload_env()

        logger.info("配置文件已更新: %s", config_file)
        return {"path": str(config_file), "saved": True, "backup": backup_path, "source": source}
    except Exception as e:
        logger.error("更新配置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="更新配置失败") from None


