"""设置页固定表单（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

from pathlib import Path as FsPath

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from ._common import (
    logger,
)

router = APIRouter()

# --- Settings（设置页固定表单） ---

class SettingsSaveRequest(BaseModel):
    values: dict[str, str] = {}


def _env_local_path() -> FsPath:
    """.env.local 绝对路径（ROOT_DIR 下，桌面/开发模式通用）。"""
    from ...config import ROOT_DIR
    return FsPath(ROOT_DIR) / ".env.local"


def _write_env_local(updates: dict[str, str]) -> None:
    """把表单值写入 .env.local：仅更新/追加表单键，保留其他键与注释。"""
    env_file = _env_local_path()
    backup = str(env_file) + ".bak"
    import shutil
    if env_file.is_file():
        shutil.copy2(str(env_file), backup)

    lines: list[str] = []
    if env_file.is_file():
        lines = env_file.read_text(encoding="utf-8").splitlines()

    new_lines: list[str] = []
    updated: set[str] = set()
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in updates:
                new_lines.append(f"{k}={updates[k]}")
                updated.add(k)
                continue
        new_lines.append(line)
    for k, v in updates.items():
        if k not in updated:
            new_lines.append(f"{k}={v}")
    new_lines.append("")

    env_file.write_text("\n".join(new_lines), encoding="utf-8")

    from ...config import reload_env
    reload_env()


@router.get("/settings/meta", tags=["Settings"])
def settings_meta():
    """设置页字段 schema（唯一数据源）。"""
    from ..settings_fields import SETTINGS_FIELDS, SETTINGS_GROUPS
    return {"groups": SETTINGS_GROUPS, "fields": SETTINGS_FIELDS}


@router.get("/settings", tags=["Settings"])
def get_settings():
    """当前生效的配置值（明文，JWT 保护）。"""
    from ... import config as _cfg
    from ..settings_fields import SETTINGS_FIELDS
    values = {
        f["key"]: _cfg.get(f["key"], f.get("default", ""))
        for f in SETTINGS_FIELDS
    }
    return {"values": values}


@router.put("/settings", tags=["Settings"])
def save_settings(body: SettingsSaveRequest):
    """保存表单值到 .env.local 并热重载，立即生效。"""
    from ..settings_fields import SETTINGS_KEYS

    unknown = set(body.values) - SETTINGS_KEYS
    if unknown:
        raise HTTPException(status_code=400, detail=f"未知配置项: {', '.join(sorted(unknown))}")
    for k, v in body.values.items():
        if not isinstance(v, str):
            raise HTTPException(status_code=400, detail=f"{k} 必须是字符串")
        # .env 逐行写入，值含换行可注入任意配置键（如 HOST=0.0.0.0），必须拒绝
        if "\n" in v or "\r" in v:
            raise HTTPException(status_code=400, detail=f"{k} 的值不能包含换行")

    try:
        _write_env_local(dict(body.values))
    except Exception as e:
        logger.error("保存设置失败: %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail="保存配置失败") from None

    logger.info("设置已保存并热重载: %d 项", len(body.values))
    return {"message": "已保存并生效", "updated": len(body.values)}
