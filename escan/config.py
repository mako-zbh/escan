"""
集中配置 — 从环境变量 /.env / .env.local 读取，支持运行时热重载。

加载优先级：环境变量 > .env.local > .env > 默认值
修改 .env / .env.local 后无需重启进程，下次 _env() 调用自动感知。
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

# 项目根目录（pyproject.toml 所在）
ROOT_DIR = Path(__file__).resolve().parent.parent

# 跟踪文件修改时间以实现自动重载
_env_file_mtimes: dict[str, float] = {}

# stat 缓存：避免热路径每次 config.get() 都 stat 文件
_RELOAD_CHECK_INTERVAL = 3.0  # 秒
_last_check_ts: float = 0.0
_check_lock = threading.Lock()


def _load_dotenv(overwrite: bool = False) -> None:
    """按优先级加载 .env 和 .env.local 到 os.environ。

    使用 python-dotenv 解析（正确处理引号、转义、`#` 注释、多行值），
    加载优先级：环境变量 > .env.local > .env。

    Args:
        overwrite: True 时覆盖已有环境变量（热重载用），
                   False 时仅补充缺失值（首次加载）。

    注意：overwrite 模式也不会覆盖「进程启动时由外部（shell / docker -e
    / launcher）提供的环境变量」（见 _external_env 快照），保证热重载后
    优先级约定依然成立。
    """
    global _env_file_mtimes
    from dotenv import dotenv_values

    for name in (".env", ".env.local"):
        env_file = ROOT_DIR / name
        if not env_file.is_file():
            continue
        mtime = env_file.stat().st_mtime
        _env_file_mtimes[name] = mtime
        # dotenv_values：只解析不写 os.environ，由我们控制优先级
        for key, value in dotenv_values(str(env_file)).items():
            if value is None:  # 值为空的键跳过
                continue
            if overwrite:
                # 外部注入的环境变量保持最高优先级，不被文件覆盖
                if key not in _external_env:
                    os.environ[key] = value
            elif not os.environ.get(key):  # 空字符串视为未设置，允许 .env.local 覆盖
                os.environ[key] = value


def _check_reload() -> bool:
    """检查 .env / .env.local 文件是否有修改，有则自动重载。

    带最小间隔缓存（_RELOAD_CHECK_INTERVAL 秒），避免热路径每次调用都 stat。

    Returns:
        True 表示发生了重载。
    """
    global _env_file_mtimes, _last_check_ts

    now = time.monotonic()
    with _check_lock:
        if now - _last_check_ts < _RELOAD_CHECK_INTERVAL:
            # 缓存窗口内：上次没重载就还是没重载（即使现在改了文件，也要等窗口过期）
            return False
        _last_check_ts = now

    for name in (".env", ".env.local"):
        env_file = ROOT_DIR / name
        if not env_file.is_file():
            continue
        mtime = env_file.stat().st_mtime
        if _env_file_mtimes.get(name) != mtime:
            _load_dotenv(overwrite=True)
            return True

    return False


# 首次加载（仅补充缺失值，不覆盖环境变量）
# 在此之前对「外部环境变量」做快照：热重载时这些键保持最高优先级，
# 防止 .env/.env.local 写操作（如 PUT /api/config）劫持真实进程环境变量。
_external_env: frozenset[str] = frozenset(os.environ)
_load_dotenv(overwrite=False)


def reload_env() -> None:
    """强制重新加载 .env / .env.local（覆盖所有非外部来源的环境变量）。

    修改文件后调用此函数立即生效，无需重启进程。
    进程启动时由外部注入的环境变量（shell / docker -e）不会被覆盖。
    """
    _load_dotenv(overwrite=True)


def _env(key: str, default: str = "") -> str:
    """读取环境变量，并在文件变更时自动重载。"""
    _check_reload()
    return os.environ.get(key, default)


def get(key: str, default: str = "") -> str:
    """读取配置项（运行时安全，自动感知文件变更）。"""
    return _env(key, default)


def getbool(key: str, default: str = "0") -> bool:
    """读取布尔配置项。"""
    return _env(key, default).lower() in ("1", "true")


def getint(key: str, default: str = "0") -> int:
    """读取整数配置项（值非法时回退默认值，不让配置错误打挂接口）。"""
    try:
        return int(_env(key, default))
    except (TypeError, ValueError):
        try:
            return int(default)
        except (TypeError, ValueError):
            return 0


def getfloat(key: str, default: str = "0") -> float:
    """读取浮点数配置项（值非法时回退默认值）。"""
    try:
        return float(_env(key, default))
    except (TypeError, ValueError):
        try:
            return float(default)
        except (TypeError, ValueError):
            return 0.0


# ============================================================
# 以下为模块级常量（首次加载时的快照，主要用于 import 兼容）
# 如需运行时热更新，请使用 config.get() / config.getbool() 等函数，
# 或直接调用 config.reload_env() 触发重载。
# ============================================================

# --- FOFA ---
FOFA_EMAIL = _env("FOFA_EMAIL")
FOFA_KEY = _env("FOFA_KEY")
FOFA_API = _env("FOFA_API")
FOFA_OFFICIAL_API = _env("FOFA_OFFICIAL_API", "https://fofa.info/api/v1/search/all")
FOFA_PROXY_COOKIE = _env("FOFA_PROXY_COOKIE")
# FOFA 代理站页面密码（fancypig 页面加密）：会话失效时用其自动重新授权
FOFA_PROXY_PAGEPWD = _env("FOFA_PROXY_PAGEPWD")
FOFA_SIZE = getint("FOFA_SIZE", "100")
# 查询最小间隔（秒）：FOFA 代理对高频连打会触发反爬掐断，节流 + 随机抖动抑制
FOFA_DELAY = getfloat("FOFA_DELAY", "2.5")
# 连接失败熔断冷却（秒）：连续连接级失败进入 WAF 封禁窗口时停止连打
FOFA_COOLDOWN = getfloat("FOFA_COOLDOWN", "300")

# --- Hunter（奇安信鹰图）---
HUNTER_API_KEY = _env("HUNTER_API_KEY")
HUNTER_API = _env("HUNTER_API", "https://hunter.qianxin.com/openApi/search")
HUNTER_PROXY_API = _env("HUNTER_PROXY_API")
HUNTER_PROXY_COOKIE = _env("HUNTER_PROXY_COOKIE")
HUNTER_SIZE = getint("HUNTER_SIZE", "100")

# --- Nuclei ---
NUCLEI_PATH = _env("NUCLEI_PATH") or None
POC_DIR = str(ROOT_DIR / "nuclei-poc")
OUTPUT_DIR = str(ROOT_DIR / "output")

# --- ICP / 爱站 ---
AIZHAN_COOKIE = _env("AIZHAN_COOKIE")
ICP_THREADS = getint("ICP_THREADS", "2")
ICP_DELAY = getfloat("ICP_DELAY", "5.0")

# --- Hunter ---
HUNTER_DELAY = getfloat("HUNTER_DELAY", "3.0")
HUNTER_RETRY_DELAY = getfloat("HUNTER_RETRY_DELAY", "10.0")

# --- DeepSeek Agent ---
DEEPSEEK_API_KEY = _env("DEEPSEEK_API_KEY")
DEEPSEEK_MODEL = _env("DEEPSEEK_MODEL", "deepseek-v4-flash")
DEEPSEEK_API = _env("DEEPSEEK_API", "https://api.deepseek.com/v1/chat/completions")

# --- GLM-OCR ---
GLM_OCR_API = _env("GLM_OCR_API", "http://127.0.0.1:8080/v1/chat/completions")

# --- PostgreSQL ---
DB_HOST = _env("DB_HOST", "localhost")
DB_PORT = getint("DB_PORT", "5432")
DB_NAME = _env("DB_NAME", "escan")
DB_USER = _env("DB_USER", "escan")
DB_PASSWORD = _env("DB_PASSWORD", "")

# --- 运行参数 ---
LOG_LEVEL = _env("LOG_LEVEL", "INFO")
AGENT_CONCURRENCY = getint("AGENT_CONCURRENCY", "3")
SEARCH_ENGINE = _env("SEARCH_ENGINE", "hunter")
# Web 监听地址：默认仅本机。ADMIN_PASSWORD 未设置时请勿改为 0.0.0.0
#（任何网络可达者都能完全管理服务）；Docker 容器内由 entrypoint 固定为 0.0.0.0。
HOST = _env("HOST", "127.0.0.1")

# --- 认证（单管理员 + JWT） ---
# ADMIN_PASSWORD 为空时禁用登录认证（回退无鉴权模式，仅 localhost 可用）
ADMIN_USERNAME = _env("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = _env("ADMIN_PASSWORD", "")
# JWT_SECRET 为空时启动时随机生成（重启后已签发的 token 失效）
JWT_SECRET = _env("JWT_SECRET", "")
JWT_EXPIRE_HOURS = getint("JWT_EXPIRE_HOURS", "24")

# --- 代理池 ---
PROXY_FILE = _env("PROXY_FILE", "proxies.txt")
PROXY_LIST = _env("PROXY_LIST")
PROXY_ENABLED_FOFA = getbool("PROXY_ENABLED_FOFA", "0")
PROXY_ENABLED_HUNTER = getbool("PROXY_ENABLED_HUNTER", "0")
PROXY_ENABLED_NUCLEI = getbool("PROXY_ENABLED_NUCLEI", "0")
PROXY_ENABLED_ICP = getbool("PROXY_ENABLED_ICP", "0")
PROXY_ENABLED_DEEPSEEK = getbool("PROXY_ENABLED_DEEPSEEK", "0")
PROXY_STRATEGY = _env("PROXY_STRATEGY", "round_robin")
PROXY_COOLDOWN = getfloat("PROXY_COOLDOWN", "60")
PROXY_MAX_FAILURES = getint("PROXY_MAX_FAILURES", "3")
