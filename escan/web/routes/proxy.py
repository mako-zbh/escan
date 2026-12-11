"""代理池管理（拆分自 routes.py，端点行为保持不变）"""

from __future__ import annotations

import os
from pathlib import Path as FsPath

from fastapi import APIRouter, HTTPException

from ...utils.network import validate_proxy_url
from ..models import (
    ProxyAddRequest,
    ProxyBatchAddRequest,
    ProxyBatchTestRequest,
    ProxyBatchTestResponse,
    ProxyRemoveRequest,
    ProxyStatusResponse,
    ProxyTestRequest,
    ProxyTestResponse,
    ProxyToggleRequest,
)
from ._common import (
    logger,
)

router = APIRouter()

# --- Proxy Pool Management ---

_PROXY_TOGGLE_KEYS = ["PROXY_ENABLED_FOFA", "PROXY_ENABLED_HUNTER", "PROXY_ENABLED_NUCLEI", "PROXY_ENABLED_ICP", "PROXY_ENABLED_DEEPSEEK"]


def _get_proxy_file_path() -> FsPath:
    """代理文件绝对路径（运行时读取，热重载生效 —— 与池加载 config.get 保持一致）。"""
    from ... import config
    from ...config import PROXY_FILE, ROOT_DIR
    p = FsPath(config.get("PROXY_FILE", PROXY_FILE))
    if not p.is_absolute():
        p = ROOT_DIR / p
    return p


def _redact_proxy_url(url: str) -> str:
    """脱敏代理 URL 中的 user:pass 凭据（用于日志输出）。"""
    from urllib.parse import urlsplit, urlunsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.username and not parts.password:
        return url
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path, parts.query, parts.fragment))


def _write_proxy_file(lines: list[str]) -> None:
    """原子写入代理文件（先写临时文件再 rename）。"""
    import tempfile
    path = _get_proxy_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        os.replace(tmp, str(path))
    except Exception:
        os.unlink(tmp)
        raise


def _read_dotenv() -> dict[str, str]:
    """读取 .env 文件为 dict。"""
    env_file = FsPath(__file__).resolve().parent.parent.parent / ".env"
    result: dict[str, str] = {}
    if not env_file.is_file():
        return result
    with open(env_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, _, v = line.partition("=")
            result[k.strip()] = v.strip().strip("\"'")
    return result


def _write_dotenv(data: dict[str, str]) -> None:
    """回写 .env，保留原有注释和空行，仅更新匹配的 key=value 行，追加新增 key。"""
    env_file = FsPath(__file__).resolve().parent.parent.parent / ".env"
    backup = str(env_file) + ".bak"

    if env_file.is_file():
        import shutil
        shutil.copy2(str(env_file), backup)

    original_lines: list[str] = []
    if env_file.is_file():
        original_lines = env_file.read_text(encoding="utf-8").splitlines()

    new_lines = []
    updated_keys = set()
    for line in original_lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            k = stripped.split("=", 1)[0].strip()
            if k in data:
                new_lines.append(f"{k}={data[k]}")
                updated_keys.add(k)
                continue
        new_lines.append(line)

    for k, v in data.items():
        if k not in updated_keys:
            new_lines.append(f"{k}={v}")

    env_file.write_text("\n".join(new_lines) + "\n", encoding="utf-8")

    from ...config import _load_dotenv
    _load_dotenv()


def _reload_proxy_pool():
    """强制重新加载代理池单例（添加/删除代理后调用）。"""
    from ...utils import proxy as proxy_mod
    proxy_mod._pool = None
    proxy_mod._pool_initialized = None  # 重置为未尝试状态，下次 get_proxy_pool 重新初始化


@router.get("/proxy/status", response_model=ProxyStatusResponse, tags=["Proxy"])
def proxy_status():
    """获取代理池状态：代理列表、健康状态、组件开关。"""
    from ... import config as _cfg
    from ...utils.proxy import get_proxy_pool

    pool = get_proxy_pool()

    proxy_file = _get_proxy_file_path()
    if proxy_file.is_file():
        raw_lines = [
            ln for ln in proxy_file.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
    else:
        raw_lines = []

    pool_status = pool.status() if pool else {
        "total": len(raw_lines), "available": len(raw_lines), "in_cooldown": 0,
        "strategy": _cfg.get("PROXY_STRATEGY", "round_robin"),
        "cooldown_seconds": _cfg.getfloat("PROXY_COOLDOWN", "60"),
        "max_failures": _cfg.getint("PROXY_MAX_FAILURES", "3"),
        "proxies": [
            {"url": u, "failures": 0, "in_cooldown": False, "cooldown_remaining": 0}
            for u in raw_lines
        ],
    }

    pool_status["toggles"] = {
        "fofa": _cfg.getbool("PROXY_ENABLED_FOFA", "0"),
        "hunter": _cfg.getbool("PROXY_ENABLED_HUNTER", "0"),
        "nuclei": _cfg.getbool("PROXY_ENABLED_NUCLEI", "0"),
        "icp": _cfg.getbool("PROXY_ENABLED_ICP", "0"),
        "deepseek": _cfg.getbool("PROXY_ENABLED_DEEPSEEK", "0"),
    }
    pool_status["file_path"] = str(proxy_file)
    pool_status["pool_loaded"] = pool is not None

    return pool_status


@router.post("/proxy/test", response_model=ProxyTestResponse, tags=["Proxy"])
async def proxy_test(body: ProxyTestRequest):
    """测试单个代理的连通性。"""
    import time as _time

    import requests as _requests

    url = body.url.strip()
    if len(url) > 500:
        return {"url": url, "success": False, "latency_ms": 0, "error": "代理地址过长"}
    # SSRF 防护：仅接受 http/https 且主机非回环/链路本地等不安全目标
    err = validate_proxy_url(url)
    if err:
        return {"url": url, "success": False, "latency_ms": 0, "error": err}

    test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]
    proxy_dict = {"http": url, "https": url}

    start = _time.monotonic()
    try:
        for test_url in test_urls:
            resp = _requests.get(test_url, proxies=proxy_dict, timeout=10)
            if resp.status_code >= 500:
                raise RuntimeError(f"{test_url} returned {resp.status_code}")
        latency = (_time.monotonic() - start) * 1000
        return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
    except Exception as e:
        latency = (_time.monotonic() - start) * 1000
        return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}


@router.post("/proxy/add", tags=["Proxy"])
def proxy_add(body: ProxyAddRequest):
    """向代理文件追加一个代理。"""
    url = body.url.strip()
    path = _get_proxy_file_path()

    lines = []
    if path.is_file():
        lines = [
            ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]

    if url in lines:
        raise HTTPException(status_code=400, detail="代理已存在")

    lines.append(url)
    _write_proxy_file(lines)
    _reload_proxy_pool()

    logger.info("代理已添加: %s", _redact_proxy_url(url))
    return {"message": "添加成功", "url": url, "total": len(lines)}


@router.post("/proxy/batch-test", response_model=ProxyBatchTestResponse, tags=["Proxy"])
async def proxy_batch_test(body: ProxyBatchTestRequest):
    """批量测试代理连通性（并发测试）。"""
    import asyncio
    import time as _time

    import requests as _requests

    test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]

    # 数量与并发上限：防止海量 URL 打满线程/连接
    if len(body.urls) > 200:
        raise HTTPException(status_code=400, detail="单次最多测试 200 个代理")
    if any(len(u) > 500 for u in body.urls):
        raise HTTPException(status_code=400, detail="代理地址过长")

    sem = asyncio.Semaphore(20)

    async def _test_one(url: str) -> dict:
        url = url.strip()
        # SSRF 防护：不安全目标直接判失败，不发起连接
        err = validate_proxy_url(url)
        if err:
            return {"url": url, "success": False, "latency_ms": 0, "error": err}
        proxy_dict = {"http": url, "https": url}
        start = _time.monotonic()
        async with sem:
            try:
                for tu in test_urls:
                    resp = await asyncio.to_thread(
                        _requests.get, tu, proxies=proxy_dict, timeout=10
                    )
                    if resp.status_code >= 500:
                        raise RuntimeError(f"{tu} returned {resp.status_code}")
                latency = (_time.monotonic() - start) * 1000
                return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
            except Exception as e:
                latency = (_time.monotonic() - start) * 1000
                return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}

    tasks = [_test_one(u) for u in body.urls]
    results = await asyncio.gather(*tasks)

    # 健康检查模式：把结果回写代理池（成功清零失败计数；失败累加→达阈值冷却），
    # 使池状态与真实连通性同步。添加前验证等场景（mark_pool=False）不产生副作用。
    if body.mark_pool:
        from ...utils.proxy import mark_proxy_failure, mark_proxy_success

        for r in results:
            proxy_dict = {"http": r["url"], "https": r["url"]}
            if r["success"]:
                mark_proxy_success(proxy_dict)
            else:
                mark_proxy_failure(proxy_dict)

    success_count = sum(1 for r in results if r["success"])
    return ProxyBatchTestResponse(
        results=[ProxyTestResponse(**r) for r in results],
        total=len(results),
        success_count=success_count,
        fail_count=len(results) - success_count,
    )


@router.post("/proxy/batch-add", tags=["Proxy"])
async def proxy_batch_add(body: ProxyBatchAddRequest):
    """批量添加代理（可选先测试后添加）。"""
    import asyncio
    import time as _time

    import requests as _requests

    all_urls = [u.strip() for u in body.urls if u.strip()]

    # 数量上限（与 batch-test 一致）
    if len(all_urls) > 200:
        raise HTTPException(status_code=400, detail="单次最多添加 200 个代理")
    if any(len(u) > 500 for u in all_urls):
        raise HTTPException(status_code=400, detail="代理地址过长")

    # 1) 可选先测试
    passed_urls: set[str] = set()
    failed_results: list[dict] = []

    if body.test_before_add:
        test_urls = ["https://www.baidu.com", "https://httpbin.org/ip"]

        sem = asyncio.Semaphore(20)

        async def _test_one(url: str) -> dict:
            # SSRF 防护：不安全目标直接判失败，不发起连接
            err = validate_proxy_url(url)
            if err:
                return {"url": url, "success": False, "latency_ms": 0, "error": err}
            proxy_dict = {"http": url, "https": url}
            start = _time.monotonic()
            async with sem:
                try:
                    for tu in test_urls:
                        resp = await asyncio.to_thread(
                            _requests.get, tu, proxies=proxy_dict, timeout=10
                        )
                        if resp.status_code >= 500:
                            raise RuntimeError(f"{tu} returned {resp.status_code}")
                    latency = (_time.monotonic() - start) * 1000
                    return {"url": url, "success": True, "latency_ms": round(latency, 1), "error": None}
                except Exception as e:
                    latency = (_time.monotonic() - start) * 1000
                    return {"url": url, "success": False, "latency_ms": round(latency, 1), "error": str(e)}

        task_results = await asyncio.gather(*[_test_one(u) for u in all_urls])
        for tr in task_results:
            if tr["success"]:
                passed_urls.add(tr["url"])
            else:
                failed_results.append(tr)
        candidate_urls = list(passed_urls)
    else:
        candidate_urls = all_urls

    # 2) 读取现有代理
    path = _get_proxy_file_path()
    existing: set[str] = set()
    if path.is_file():
        existing = set(
            ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )

    # 3) 去重 + 写入
    new_urls = [u for u in candidate_urls if u not in existing]
    skipped = len(candidate_urls) - len(new_urls)

    if new_urls:
        all_lines = list(existing) + new_urls
        _write_proxy_file(all_lines)
        _reload_proxy_pool()

    logger.info(
        "批量添加代理: 请求=%d, 新增=%d, 跳过=%d, 失败=%d",
        len(all_urls), len(new_urls), skipped, len(failed_results),
    )
    return {
        "message": f"批量添加完成: 新增 {len(new_urls)} 个, 跳过 {skipped} 个"
                    + (f", 失败 {len(failed_results)} 个" if failed_results else ""),
        "total_requested": len(all_urls),
        "added": len(new_urls),
        "skipped": skipped,
        "failed": len(failed_results),
        "failed_details": failed_results if failed_results else None,
    }


@router.delete("/proxy/remove", tags=["Proxy"])
def proxy_remove(body: ProxyRemoveRequest):
    """从代理文件删除一个代理。"""
    url = body.url.strip()
    path = _get_proxy_file_path()

    if not path.is_file():
        raise HTTPException(status_code=404, detail="代理文件不存在")

    lines = [
        ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]

    if url not in lines:
        raise HTTPException(status_code=404, detail="代理不存在")

    lines.remove(url)
    _write_proxy_file(lines)
    _reload_proxy_pool()

    logger.info("代理已删除: %s", _redact_proxy_url(url))
    return {"message": "删除成功", "url": url, "total": len(lines)}


@router.put("/proxy/toggle", tags=["Proxy"])
def proxy_toggle(body: ProxyToggleRequest):
    """更新各组件的代理开关（写 .env）。"""
    env_data = _read_dotenv()

    toggle_map = {
        "PROXY_ENABLED_FOFA": body.fofa,
        "PROXY_ENABLED_HUNTER": body.hunter,
        "PROXY_ENABLED_NUCLEI": body.nuclei,
        "PROXY_ENABLED_ICP": body.icp,
        "PROXY_ENABLED_DEEPSEEK": body.deepseek,
    }

    changed = {}
    for key, val in toggle_map.items():
        if val is not None:
            env_data[key] = "1" if val else "0"
            changed[key] = "1" if val else "0"

    if changed:
        _write_dotenv(env_data)
        # 通知配置系统重新加载 .env
        from ...config import reload_env as _reload_cfg
        _reload_cfg()
        _reload_proxy_pool()

    logger.info("代理开关已更新: %s", changed)
    return {"message": "开关已更新", "toggles": changed}


@router.post("/config/reload", tags=["Config"])
def config_reload():
    """重新加载 .env / .env.local 配置文件，无需重启服务。

    修改配置文件后调用此端点使配置立即生效。
    """
    from ...config import reload_env
    reload_env()
    logger.info("配置已重载")
    return {"message": "配置已重新加载", "status": "ok"}



