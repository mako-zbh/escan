"""Nuclei 扫描器 — 调用 nuclei CLI

支持流式输出：进程启动后逐行读取 nuclei 命中，通过 on_hit 回调实时推送，
使 SSE 通道在扫描期间持续有事件，避免前端长时间"黑盒"等待。
"""

import os
import subprocess
import threading
import time
from collections.abc import Callable

from .. import config
from ..logging_config import get_logger
from ..utils.network import find_nuclei
from ..utils.proxy import get_proxy_pool

logger = get_logger("pipeline.nuclei")


def _safe_callback(cb: Callable | None, *args) -> None:
    """安全执行回调：回调内部异常不影响扫描主流程。"""
    if cb is None:
        return
    try:
        cb(*args)
    except Exception:
        logger.debug("nuclei 回调异常", exc_info=True)


def scan(
    target_file: str,
    template: str,
    output_file: str,
    concurrency: int = 20,
    severity: str | None = None,
    extra_args: list[str] | None = None,
    *,
    on_hit: Callable[[str], None] | None = None,
    on_log: Callable[[str, str], None] | None = None,
    stop_event: threading.Event | None = None,
) -> int:
    """调用 nuclei 执行扫描。

    流式输出：nuclei 每命中一行即写入 output_file 并触发 on_hit 回调；
    stderr / 退出码等非命中信息通过 on_log(level, message) 回调上报。

    Args:
        on_hit: 每读到一行命中输出时调用（传入去换行后的行）。
        on_log: 进程日志（如 stderr 行、退出码警告）时调用，
                level ∈ {"debug", "warning", "error"}。
        stop_event: 若在扫描期间被 set()，则 terminate 进程并立即返回 130。

    Returns:
        nuclei 进程退出码（被停止时返回 130）
    """
    # 前置校验：模板路径必须存在，否则跳过（不再调用 nuclei）
    if not os.path.isfile(template):
        msg = f"跳过扫描：模板文件不存在 → {template}"
        logger.warning(msg)
        _safe_callback(on_log, "warning", msg)
        return 1

    # 前置校验：目标文件不能为空
    if not os.path.isfile(target_file) or os.path.getsize(target_file) == 0:
        msg = f"跳过扫描：目标文件为空或不存在 → {target_file}"
        logger.warning(msg)
        _safe_callback(on_log, "warning", msg)
        return 1

    nuclei = find_nuclei()

    # 用 -j（JSONL）输出到 stdout，去掉 -o（-o + -silent 下 stdout 无输出，on_hit 无法触发）
    # 命中行从 stdout 实时读取，同时写入 output_file 保持兼容
    # -nc: 禁用颜色输出（避免 ANSI 码干扰 JSON 解析）
    cmd = [
        nuclei,
        "-l", target_file,
        "-t", template,
        "-c", str(concurrency),
        "-j", "-silent", "-nc",  # -j: JSONL；-silent: 抑制 banner；-nc: 无颜色
    ]
    if severity:
        # -severity 过滤严重度（-s 是 -silent 的缩写，不能用作 severity 过滤）
        cmd.extend(["-severity", severity])
    if extra_args:
        cmd.extend(extra_args)

    # 代理池：通过 nuclei -p 标志（运行时读取开关，支持热重载）
    if config.getbool("PROXY_ENABLED_NUCLEI"):
        pool = get_proxy_pool()
        if pool:
            p = pool.get_proxy()
            if p:
                proxy_url = p.get("http") or p.get("https")
                if proxy_url:
                    cmd.extend(["-p", proxy_url])
                    logger.info("nuclei 代理: %s", proxy_url)

    logger.info("执行 nuclei: %s", " ".join(cmd))

    # 流式执行：Popen + 逐行读取 stdout（nuclei -o 已落盘，stdout 仍会回显命中）
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,  # 行缓冲
    )

    import json as _json
    import re as _re
    # 去除 ANSI 颜色码的正则
    _ansi_re = _re.compile(r"\x1B\[[0-9;]*[a-zA-Z]")

    def _read_stderr() -> None:
        """后台线程：消费 stderr，避免管道写满导致 nuclei 阻塞。"""
        assert proc.stderr is not None
        for raw in proc.stderr:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            logger.warning(line)
            _safe_callback(on_log, "warning", line)

    stderr_thread = threading.Thread(target=_read_stderr, daemon=True)
    stderr_thread.start()

    hit_count = 0
    stopped = False
    out_lock = threading.Lock()

    def _read_stdout() -> None:
        """后台线程：消费 stdout，解析 JSONL 命中并实时落盘。"""
        nonlocal hit_count
        assert proc.stdout is not None
        with open(output_file, "w", encoding="utf-8") as out_f:
            for raw in proc.stdout:
                line = raw.rstrip("\r\n")
                if not line:
                    continue

                # 去除 ANSI 颜色码（nuclei 输出可能含颜色码）
                clean = _ansi_re.sub("", line)

                # 解析 JSONL，提取 URL（nuclei v3 字段名）
                try:
                    obj = _json.loads(clean)
                except (_json.JSONDecodeError, ValueError):
                    # 非 JSON 输出行 → 仅日志，不计入命中
                    _safe_callback(on_log, "debug", f"nuclei 非 JSON 输出: {clean[:200]}")
                    continue
                hit_url = (
                    obj.get("matched-at")
                    or obj.get("matched-url")
                    or obj.get("url")
                    or obj.get("host")
                    or clean
                )

                with out_lock:
                    hit_count += 1
                    # 落盘保留完整 JSONL 原始行（severity/protocol/matched-at
                    # 供入库解析）；此前只写裸 URL，severity 永远入库为 NULL。
                    # 旧裸 URL 结果文件仍按文本格式回退解析（resume 兼容）。
                    out_f.write(clean + "\n")
                    out_f.flush()  # 实时落盘，便于其他进程读取
                _safe_callback(on_hit, hit_url)

    stdout_thread = threading.Thread(target=_read_stdout, daemon=True)
    stdout_thread.start()

    try:
        # 主线程轮询进程状态：nuclei 长时间无输出时也能响应停止信号
        while proc.poll() is None:
            if stop_event is not None and stop_event.is_set():
                stopped = True
                proc.terminate()
                break
            time.sleep(0.2)
    finally:
        if stopped and proc.poll() is None:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        proc.wait()
        stdout_thread.join(timeout=5)
        stderr_thread.join(timeout=2)

    rc = proc.returncode
    if stopped:
        rc = 130
        msg = "nuclei 扫描已停止"
        logger.warning(msg)
        _safe_callback(on_log, "warning", msg)
    elif rc != 0:
        logger.warning("nuclei 退出码 %d", rc)
        _safe_callback(on_log, "warning", f"nuclei 退出码 {rc}")

    logger.info("Nuclei 扫描完成: 发现 %d 个漏洞 → %s", hit_count, output_file)
    return rc
