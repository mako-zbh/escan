"""Nuclei 扫描器 — 调用 nuclei CLI

支持流式输出：进程启动后逐行读取 nuclei 命中，通过 on_hit 回调实时推送，
使 SSE 通道在扫描期间持续有事件，避免前端长时间"黑盒"等待。
"""

import os
import subprocess
import threading
from typing import Callable

from ..config import PROXY_ENABLED_NUCLEI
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

    cmd = [
        nuclei,
        "-l", target_file,
        "-t", template,
        "-o", output_file,
        "-c", str(concurrency),
        "-silent",
    ]
    if severity:
        cmd.extend(["-s", severity])
    if extra_args:
        cmd.extend(extra_args)

    # 代理池：通过 nuclei -p 标志
    if PROXY_ENABLED_NUCLEI:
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

    hit_count = 0
    stopped = False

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

    assert proc.stdout is not None
    try:
        for raw in proc.stdout:
            line = raw.rstrip("\r\n")
            if not line:
                continue
            hit_count += 1
            # on_hit 仅推送事件；output_file 由 nuclei -o 自行写入，二者来源一致
            _safe_callback(on_hit, line)

            # 响应停止：尽快终止进程
            if stop_event is not None and stop_event.is_set():
                stopped = True
                break
    finally:
        if stopped and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        proc.wait()
        stderr_thread.join(timeout=2)

    rc = proc.returncode
    if stopped:
        # 被用户中断，用 130（128+SIGINT）语义化返回
        rc = 130
        msg = "nuclei 扫描已停止"
        logger.warning(msg)
        _safe_callback(on_log, "warning", msg)
    elif rc != 0:
        logger.warning("nuclei 退出码 %d", rc)
        _safe_callback(on_log, "warning", f"nuclei 退出码 {rc}")

    # 统计结果：以落盘文件为准（nuclei -o 写入；被停止时可能只写入部分）
    # 被停止时不统计，直接以 stdout 累计的命中数为准
    count = hit_count if stopped else 0
    if not stopped and os.path.isfile(output_file):
        with open(output_file, encoding="utf-8") as f:
            count = sum(1 for line in f if line.strip())
        logger.info("Nuclei 扫描完成: 发现 %d 个漏洞 → %s", count, output_file)
    elif not stopped:
        logger.info("Nuclei 扫描完成: 未发现漏洞")

    return rc
