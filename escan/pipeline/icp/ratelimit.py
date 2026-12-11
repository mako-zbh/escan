"""连接失败熔断器 — 通用实现（Wave4 收敛自 fofa.py / icp_enrich.py 的重复副本）。

历史上 FOFA 代理查询与 ICP 补全各自复制了一份模块级熔断状态机
（连续失败计数 → 冷却窗口 → 成功复位），逻辑同构但状态独立。
本模块将其收敛为 CircuitBreaker 类：状态全部为实例级，不同端点必须
各自实例化（两套端点的熔断状态绝不能共享）。

日志文案与冷却参数由构造参数逐字传入，保持各端点原有输出与行为不变。
"""

import threading
import time
from logging import Logger

from ... import config


class CircuitBreaker:
    """连接失败熔断器（实例级状态，非全局）。

    连续 max_fails 次连接级失败（断连/重置）说明已进入 WAF 封禁窗口，
    继续重试会不断刷新封禁计时，应进入冷却期等待窗口结束；
    任一次成功即复位。cooldown_key 非空时冷却时长运行时读配置
    （热重载生效，如 FOFA_COOLDOWN），否则使用固定 default_cooldown。
    """

    def __init__(
        self,
        *,
        max_fails: int,
        trip_message: str,
        wait_message: str,
        log: Logger,
        cooldown_key: str = "",
        default_cooldown: float = 60.0,
    ) -> None:
        self._max_fails = max_fails
        self._trip_message = trip_message
        self._wait_message = wait_message
        self._log = log
        self._cooldown_key = cooldown_key
        self._default_cooldown = default_cooldown
        self._lock = threading.Lock()
        self._fail_count = 0
        self._cooldown_until = 0.0

    def _resolve_cooldown(self) -> float:
        """冷却时长：有配置键则运行时读取（热重载生效），否则固定值。"""
        if not self._cooldown_key:
            return self._default_cooldown
        return config.getfloat(self._cooldown_key, str(self._default_cooldown))

    def note_failure(self) -> None:
        """记录一次连接级失败；连续失败达到阈值进入冷却期。"""
        cooldown = self._resolve_cooldown()
        with self._lock:
            self._fail_count += 1
            if self._fail_count >= self._max_fails and cooldown > 0:
                self._cooldown_until = time.monotonic() + cooldown
                self._fail_count = 0
                self._log.warning(self._trip_message, self._max_fails, cooldown)

    def note_success(self) -> None:
        """HTTP 层收到响应（无论状态码）即复位熔断状态。"""
        with self._lock:
            self._fail_count = 0
            self._cooldown_until = 0.0

    def wait_cooldown(self) -> None:
        """若处于熔断冷却期，等待至冷却结束（发起新请求前调用）。"""
        with self._lock:
            wait = self._cooldown_until - time.monotonic()
        if wait > 0:
            self._log.warning(self._wait_message, wait)
            time.sleep(wait)
