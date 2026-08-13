"""单元测试 — ProxyPool 代理池核心逻辑

覆盖：轮询/随机选择、失败计数、冷却机制、全部冷却重置、mark_success/failure。
不依赖网络和文件系统，纯内存测试。
"""

import pytest
import sys
import time
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.utils import proxy as proxy_mod
from escan.utils.proxy import ProxyPool


class TestProxyPoolSelection:
    """测试代理选择策略"""

    def test_round_robin_order(self):
        """轮询策略应按顺序循环"""
        pool = ProxyPool(["http://a:8080", "http://b:8080", "http://c:8080"],
                         strategy="round_robin")
        results = [pool.get_proxy()["http"] for _ in range(6)]
        assert results == [
            "http://a:8080", "http://b:8080", "http://c:8080",
            "http://a:8080", "http://b:8080", "http://c:8080",
        ]

    def test_random_returns_valid_proxy(self):
        """随机策略应返回池中的代理"""
        proxies = ["http://a:8080", "http://b:8080", "http://c:8080"]
        pool = ProxyPool(proxies, strategy="random")
        for _ in range(20):
            p = pool.get_proxy()
            assert p["http"] in proxies

    def test_empty_pool_returns_none(self):
        """空池应返回 None"""
        pool = ProxyPool([])
        assert pool.get_proxy() is None

    def test_returns_dict_format(self):
        """返回值应为 {'http': url, 'https': url} 格式"""
        pool = ProxyPool(["http://a:8080"])
        p = pool.get_proxy()
        assert p == {"http": "http://a:8080", "https": "http://a:8080"}

    def test_single_proxy_round_robin(self):
        """单代理池轮询应始终返回该代理"""
        pool = ProxyPool(["http://only:8080"], strategy="round_robin")
        for _ in range(5):
            assert pool.get_proxy()["http"] == "http://only:8080"


class TestProxyPoolCooldown:
    """测试冷却机制"""

    def test_failure_then_cooldown(self):
        """连续失败达阈值后进入冷却，选择时跳过"""
        pool = ProxyPool(["http://a:8080", "http://b:8080"],
                         strategy="round_robin", cooldown=60.0, max_failures=3)
        # a 连续失败 3 次
        for _ in range(3):
            pool.mark_failure({"http": "http://a:8080"})

        # 现在只应选到 b（a 在冷却中）
        for _ in range(5):
            assert pool.get_proxy()["http"] == "http://b:8080"

    def test_cooldown_status(self):
        """status 应正确反映冷却状态"""
        pool = ProxyPool(["http://a:8080"], cooldown=60.0, max_failures=2)
        pool.mark_failure({"http": "http://a:8080"})
        pool.mark_failure({"http": "http://a:8080"})

        st = pool.status()
        assert st["total"] == 1
        assert st["in_cooldown"] == 1
        assert st["available"] == 0
        assert st["proxies"][0]["in_cooldown"] is True
        assert st["proxies"][0]["failures"] == 2

    def test_all_cooldown_resets(self):
        """所有代理冷却中时应重置冷却，重新可用"""
        pool = ProxyPool(["http://a:8080", "http://b:8080"],
                         strategy="round_robin", cooldown=60.0, max_failures=2)
        # 让两个都进入冷却
        for p in ["http://a:8080", "http://b:8080"]:
            pool.mark_failure({"http": p})
            pool.mark_failure({"http": p})

        # 全部冷却 → 重置后应能选到代理
        result = pool.get_proxy()
        assert result is not None
        assert result["http"] in ["http://a:8080", "http://b:8080"]

    def test_success_resets_failures(self):
        """mark_success 应重置失败计数"""
        pool = ProxyPool(["http://a:8080"], cooldown=60.0, max_failures=3)
        pool.mark_failure({"http": "http://a:8080"})
        pool.mark_failure({"http": "http://a:8080"})
        # 2 次失败，还未冷却
        assert pool.status()["proxies"][0]["failures"] == 2

        pool.mark_success({"http": "http://a:8080"})
        assert pool.status()["proxies"][0]["failures"] == 0

    def test_below_threshold_no_cooldown(self):
        """失败次数未达阈值不进入冷却"""
        pool = ProxyPool(["http://a:8080", "http://b:8080"],
                         max_failures=3)
        pool.mark_failure({"http": "http://a:8080"})  # 只失败1次
        assert pool.status()["in_cooldown"] == 0
        # a 仍可选
        results = [pool.get_proxy()["http"] for _ in range(4)]
        assert "http://a:8080" in results


class TestProxyPoolMisc:
    """杂项"""

    def test_len(self):
        pool = ProxyPool(["a", "b", "c"])
        assert len(pool) == 3

    def test_mark_failure_empty_dict_noop(self):
        """mark_failure 传入空 dict 不应崩溃"""
        pool = ProxyPool(["http://a:8080"])
        pool.mark_failure({})  # 无 http/https key
        # 不应影响状态
        assert pool.status()["proxies"][0]["failures"] == 0

    def test_mark_success_empty_dict_noop(self):
        """mark_success 传入空 dict 不应崩溃"""
        pool = ProxyPool(["http://a:8080"])
        pool.mark_success({})
        assert pool.get_proxy()["http"] == "http://a:8080"


class TestProxyPoolLoading:
    """测试从文件/env 加载"""

    def test_load_from_file_nonexistent(self):
        assert ProxyPool._load_from_file(Path("/nonexistent/proxies.txt")) == []

    def test_load_from_file_with_comments(self, tmp_path):
        """文件加载应跳过注释和空行"""
        f = tmp_path / "proxies.txt"
        f.write_text(
            "# 这是注释\n"
            "\n"
            "http://a:8080\n"
            "  \n"  # 空白行
            "# 另一个注释\n"
            "http://b:8080\n",
            encoding="utf-8",
        )
        result = ProxyPool._load_from_file(f)
        assert result == ["http://a:8080", "http://b:8080"]

    def test_load_from_env_empty(self):
        assert ProxyPool._load_from_env("") == []

    def test_load_from_env_csv(self):
        result = ProxyPool._load_from_env("http://a:8080, http://b:8080 ,,http://c:8080")
        assert result == ["http://a:8080", "http://b:8080", "http://c:8080"]


class TestProxyGuard:
    """proxy_guard 反馈守卫：按请求结果回报代理池。"""

    def test_success_marks_success(self, monkeypatch):
        calls = []
        monkeypatch.setattr(proxy_mod, "mark_proxy_success", lambda d: calls.append(("success", d)))
        monkeypatch.setattr(proxy_mod, "mark_proxy_failure", lambda d: calls.append(("failure", d)))
        pd = {"http": "http://a:8080", "https": "http://a:8080"}
        with proxy_mod.proxy_guard(pd):
            pass
        assert calls == [("success", pd)]

    def test_exception_marks_failure_and_reraises(self, monkeypatch):
        calls = []
        monkeypatch.setattr(proxy_mod, "mark_proxy_success", lambda d: calls.append(("success", d)))
        monkeypatch.setattr(proxy_mod, "mark_proxy_failure", lambda d: calls.append(("failure", d)))
        pd = {"http": "http://a:8080", "https": "http://a:8080"}
        with pytest.raises(RuntimeError, match="connect failed"):
            with proxy_mod.proxy_guard(pd):
                raise RuntimeError("connect failed")
        assert calls == [("failure", pd)]

    def test_direct_connect_passed_through(self, monkeypatch):
        """直连 dict（http 为 None）同样回报；实际忽略由 mark_* 内部完成。"""
        calls = []
        monkeypatch.setattr(proxy_mod, "mark_proxy_success", lambda d: calls.append(("success", d)))
        monkeypatch.setattr(proxy_mod, "mark_proxy_failure", lambda d: calls.append(("failure", d)))
        pd = {"http": None, "https": None}
        with proxy_mod.proxy_guard(pd):
            pass
        assert calls == [("success", pd)]
