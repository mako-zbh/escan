"""单元测试 — 纯函数工具"""

import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.utils.network import (
    is_ipv4,
    extract_host_port,
    extract_tags_from_yaml,
    is_unsafe_proxy_host,
    validate_proxy_url,
)


class TestIsIpv4:
    def test_valid_ips(self):
        assert is_ipv4("192.168.1.1")
        assert is_ipv4("10.0.0.1")
        assert is_ipv4("255.255.255.255")
        assert is_ipv4("0.0.0.0")

    def test_invalid_ips(self):
        assert not is_ipv4("256.1.1.1")
        assert not is_ipv4("1.2.3.256")
        assert not is_ipv4("192.168.1")
        assert not is_ipv4("abc.def.ghi.jkl")
        assert not is_ipv4("example.com")
        assert not is_ipv4("")

    def test_edge_cases(self):
        assert not is_ipv4("192.168.1.1.1")
        assert not is_ipv4("192.168.1.-1")


class TestExtractHostPort:
    def test_full_url(self):
        scheme, host, port = extract_host_port("https://example.com:8443/path")
        assert scheme == "https"
        assert host == "example.com"
        assert port == 8443

    def test_default_ports(self):
        _, _, port = extract_host_port("http://example.com")
        assert port == 80
        _, _, port = extract_host_port("https://example.com")
        assert port == 443

    def test_no_scheme(self):
        scheme, host, port = extract_host_port("192.168.1.1:8080")
        assert scheme == "http"
        assert host == "192.168.1.1"
        assert port == 8080

    def test_ip_only(self):
        scheme, host, port = extract_host_port("10.0.0.1")
        assert scheme == "http"
        assert host == "10.0.0.1"
        assert port == 80


class TestExtractTagsFromYaml:
    def test_simple_tags(self, tmp_path):
        f = tmp_path / "test.yaml"
        f.write_text("id: test\ninfo:\n  name: test\n  tags: body=\"hello world\"\n")
        result = extract_tags_from_yaml(str(f))
        # FOFA 查询引号保持完整，仅剥离 YAML 外层包裹引号
        assert result == 'body="hello world"'

    def test_no_tags(self, tmp_path):
        f = tmp_path / "test.yaml"
        f.write_text("id: test\ninfo:\n  name: test\n")
        result = extract_tags_from_yaml(str(f))
        assert result is None

    def test_fingerprint_tags_with_fofa_store(self, tmp_path):
        """指纹格式：通过 FOFA store 查询。"""
        import os
        os.environ["FOFA_STORE_PATH"] = str(tmp_path / "fofa_test.yaml")
        import importlib
        import escan.utils.fofa_store
        importlib.reload(escan.utils.fofa_store)
        from escan.utils.fofa_store import add_entry
        add_entry("test-template", "test-app", 'body="hello world"')
        f = tmp_path / "test.yaml"
        f.write_text("id: test-template\ninfo:\n  name: test\n  tags: test-app\n")
        result = extract_tags_from_yaml(str(f))
        assert result == 'body="hello world"', f"Got: {result}"
        del os.environ["FOFA_STORE_PATH"]
        importlib.reload(escan.utils.fofa_store)

    def test_fingerprint_comma_tags_with_fofa_store(self, tmp_path):
        """逗号分隔多标签格式：取第一个作为指纹查询。"""
        import os
        os.environ["FOFA_STORE_PATH"] = str(tmp_path / "fofa_test.yaml")
        import importlib
        import escan.utils.fofa_store
        importlib.reload(escan.utils.fofa_store)
        from escan.utils.fofa_store import add_entry
        add_entry("test-vuln", "test-product", 'app="TestProduct"')
        f = tmp_path / "test.yaml"
        f.write_text("id: test-vuln\ninfo:\n  name: test\n  tags: test-product,rce,file-upload\n")
        result = extract_tags_from_yaml(str(f))
        assert result == 'app="TestProduct"', f"Got: {result}"
        del os.environ["FOFA_STORE_PATH"]
        importlib.reload(escan.utils.fofa_store)


class TestProxyUrlValidation:
    """SSRF 防护：代理 URL 校验。"""

    def test_loopback_ipv4_rejected(self):
        assert is_unsafe_proxy_host("127.0.0.1")
        assert is_unsafe_proxy_host("127.8.8.8")
        assert validate_proxy_url("http://127.0.0.1:8080") is not None

    def test_loopback_ipv6_rejected(self):
        assert is_unsafe_proxy_host("::1")
        assert validate_proxy_url("http://[::1]:8080") is not None

    def test_metadata_and_linklocal_rejected(self):
        assert is_unsafe_proxy_host("169.254.169.254")
        assert is_unsafe_proxy_host("169.254.10.10")
        assert is_unsafe_proxy_host("fe80::1")
        assert validate_proxy_url("http://169.254.169.254/latest/meta-data") is not None

    def test_unspecified_and_multicast_rejected(self):
        assert is_unsafe_proxy_host("0.0.0.0")
        assert is_unsafe_proxy_host("::")
        assert is_unsafe_proxy_host("224.0.0.1")
        assert is_unsafe_proxy_host("ff02::1")

    def test_localhost_names_rejected(self):
        assert is_unsafe_proxy_host("localhost")
        assert is_unsafe_proxy_host("api.localhost")
        assert is_unsafe_proxy_host("svc.local")

    def test_private_lan_allowed(self):
        """RFC1918 私网放行（局域网代理是代理池合法场景）。"""
        assert not is_unsafe_proxy_host("192.168.1.5")
        assert not is_unsafe_proxy_host("10.0.0.1")
        assert validate_proxy_url("http://192.168.1.5:7890") is None

    def test_public_targets_allowed(self):
        assert not is_unsafe_proxy_host("8.8.8.8")
        assert not is_unsafe_proxy_host("proxy.example.com")
        assert validate_proxy_url("http://proxy.example.com:8080") is None
        assert validate_proxy_url("https://8.8.8.8:443") is None

    def test_scheme_validation(self):
        assert validate_proxy_url("socks5://8.8.8.8:1080") is not None
        assert validate_proxy_url("127.0.0.1:8080") is not None  # 无 scheme
        assert validate_proxy_url("") is not None
        assert validate_proxy_url("http://") is not None  # 缺主机名

    def test_credentials_do_not_bypass_check(self):
        """URL 中带凭据不影响主机校验。"""
        assert validate_proxy_url("http://user:pass@127.0.0.1:8080") is not None
        assert validate_proxy_url("http://user:pass@8.8.8.8:8080") is None
