"""单元测试 — validator.validate_and_retry 的临时文件行为

回归验证：校验过程绝不触碰最终输出路径，失败时输出目录不残留无效模板。
validate_yaml 通过 monkeypatch 隔离，不依赖 nuclei 二进制。
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.agent import validator


@pytest.fixture()
def output_path(tmp_path):
    return str(tmp_path / "out" / "template.yaml")


class TestValidateAndRetryFileBehavior:
    def test_success_never_writes_final_path(self, output_path, monkeypatch):
        """校验通过时返回内容，最终路径与校验临时文件都不应残留。"""
        calls = {"n": 0}

        def fake_validate(filepath):
            calls["n"] += 1
            return True, ""

        monkeypatch.setattr(validator, "validate_yaml", fake_validate)

        result = validator.validate_and_retry("id: t\ninfo:\n  name: T\n", output_path, lambda e: "x")
        assert result is not None
        assert not Path(output_path).exists()
        assert not Path(output_path + ".validate.tmp").exists()

    def test_all_fail_returns_none_and_no_residue(self, output_path, monkeypatch):
        """全部重试失败时返回 None，最终路径与临时文件均不残留。"""
        monkeypatch.setattr(validator, "validate_yaml", lambda p: (False, "bad yaml"))

        result = validator.validate_and_retry(
            "id: t\n", output_path, lambda e: "still bad", max_attempts=2
        )
        assert result is None
        assert not Path(output_path).exists()
        assert not Path(output_path + ".validate.tmp").exists()

    def test_regenerate_then_pass(self, output_path, monkeypatch):
        """第一次失败、重新生成后通过：返回修正后的内容，路径不残留。"""
        attempts = {"n": 0}

        def fake_validate(filepath):
            attempts["n"] += 1
            return attempts["n"] >= 2, "err"

        monkeypatch.setattr(validator, "validate_yaml", fake_validate)
        regenerated = "id: fixed\ninfo:\n  name: Fixed\n"

        result = validator.validate_and_retry(
            "id: bad\n", output_path, lambda e: regenerated, max_attempts=2
        )
        assert result == regenerated
        assert not Path(output_path).exists()
        assert not Path(output_path + ".validate.tmp").exists()

    def test_regenerate_exception_still_no_residue(self, output_path, monkeypatch):
        """重新生成抛异常：返回 None，不残留任何文件。"""
        monkeypatch.setattr(validator, "validate_yaml", lambda p: (False, "err"))

        def boom(error):
            raise RuntimeError("api down")

        result = validator.validate_and_retry("id: bad\n", output_path, boom, max_attempts=1)
        assert result is None
        assert not Path(output_path).exists()
        assert not Path(output_path + ".validate.tmp").exists()

    def test_validate_passes_real_path_to_nuclei(self, output_path, monkeypatch):
        """nuclei 校验应针对临时文件执行（而非最终路径）。"""
        seen = {}

        def fake_validate(filepath):
            seen["path"] = filepath
            return True, ""

        monkeypatch.setattr(validator, "validate_yaml", fake_validate)
        validator.validate_and_retry("id: t\n", output_path, lambda e: "x")
        assert seen["path"] == output_path + ".validate.tmp"
