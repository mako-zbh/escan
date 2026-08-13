"""单元测试 — config 热重载的环境变量优先级

回归验证：热重载（overwrite=True）不会覆盖进程启动时由外部
（shell / docker -e / launcher）注入的环境变量，保证
「环境变量 > .env.local > .env」的优先级约定在 reload 后依然成立。
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import escan.config as config

K1 = "ESCAN_TEST_EXT_KEY"
K2 = "ESCAN_TEST_ENV_KEY"
K3 = "ESCAN_TEST_LOCAL_KEY"


@pytest.fixture()
def isolated_config(tmp_path, monkeypatch):
    """将 ROOT_DIR 指向临时目录，并提供受控的 .env / .env.local。"""
    (tmp_path / ".env").write_text(f"{K1}=from_env\n{K2}=from_env\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text(f"{K1}=from_local\n{K3}=from_local\n", encoding="utf-8")
    monkeypatch.setattr(config, "ROOT_DIR", tmp_path)
    for k in (K1, K2, K3):
        monkeypatch.delenv(k, raising=False)
    yield tmp_path
    for k in (K1, K2, K3):
        monkeypatch.delenv(k, raising=False)


def _mark_external(monkeypatch, *keys):
    """把指定键加入外部环境变量快照（模拟进程启动时已注入）。"""
    ext = set(config._external_env)
    ext.update(keys)
    monkeypatch.setattr(config, "_external_env", frozenset(ext))


def test_hot_reload_preserves_external_env(isolated_config, monkeypatch):
    """外部注入的键在热重载后保持原值，非外部键正常更新。"""
    monkeypatch.setenv(K1, "external")
    _mark_external(monkeypatch, K1)

    config._load_dotenv(overwrite=True)

    assert os.environ[K1] == "external"      # 外部来源不被覆盖
    assert os.environ[K2] == "from_env"      # 非外部来源写入 .env 值
    assert os.environ[K3] == "from_local"    # .env.local 优先于 .env


def test_initial_load_does_not_override_external(isolated_config, monkeypatch):
    """首次加载（overwrite=False）行为不变：外部键不被覆盖。"""
    monkeypatch.setenv(K1, "external")
    _mark_external(monkeypatch, K1)

    config._load_dotenv(overwrite=False)

    assert os.environ[K1] == "external"


def test_non_external_key_updates_across_reloads(isolated_config, monkeypatch):
    """非外部键在文件修改 + 热重载后应取到新值。"""
    config._load_dotenv(overwrite=True)
    assert os.environ[K2] == "from_env"

    (isolated_config / ".env").write_text(f"{K2}=from_env_v2\n", encoding="utf-8")
    config._load_dotenv(overwrite=True)
    assert os.environ[K2] == "from_env_v2"


def test_external_key_still_wins_after_file_change(isolated_config, monkeypatch):
    """文件值变化后再次热重载，外部键依然保持不变。"""
    monkeypatch.setenv(K1, "external")
    _mark_external(monkeypatch, K1)
    config._load_dotenv(overwrite=True)
    assert os.environ[K1] == "external"

    (isolated_config / ".env.local").write_text(f"{K1}=attacker_value\n", encoding="utf-8")
    config._load_dotenv(overwrite=True)
    assert os.environ[K1] == "external"      # 防劫持回归
