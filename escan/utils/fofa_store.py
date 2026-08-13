"""FOFA 查询语法存储 — 按时间组织的独立性文件

管理 nuclei-poc/fofa_queries.yaml 的读写。
每条记录含 template_id, fingerprint, fofa, created_at 四个字段。
文件按 created_at 升序排列，新增条目追加到末尾。
"""

import re
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..config import ROOT_DIR

# 进程内写锁：add_entry 的「读-改-写」在同一进程内串行化
# （跨进程并发写不在防护范围内，本项目为单进程模型）
_store_lock = threading.Lock()


def _get_store_path() -> Path:
    """返回 FOFA store 路径。可通过 FOFA_STORE_PATH 环境变量覆盖。"""
    env = os.environ.get("FOFA_STORE_PATH")
    if env:
        return Path(env)
    return ROOT_DIR / "nuclei-poc" / "fofa_queries.yaml"


def FOFA_STORE_PATH() -> Path:
    """公开接口：返回 FOFA store 路径。"""
    return _get_store_path()


# ── 已知漏洞类型关键词（用于从 template_id 推导 fingerprint）──

_VULN_SUFFIXES_1 = frozenset({
    "rce", "sqli", "xxe", "ssrf", "xss", "lfi", "rfi",
    "read", "upload", "download", "malware",
    "deserialize", "deserialization", "traversal",
    "cgi",
    "v2",
    "v3",
    "bypass", "injection", "execution",
})

_VULN_SUFFIXES_2 = frozenset({
    "file-read", "file-upload", "file-deletion",
    "info-leak", "auth-bypass", "path-traversal",
    "weak-password", "logic-flaw", "stored-xss",
    "code-execution", "password-reset",
    "sql-injection", "privilege-bypass",
    "directory-traversal", "command-execution",
    "command-injection", "privilege-escalation",
    "default-credentials", "default-login",
    "unauthorized-access", "supply-chain-malware",
    "information-disclosure", "config-leak",
    "jdbc-deserialize",
    "upload-file",
    "download-file",
    "jdbc-deserialization",
    "hardcoded-jwt", "indirect-injection",
    "resource-leak",
})


_VULN_SUFFIXES_4 = frozenset({
    "jolokia-rce",
})

_VULN_SUFFIXES_3 = frozenset({
    "any-file-read", "any-file-upload", "any-file-deletion",
    "arbitrary-file-read", "arbitrary-file-upload",
    "jolokia-rce",
    "monitor-code-execution",
})

_QUALIFIERS = frozenset({"any", "arbitrary", "remote", "local", "authenticated"})

_CVE_RE = re.compile(r"^cve-\d{4}-\d+$", re.IGNORECASE)


def _is_cve(s: str) -> bool:
    return bool(_CVE_RE.match(s))



def derive_fingerprint_from_id(template_id: str) -> str:
    parts = template_id.split("-")
    if not parts:
        return template_id

    _cve_multi_re = re.compile(r'^cve(-\d{4}){1,2}(-\d+)*$', re.IGNORECASE)

    changed = True
    while changed and len(parts) > 1:
        changed = False

        # 尝试从末尾剥离 1-4 段
        for n in (4, 3, 2, 1):
            if len(parts) < n:
                continue
            suffix = "-".join(parts[-n:])
            # CVE 模式匹配
            if _cve_multi_re.match(suffix):
                parts = parts[:-n]
                changed = True
                break
            # 已知漏洞模式匹配
            if n == 4:
                if suffix in _VULN_SUFFIXES_4:
                    parts = parts[:-4]
                    changed = True
                    break
            elif n == 3:
                if suffix in _VULN_SUFFIXES_3:
                    parts = parts[:-3]
                    changed = True
                    break
            elif n == 2:
                if suffix in _VULN_SUFFIXES_2:
                    parts = parts[:-2]
                    changed = True
                    break
            elif n == 1:
                last = suffix.lower()
                if last in _VULN_SUFFIXES_1:
                    parts = parts[:-1]
                    changed = True
                    break

    # 去掉数字后缀和限定词
    _NUM_RE = re.compile(r'^\d+$')
    while parts and (
        parts[-1] in _QUALIFIERS
        or _NUM_RE.match(parts[-1])
        or re.match(r'^v\d+$', parts[-1], re.IGNORECASE)
    ):
        parts = parts[:-1]

    return "-".join(parts) if parts else template_id
def load() -> list[dict[str, Any]]:
    """加载 FOFA 查询文件，返回记录列表。"""
    if not _get_store_path().is_file():
        return []
    with open(_get_store_path(), encoding="utf-8") as f:
        data = yaml.safe_load(f)
    if not isinstance(data, list):
        return []
    return data


def save(entries: list[dict[str, Any]]) -> None:
    """将记录列表写入 FOFA 查询文件（按 created_at 排序，原子写）。"""
    entries = sorted(entries, key=lambda e: e.get("created_at", ""))
    _get_store_path().parent.mkdir(parents=True, exist_ok=True)
    yaml_str = yaml.dump(
        entries,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
    )
    header = (
        "# FOFA 查询语法库 — 按创建时间排列\n"
        "# template_id: 对应 YAML 模板的 id\n"
        "# fingerprint: 系统指纹（info.tags）\n"
        "# fofa: FOFA 查询语法\n"
        "# created_at: 创建时间\n"
        "\n"
    )
    # 先写临时文件再 rename，崩溃/中断不会留下半写文件
    tmp_path = _get_store_path().with_suffix(".yaml.tmp")
    tmp_path.write_text(header + yaml_str, encoding="utf-8")
    os.replace(tmp_path, _get_store_path())


def add_entry(
    template_id: str,
    fingerprint: str | None,
    fofa_query: str | None,
    created_at: str | None = None,
) -> None:
    """追加或更新一条 FOFA 查询记录。

    若已存在同 template_id 的记录则更新，否则追加到末尾。
    fofa_query 为空时跳过。
    进程内并发安全（_store_lock 串行化读-改-写）。
    """
    if not fofa_query or not fofa_query.strip():
        return

    if created_at is None:
        created_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")

    entry = {
        "template_id": template_id,
        "fingerprint": fingerprint or "",
        "fofa": fofa_query.strip(),
        "created_at": created_at,
    }

    with _store_lock:
        entries = load()
        for i, e in enumerate(entries):
            if e.get("template_id") == template_id:
                entries[i] = entry
                save(entries)
                return

        entries.append(entry)
        save(entries)


def get_fofa_by_template_id(template_id: str) -> str | None:
    """按模板 ID 查询 FOFA 语法。"""
    entries = load()
    for e in entries:
        if e.get("template_id") == template_id:
            q = e.get("fofa")
            return q if q else None
    return None


def get_fofa_by_fingerprint(fingerprint: str) -> str | None:
    """按系统指纹查询 FOFA 语法。"""
    if not fingerprint:
        return None
    entries = load()
    for e in entries:
        if e.get("fingerprint") == fingerprint:
            q = e.get("fofa")
            return q if q else None
    return None
