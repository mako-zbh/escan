"""GitHub 仓库来源适配器 — tarball 下载 + 本地缓存 + commit sha 增量游标。

默认注册来源：
- official: projectdiscovery/nuclei-templates（nuclei 格式；默认只收
  info.metadata 自带 fofa-query/hunter-query 的模板，--all 放开全量）。

缓存目录：INTEL_CACHE_DIR（默认 <ROOT>/.intel-cache），按 <owner>-<repo>@<sha>
保存原始 tarball 与解包目录，游标不变时直接复用缓存，不重复下载。
"""

from __future__ import annotations

import fnmatch
import io
import json
import logging
import tarfile
import threading
import urllib.request
from pathlib import Path

import yaml

from ...config import get
from ..models import FORMAT_NUCLEI, RawIntel
from .base import SourceAdapter, register

logger = logging.getLogger("intel.sources.github")


def _cache_dir() -> Path:
    from ...config import ROOT_DIR
    return Path(get("INTEL_CACHE_DIR", str(ROOT_DIR / ".intel-cache")))


def _http_get(url: str, timeout: float = 60.0) -> tuple[int, bytes]:
    """GET 请求（带 token 可选），返回 (status, body)。"""
    headers = {"User-Agent": "escan-intel"}
    token = get("INTEL_GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.status, resp.read()


def _latest_commit_sha(owner: str, repo: str, branch: str) -> str | None:
    url = f"https://api.github.com/repos/{owner}/{repo}/commits/{branch}"
    try:
        _, body = _http_get(url, timeout=30)
        return json.loads(body.decode("utf-8")).get("sha")
    except Exception as e:
        logger.warning("查询最新 commit 失败 (%s/%s): %s", owner, repo, e)
        return None


def _extract_tarball(tar_path: Path, dest: Path) -> None:
    """安全解包：跳过绝对路径/.. 成员，扁平掉 tarball 顶层目录。"""
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            # tarball 内路径去掉第一段（GitHub 包一层 <repo>-<sha>/）
            parts = Path(member.name).parts
            if len(parts) <= 1:
                continue
            rel = Path(*parts[1:])
            if rel.is_absolute() or ".." in rel.parts:
                logger.warning("跳过可疑 tarball 成员: %s", member.name)
                continue
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            f = tf.extractfile(member)
            if f is None:
                continue
            target.write_bytes(f.read())


def _match_rel(rel: str, glob: str) -> bool:
    """fnmatch 匹配（** 与 * 同义，本模块使用的 glob 均为一层通配）。"""
    return fnmatch.fnmatch(rel, glob)


# --- nuclei 格式条目转换（官方 nuclei-templates 结构） ---


def _parse_official_template(source: str, source_id: str, content: str) -> RawIntel:
    item = RawIntel(source=source, source_id=source_id, format=FORMAT_NUCLEI, yaml=content)
    try:
        doc = yaml.safe_load(content)
    except Exception as e:
        item.meta["parse_error"] = str(e)
        return item
    if not isinstance(doc, dict):
        item.meta["parse_error"] = "YAML 根节点不是 map"
        return item

    info = doc.get("info") or {}
    if not isinstance(info, dict):
        item.meta["parse_error"] = "缺少 info 块"
        return item

    item.title = str(info.get("name") or doc.get("id") or source_id)
    item.severity = str(info.get("severity") or "").lower()
    item.description = str(info.get("description") or "")
    tags = info.get("tags") or []
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",")]
    item.tags = [str(t) for t in tags]

    refs = info.get("reference") or []
    if isinstance(refs, str):
        refs = [refs]
    item.references = [str(r) for r in refs]

    classification = info.get("classification") or {}
    if isinstance(classification, dict):
        cve = classification.get("cve-id") or classification.get("cve")
        if isinstance(cve, list):
            cve = cve[0] if cve else ""
        item.cve = str(cve or "").strip()

    # metadata 自带多引擎查询：只取 FOFA 入库；其余引擎查询存 meta 备用
    metadata = info.get("metadata") or {}
    if isinstance(metadata, dict):
        fofa = metadata.get("fofa-query") or metadata.get("fofa_query")
        if fofa:
            item.query = str(fofa).strip()
        for key in ("hunter-query", "shodan-query", "zoomeye-query",
                    "censys-query", "quake-query"):
            val = metadata.get(key) or metadata.get(key.replace("-", "_"))
            if val:
                item.meta[key] = str(val).strip()

    return item


def _parse_md_file(source: str, source_id: str, content: str) -> RawIntel:
    """GitHub 仓库内的 MD 漏洞文章 → md 格式条目（走 agent 转换链路）。"""
    item = RawIntel(source=source, source_id=source_id, format="md", md=content)
    for line in content.splitlines():
        if line.startswith("# "):
            item.title = line[2:].strip()
            break
    return item


REPO_CONFIGS = {
    "official": {
        "owner": "projectdiscovery",
        "repo": "nuclei-templates",
        "branch": "main",
        "glob": "http/**/*.yaml",
        # 默认只收自带 FOFA/Hunter 查询的模板 —— 正对「自建指纹库维护成本」痛点；
        # --all 放开导入全部模板（无查询的进 pending）。
        "require_query": True,
        "parser": _parse_official_template,
    },
    "awesome-poc": {
        # Threekiii/Awesome-POC：按 分类/漏洞名.md 归档的 MD 文章库，
        # 无固定 FOFA 章节 → AI 转换后靠 backfill-fofa 补查询。
        "owner": "Threekiii",
        "repo": "Awesome-POC",
        "branch": "master",
        "glob": "**/*.md",
        "require_query": False,
        "parser": _parse_md_file,
        "skip_files": ["readme.md", "license"],
    },
}


class GithubRepoSource(SourceAdapter):
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.name = cfg["owner"] + "/" + cfg["repo"]
        self._cache = _cache_dir() / f"{cfg['owner']}-{cfg['repo']}"

    def fetch(self, since=None, limit=None, stop_event=None):
        cfg = self.cfg
        sha = _latest_commit_sha(cfg["owner"], cfg["repo"], cfg["branch"])
        if sha is None:
            raise RuntimeError(f"无法获取 {self.name} 最新 commit（网络/限流），请稍后重试")
        if since == sha:
            return [], sha

        # 下载/复用 tarball
        extract_dir = self._cache / f"@{sha}"
        if not extract_dir.is_dir():
            tar_path = self._cache / f"@{sha}.tar.gz"
            if not tar_path.is_file():
                url = (f"https://codeload.github.com/{cfg['owner']}/{cfg['repo']}"
                       f"/tar.gz/refs/heads/{cfg['branch']}")
                try:
                    _, body = _http_get(url, timeout=300)
                except Exception as e:
                    raise RuntimeError(f"下载 {self.name} tarball 失败: {e}") from e
                tar_path.parent.mkdir(parents=True, exist_ok=True)
                tmp = tar_path.with_suffix(".tmp")
                tmp.write_bytes(body)
                tmp.replace(tar_path)
            _extract_tarball(tar_path, extract_dir)

        items: list[RawIntel] = []
        require_query = bool(cfg.get("require_query"))
        parser = cfg["parser"]
        skip_files = {s.lower() for s in cfg.get("skip_files", [])}
        files = sorted(extract_dir.rglob("*.yaml"))
        files += sorted(extract_dir.rglob("*.md"))
        truncated = False
        for i, f in enumerate(files):
            if stop_event is not None and stop_event.is_set():
                truncated = True
                break
            if limit is not None and len(items) >= limit:
                truncated = True
                break
            try:
                rel = f.relative_to(extract_dir).as_posix()
            except ValueError:
                continue
            if f.name.lower() in skip_files:
                continue
            if not _match_rel(rel, cfg["glob"]):
                continue
            try:
                content = f.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            item = parser(self.name, rel, content)
            if require_query and not item.query \
                    and not item.meta.get("hunter-query") \
                    and not item.meta.get("hunter_query"):
                continue
            items.append(item)
        # 截断（limit 达到 / 被停止）时游标返回 None：
        # 本次只处理了部分条目，若推进 commit sha 游标，剩余条目将永久丢失
        return items, (None if truncated else sha)


def register_github_sources() -> None:
    for name, cfg in REPO_CONFIGS.items():
        register(name, lambda c=cfg: GithubRepoSource(c))
