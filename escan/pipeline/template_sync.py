"""模板清单同步：把 nuclei-poc 目录的 YAML 模板登记进 poc_templates 表。

背景：模板页（/api/templates）读的是 DB，而模板此前只在扫描流程中被
step2/step3 upsert——目录里有模板但从未扫描时页面为空。本模块提供
「仅登记、不扫描」的同步入口，供 Web 一键同步与 CLI 使用。
"""

from __future__ import annotations

from pathlib import Path

from .. import config  # escan 级：config.py 在包根，不在 pipeline 下
from ..logging_config import get_logger
from ..utils.network import extract_tags_from_yaml, extract_yaml_id

logger = get_logger("pipeline.template_sync")


def _request_fingerprints(data: dict, text: str = "") -> list[str]:
    """模板全部请求的 (method, 归一化路径) 指纹。

    路径归一化：剥 {{BaseURL}} 前缀与首尾引号/空白、去尾斜杠；query 保留
    （payload 是探测签名的一部分，孪生模板连 query 都一致）。
    """
    fps: list[str] = []
    # nuclei 标准根键是 http:，手写模板也见 requests: —— 两者都读
    for req in (data.get("requests") or data.get("http") or []):
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        for p in req.get("path") or []:
            if not isinstance(p, str):
                continue
            path = p.strip()
            # 只剥成对引号（YAML 包裹引号），保留 payload 尾部的探测引号
            if len(path) >= 2 and path[0] == path[-1] and path[0] in "'\"":
                path = path[1:-1]
            path = path.replace("{{BaseURL}}", "").rstrip("/")
            if path:
                fps.append(f"{method}:{path}")
    if not fps and text:
        # YAML 解析失败的兜底：正则直接扫 method/路径块（宽容度对齐 nuclei）
        import re as _re

        for block in _re.finditer(r"-\s*method:\s*(\S+)(.*?)(?=\n\s*-\s*method:|\Z)", text, _re.S):
            pm = _re.search(r"\{\{BaseURL\}\}([^\"'\s]+)", block.group(2))
            if pm:
                fps.append(f"{block.group(1).upper()}:{pm.group(1)}")
    return sorted(set(fps))


def is_generic_fingerprint(fp: str) -> bool:
    """泛路径指纹：根路径、单段短入口、或含 {{变量}} 的参数化路径
    （如 GET:/、GET:/api、GET:/login、GET:/{{filepath}}）。

    不同漏洞/不同产品常打同一入口，这类指纹只警告不拦截防误杀。
    带扩展名（.aspx/.php）、带 query、或多段路由路径
    （/CommMng/Print/GetPrintInfo）都是具体指纹——2026-12-12 实测把
    无扩展名一律当泛路径会漏掉全部路由式孪生（print 对）。"""
    path = fp.split(":", 1)[1] if ":" in fp else fp
    if "." in path or "?" in path:
        return False
    if "{{" in path:  # 参数化路径（{{filepath}} 等）：非具体探测点
        return True
    rest = path.lstrip("/")
    return rest == "" or (len(rest) <= 8 and "/" not in rest)


def _parse_template_meta(path: Path) -> dict | None:
    """从模板 YAML 提取登记所需元数据；格式异常返回 None（与扫描容错一致）。"""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as err:
        logger.debug("读取模板失败 %s: %s", path, err)
        return None
    if not text.strip() or text.lstrip().startswith("```"):
        return None  # 空文件 / 被 markdown 代码块包裹的假 yaml

    import yaml as _yaml

    data: dict = {}
    try:
        loaded = _yaml.safe_load(text)
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        data = {}

    info = data.get("info") or {}
    if not isinstance(info, dict):
        info = {}
    tid = data.get("id") or extract_yaml_id(str(path)) or path.stem
    name = info.get("name") or tid
    severity = info.get("severity") or None
    tags = info.get("tags")
    if tags is None:
        tags = extract_tags_from_yaml(str(path))
    if isinstance(tags, list):
        tags = ",".join(str(t) for t in tags)
    import re as _re

    if severity is None:
        # YAML 解析失败（手写文件常见未转义引号）时的正则兜底：nuclei 自己的
        # 解析器宽容照样能扫，登记侧却拿不到 severity → 列表严重度永远为空
        m = _re.search(r"^\s*severity:\s*['\"]?(\w+)", text, _re.MULTILINE)
        if m:
            severity = m.group(1)

    # nuclei 模板 id 里 CVE 常为小写（xxx-cve-2026-12345），大小写不敏感提取并归一化大写
    cve_list = sorted({m.upper() for m in _re.findall(r"CVE-\d{4}-\d{4,}", str(text), _re.IGNORECASE)})
    return {
        "id": str(tid),
        "name": str(name),
        "severity": severity,
        "tags": tags,
        "file": str(path),
        "fingerprints": _request_fingerprints(data, text),
        "cve_list": cve_list,
    }


def sync_templates(poc_dir: str | None = None, force: bool = False) -> dict:
    """扫描目录并 upsert 全部模板，返回 {total, added, updated, skipped, duplicates, poc_dir}。

    指纹查重（防孪生模板入库，2026-12-12 实测 990 模板 110 组重复）：
    同 (method, 归一化路径) 指纹碰撞时按 CVE 三档判定——
      - 双方无 CVE / CVE 有交集 → 同一漏洞的孪生，拦截（改进请更新原文件，
        误杀可 force=True 放行；被拦文件留在磁盘与 skipped_duplicates 清单）
      - CVE 不相交或一方无 CVE → 可能是新漏洞/新版本，放行并警告
    泛路径指纹（GET:/ 类，无扩展名无 query）只警告不拦截。

    DB 不可用（no-DB 模式）抛 RuntimeError，由调用方转换为 503/报错输出。
    """
    from ..database.connection import get_cursor
    from ..database.dao import upsert_poc_template

    root = Path(poc_dir) if poc_dir else Path(str(config.POC_DIR))
    if not root.is_dir():
        raise FileNotFoundError(f"模板目录不存在: {root}")

    files = sorted(
        p for p in root.rglob("*") if p.suffix.lower() in (".yaml", ".yml")
    )

    with get_cursor() as cur:
        if cur is None:
            raise RuntimeError("数据库不可用（no-DB 模式无法登记模板）")

        cur.execute("SELECT template_id FROM poc_templates")
        known = {row[0] for row in cur.fetchall()}

        # 指纹 → 已登记模板 (id, cve_set)：拦截「新 id 同漏洞」的孪生入库。
        # 库内侧从 dedup_index 取（含 method/path 列），批内侧随遍历累积。
        fp_owners: dict[str, list[tuple[str, frozenset[str]]]] = {}
        try:
            import json as _json

            # cve_list 必须带上：缺了会把「对方有 CVE、自己无 CVE」的放行情形
            # 误判成无-CVE 孪生而拦截（2026-12-12 实测误拦 5 个真不同漏洞）
            cur.execute("SELECT template_id, method, path, cve_list FROM dedup_index")
            for tid, method, dpath, cves_raw in cur.fetchall():
                if not dpath:
                    continue
                if isinstance(cves_raw, str):
                    try:
                        cves_raw = _json.loads(cves_raw)
                    except Exception:
                        cves_raw = []
                key = f"{str(method or 'GET').upper()}:{str(dpath).rstrip('/')}"
                fp_owners.setdefault(key, []).append((tid, frozenset(cves_raw or [])))
        except Exception as err:  # dedup_index 缺表/为空不阻塞登记
            logger.debug("读取 dedup_index 指纹失败（忽略）: %s", err)

        total = added = updated = skipped = 0
        blocked: list[dict] = []
        warned: list[dict] = []
        for path in files:
            total += 1
            if path.stem == "fofa_queries":
                skipped += 1  # 数据文件（FOFA 语句库），不是模板
                continue
            meta = _parse_template_meta(path)
            if meta is None:
                skipped += 1
                continue

            cves = frozenset(meta.get("cve_list") or [])
            conflict: tuple[str, frozenset[str]] | None = None
            generic = False
            if not force:
                for fp in meta["fingerprints"]:
                    owners = fp_owners.get(fp) or []
                    others = [(tid, oc) for tid, oc in owners if tid != meta["id"]]
                    if not others:
                        continue
                    if is_generic_fingerprint(fp):
                        # 泛路径：不同漏洞常打同一端点，只警告不拦截
                        generic = True
                        continue
                    # CVE 三档判定：不相交且一方非空 → 可能是新漏洞，放行；
                    # 双方无 CVE 或有交集 → 同一漏洞孪生，拦截
                    same_vuln = any(
                        (not cves and not oc) or (cves and oc and cves & oc)
                        for _, oc in others
                    )
                    if same_vuln:
                        conflict = others[0]
                        break
            if conflict is not None:
                tid_old = conflict[0]
                blocked.append({
                    "file": str(path), "id": meta["id"],
                    "conflict_with": tid_old, "cves": sorted(cves),
                })
                logger.warning(
                    "  [%s] 拦截（指纹与 %s 相同：同一漏洞勿重复登记，"
                    "更新请改原文件；确认不同可 force 同步）", meta["id"], tid_old,
                )
                continue
            if generic:
                warned.append({"file": str(path), "id": meta["id"]})
                logger.info("  [%s] 泛路径指纹与已有模板重叠（不拦截，仅提示）", meta["id"])

            upsert_poc_template(cur, meta)
            if meta["id"] in known:
                updated += 1
            else:
                added += 1
                known.add(meta["id"])
            # 登记成功后批内指纹归属更新（同批后续文件据此判重）
            for fp in meta["fingerprints"]:
                fp_owners.setdefault(fp, []).append((meta["id"], cves))

    return {
        "total": total,
        "added": added,
        "updated": updated,
        "skipped": skipped,
        "duplicates": len(blocked),
        "duplicate_files": blocked,
        "generic_overlap": len(warned),
        "poc_dir": str(root),
    }
