#!/usr/bin/env python3
"""迁移存量 YAML 模板：将 info.tags 从 FOFA 语法改为系统指纹。

执行流程：
1. 遍历 nuclei-poc/ 下所有 .yaml/.yml 文件
2. 对每个模板：
   - 读取当前 tags（可能为 FOFA 语法或已有指纹）
   - 推导系统指纹（优先从 id 字段推导，含手动覆盖表）
   - 如 tags 为 FOFA 语法，提取后写入 FOFA store
   - 将 tags 替换为指纹
3. 按 created_at 排序写入 fofa_queries.yaml
"""

import os
import re
import sys
from datetime import datetime
from pathlib import Path

# 添加项目根到 sys.path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

# 手动覆盖表：模板 ID → 期望的指纹
# 用于自动推导不准确的模板
FINGERPRINT_OVERRIDES = {
    # yonyou
    "yonyou-ufida-nc-usersynchronizationservlet-deserialize": "yonyou-nc",
    "yonyou-bip-loginwithv8-path-traversal": "yonyou-bip",
    "yonyou-changjietong-crm-getsort-sqli": "yonyou-changjietong",
    "yonyou-ksoa-resubject-sqli": "yonyou-ksoa",
    "yonyou-u8c-ce-paper-query-sqli": "yonyou-u8c",
    "yonyou-u8cloud-so-saleorder-takeback-sqli": "yonyou-u8cloud",
    "yonyou-u8crm-changebgflag-sqli": "yonyou-u8crm",
    "yonyou-ufida-nc-redeploy-sqli": "yonyou-nc",
    "yonyou-cw-aplus-v8-gettablecolumn-sqli": "yonyou-cw-aplus",
    # sangfor
    "sangfor-change-net-rce": "sangfor",
    "sangfor-common-jsp-file-upload-cve-2025-15503": "sangfor",
    "sangfor-fort-search-login-jwt-harcode": "sangfor",
    "sangfor-ism-add-dns-command-execution": "sangfor-ism",
    "sangfor-ism-getcmd-rce": "sangfor-ism",
    "sangfor-ismp-getHis-rce": "sangfor-ismp",
    "sangfor-isms-session-rce": "sangfor-isms",
    "sangfor-oms-getallapprelease-info-leak": "sangfor-oms",
    "sangfor-ops-security-system-del-route-rce": "sangfor",
    "sangfor-osp-upload-file-rce": "sangfor-osp",
    "sangfor-oss-del-net-rce": "sangfor",
    # kingdee
    "kingdee-eas-jdbc-deserialize-rce": "kingdee-eas",
    "kingdee-eas-login-jdbc-deserialize-rce": "kingdee-eas",
    "kingdee-eas-login-jdbc-rce": "kingdee-eas",
    "kingdeeoa-postilupload-file-upload": "kingdee-oa",
    # apache / activemq
    "apache-activemq-jolokia-rce": "apache-activemq",
    "apache-activemq-jolokia-rce-cve-2026-34197": "apache-activemq",
    "apache-struts-s2-069-xml-xxe": "apache-struts2",
    # fanwei / eoffice
    "fanwei-eoffice-dept-wsdl-sqli": "fanwei-eoffice",
    "fanwei-eoffice-validate-sort-sqli": "fanwei-eoffice",
    "fanwei-eoffice-officeserver2-file-upload": "fanwei-eoffice",
    # seeyon
    "seeyon-oa-ajax-file-upload": "seeyon-oa",
    "seeyon-oa-monitor-code-execution": "seeyon-oa",
    "seeyon-oa-status-info-leak": "seeyon-oa",
    "seeyon-sursenservlet-rce": "seeyon-oa",
    # dlink (连字符分割问题)
    "dlink-app-mgr-cgi-rce": "dlink",
    "dlink-apkg-mgr-cgi-rce": "dlink",
    "dlink-download-mgr-cgi-rce": "dlink",
    "dlink-gui-mgr-cgi-rce": "dlink",
    "dlink-network-mgr-cgi-rce": "dlink",
    "dlink-remote-backup-cgi-rce": "dlink",
    "dlink-s3-cgi-rce": "dlink",
    "dlink-system-mgr-cgi-rce": "dlink",
    "dlink-time-machine-cgi-rce": "dlink",
    "dlink-webdav-mgr-cgi-rce": "dlink",
    "dlink-webfile-mgr-cgi-rce": "dlink",
    # bigant
    "bigant-publiccontroller-file-read-2": "bigant",
    "bigant-publiccontroller-file-read": "bigant",
    # woonetwork
    "woo-network-tv-live-china-hls-file-read": "woo-network-tv-live-china",
    # lean-mes
    "deep-lean-mes-download-file-read": "lean-mes",
    "deepcredit-leanmes-mobileapplogin-sqli": "lean-mes",
    "deepkte-lean-mes-uploadhandler-fileupload-rce": "lean-mes",
    "lean-mes-printupdate-file-read": "lean-mes",
    "lean-mes-setdatasource-sqli": "lean-mes",
    "lean-mes-upload-rce": "lean-mes",
    "leanmes-warehousecheck-sqli": "lean-mes",
    "shenkete-lean-mes-chooseimage-upload-rce": "lean-mes",
    "shenkete-lean-mes-chooselineandres-sqli": "lean-mes",
    "shenkete-lean-mes-fileread": "lean-mes",
    "shenkete-lean-mes-upload-rce": "lean-mes",
    "shenkete-lean-mes-warehouseinoperation-sqli": "lean-mes",
    "shenkete-leanmes-warehousecheck-sqli": "lean-mes",
    # jhsoft / jinhe
    "jinhe-c6-oa-linkcharts-sqli": "jinhe-oa",
    "jinhe-oa-add-collection-sqli": "jinhe-oa",
    "jinhe-oa-ajaxforcompanybudgetdecompose-sqli": "jinhe-oa",
    "jinhe-oa-attendworkattendance-sqli": "jinhe-oa",
    "jinhe-oa-c6-costperapplydetail-sqli": "jinhe-oa",
    "jinhe-oa-c6-epassinit-xxe": "jinhe-oa",
    "jinhe-oa-c6-epassinittakensncheck-sqli": "jinhe-oa",
    "jinhe-oa-crmsystemset-xxe": "jinhe-oa",
    "jinhe-oa-examinenod-xxe": "jinhe-oa",
    "jinhe-oa-examinexml-xxe": "jinhe-oa",
    "jinhe-oa-getappideavalue-xxe": "jinhe-oa",
    "jinhe-oa-getfieldvalue-xxe": "jinhe-oa",
    "jinhe-oa-getgovaip-definetype-sqli": "jinhe-oa",
    "jinhe-oa-govaipxml-xxe": "jinhe-oa",
    "jinhe-oa-govdel-sqli": "jinhe-oa",
    "jinhe-oa-h5sitecontrol-xxe": "jinhe-oa",
    "jinhe-oa-leavetypeedit-sqli": "jinhe-oa",
    "jinhe-oa-regcodeinfo-xxe": "jinhe-oa",
    "jinhe-oa-workstatecolorset-xxe": "jinhe-oa",
    "jinhe-oa-xxe": "jinhe-oa",
    "jinheoa-govaipdefinefiletype-sqli": "jinhe-oa",
}


def _looks_like_fofa(tags: str) -> bool:
    """判断 tags 是否为 FOFA 查询语法。"""
    return "=" in tags or '"' in tags or "'" in tags or tags in ("暂无", "null", "NULL")


def _normalize_tags(tags: str) -> str:
    """标准化 tags 值：去掉外层引号。"""
    tags = tags.strip()
    if len(tags) >= 2 and tags[0] == tags[-1] and tags[0] in ('"', "'"):
        tags = tags[1:-1]
    return tags.strip()


def migrate_one(filepath: Path, dry_run: bool = False) -> dict:
    """迁移单个 YAML 模板文件。

    Returns:
        {"file": str, "id": str, "fingerprint": str, "fofa_query": str|None, "skipped": bool}
    """
    content = filepath.read_text(encoding="utf-8")
    if not content.strip() or len(content) < 10:
        return {"file": str(filepath), "id": "", "fingerprint": "", "fofa_query": None, "skipped": True}

    # 提取 id
    id_match = re.search(r"^id:\s*(.+)", content, re.MULTILINE)
    template_id = id_match.group(1).strip() if id_match else filepath.stem

    # 提取 tags
    tags_match = re.search(r'^(\s*)tags\s*:\s*(.+)', content, re.MULTILINE)
    raw_tags = tags_match.group(2).strip() if tags_match else ""
    orig_tags = _normalize_tags(raw_tags)

    # 确定指纹
    if template_id in FINGERPRINT_OVERRIDES:
        fingerprint = FINGERPRINT_OVERRIDES[template_id]
    else:
        from escan.utils.fofa_store import derive_fingerprint_from_id
        fingerprint = derive_fingerprint_from_id(template_id)

    # 确定 FOFA 查询
    fofa_query = None
    if orig_tags and _looks_like_fofa(orig_tags):
        fofa_query = orig_tags
    elif orig_tags and "," not in orig_tags and "=" not in orig_tags and '"' not in orig_tags:
        # 已经是指纹格式，无 FOFA 查询
        pass

    if not dry_run:
        # 替换 tags 为指纹
        if tags_match:
            indent = tags_match.group(1)
            new_line = f"{indent}tags: {fingerprint}"
            content = re.sub(
                r'^(\s*)tags\s*:\s*.*$',
                new_line,
                content,
                count=1,
                flags=re.MULTILINE,
            )
            filepath.write_text(content, encoding="utf-8")

        # 写入 FOFA store
        if fofa_query:
            from escan.utils.fofa_store import add_entry
            created_at = datetime.fromtimestamp(filepath.stat().st_mtime).strftime("%Y-%m-%dT%H:%M:%S")
            add_entry(template_id, fingerprint, fofa_query, created_at=created_at)

    return {
        "file": str(filepath),
        "id": template_id,
        "fingerprint": fingerprint,
        "fofa_query": fofa_query,
        "skipped": False,
    }


def main():
    import argparse
    parser = argparse.ArgumentParser(description="迁移存量 YAML 模板 tags → 系统指纹")
    parser.add_argument("--poc-dir", default=str(ROOT / "nuclei-poc"),
                        help="POC 目录路径")
    parser.add_argument("--dry-run", action="store_true",
                        help="仅预览，不修改文件")
    args = parser.parse_args()

    poc_dir = Path(args.poc_dir)
    if not poc_dir.is_dir():
        print(f"错误: 目录不存在 {poc_dir}")
        sys.exit(1)

    yaml_files = sorted(poc_dir.rglob("*.yaml")) + sorted(poc_dir.rglob("*.yml"))
    print(f"找到 {len(yaml_files)} 个 YAML 文件")

    results = []
    fofa_count = 0
    skip_count = 0

    from escan.utils.fofa_store import FOFA_STORE_PATH as _get_fofa_store_path

    if not args.dry_run and _get_fofa_store_path().is_file():
        backup = _get_fofa_store_path().with_suffix(".yaml.bak")
        _get_fofa_store_path().rename(backup)
        print(f"现有 FOFA store 已备份: {backup}")

    for f in yaml_files:
        r = migrate_one(f, dry_run=args.dry_run)
        results.append(r)
        if r["skipped"]:
            skip_count += 1
        elif r["fofa_query"]:
            fofa_count += 1

    # 输出统计
    print(f"\n迁移完成:")
    print(f"  总模板数: {len(results)}")
    print(f"  跳过(无效): {skip_count}")
    print(f"  含 FOFA 查询: {fofa_count}")
    print(f"  无 FOFA 查询: {len(results) - skip_count - fofa_count}")

    if not args.dry_run:
        print(f"  FOFA store: {_get_fofa_store_path()}")

    if args.dry_run:
        # 展示前几个示例
        print("\n预览 (前10个):")
        for r in results[:10]:
            fofa_info = f" → FOFA: {r['fofa_query'][:50]}" if r["fofa_query"] else ""
            print(f"  {r['id']:50s} → {r['fingerprint']:30s}{fofa_info}")


if __name__ == "__main__":
    main()
