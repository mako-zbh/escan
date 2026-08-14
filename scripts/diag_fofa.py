"""FOFA 代理诊断：检查 shenxd 代理对已知应有结果的查询返回什么。

不打印任何 Cookie/密钥值，只输出响应状态、长度与关键片段。
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from escan import config as cfg
from escan.pipeline import fofa

QUERIES = [
    'title="LightPicture" || icon_hash="91344513"',
    'app="用友"',
    'body="超易企业管理系统"',
]

def main():
    print("FOFA_API 已配置:", bool(cfg.get("FOFA_API")))
    print("FOFA_PROXY_COOKIE 已配置:", bool(cfg.get("FOFA_PROXY_COOKIE")), "(长度", len(cfg.get("FOFA_PROXY_COOKIE", "")), ")")
    print("FOFA_PROXY_PAGEPWD 已配置:", bool(cfg.get("FOFA_PROXY_PAGEPWD")))
    print("FOFA_KEY 已配置:", bool(cfg.get("FOFA_KEY")))
    print("=" * 60)

    if cfg.get("FOFA_KEY"):
        print("官方 API 测试...")
        try:
            assets = fofa._query_official(QUERIES[0], size=10)
            print(f"官方 API OK: {len(assets)} 条")
        except Exception as e:
            print(f"官方 API 失败: {type(e).__name__}: {e}")
        print("=" * 60)

    if not cfg.get("FOFA_API"):
        print("未配置 FOFA_API（代理接口），跳过代理诊断")
        return

    from urllib.parse import urlencode
    sess = fofa._get_proxy_session()
    api_url = cfg.get("FOFA_API")

    for q in QUERIES:
        try:
            body = urlencode({"query": q, "fofa_ts": "10"})
            resp = sess.post(
                api_url, data=body,
                headers={"Content-Type": "application/x-www-form-urlencoded",
                         "Referer": f"{fofa._proxy_origin()}/fofa/fofa1.php"},
                timeout=30, proxies=fofa.get_proxy(cfg.getbool("PROXY_ENABLED_FOFA")),
                allow_redirects=False,
            )
            text = resp.text or ""
            print(f"\n查询: {q[:50]}")
            print(f"  状态: {resp.status_code} | Content-Type: {resp.headers.get('Content-Type','?')} | 长度: {len(text)}")
            print(f"  重定向: {resp.is_redirect} → {resp.headers.get('Location','-')}")
            if resp.is_redirect:
                continue
            # 是否密码拦截页
            print(f"  密码拦截页: {fofa._is_password_gate(text)}")
            # 是否有 alert
            kind, content = fofa._extract_html_alert(text)
            print(f"  alert: kind={kind!r} content={content[:100]!r}")
            # 表格行数
            import re
            rows = re.findall(r"<tr[^>]*>", text)
            print(f"  <tr> 行数: {len(rows)}")
            # 页面标题
            title = re.search(r"<title>(.*?)</title>", text, re.I | re.S)
            print(f"  页面标题: {title.group(1).strip()[:80] if title else '(无)'}")
            # 尝试解析资产
            assets = fofa._parse_html_table_results(text)
            print(f"  解析到资产: {len(assets)} 条")
            if assets:
                print(f"  样例: {assets[0].url}")
            else:
                print(f"  正文片段: {text[:200]!r}")
        except Exception as e:
            print(f"\n查询: {q[:50]}")
            print(f"  请求异常: {type(e).__name__}: {e}")

if __name__ == "__main__":
    main()
