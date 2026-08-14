"""系统类型分类与 ICP 省份推导 — 资产库分类维度规则。

- classify_template: 模板指纹（info.tags）/模板名 → 通用系统类型（粗粒度）
- province_from_icp: ICP 备案号首字符 → 省份

规则为有序关键词表：按顺序首个命中即返回；未命中落「其他系统」。
ASCII 短关键词（<=4 字符）要求整 token 匹配（按 -_. 空格分词），
避免 "oa" 误匹配 "load" 之类；更长关键词与中文关键词用子串匹配。
"""

from __future__ import annotations

# 有序分类规则：先命中的类别生效
CATEGORY_RULES: list[tuple[str, list[str]]] = [
    ("OA 办公", [
        "oa", "seeyon", "weaver", "tongda", "jinhe", "landray", "泛微", "致远", "通达", "office",
    ]),
    ("ERP·进销存", [
        "erp", "mes", "kingdee", "yonyou", "金蝶", "用友", "进销存", "dongsheng", "sap",
    ]),
    ("CMS·建站", [
        "cms", "wordpress", "dedecms", "discuz", "phpcms", "织梦", "drupal", "joomla",
    ]),
    ("网络设备", [
        "router", "dlink", "tplink", "h3c", "huawei", "fortinet", "cisco", "vpn",
        "gateway", "firewall", "switch", "网关", "防火墙", "交换机", "路由",
    ]),
    ("监控安防", [
        "camera", "hikvision", "dahua", "nvr", "海康", "大华", "摄像头",
    ]),
    ("数据库·中间件", [
        "mysql", "redis", "elasticsearch", "weblogic", "tomcat", "kafka", "minio",
        "nginx", "apache", "rabbitmq", "postgres", "oracle", "activemq",
    ]),
    ("医疗系统", [
        "his", "lis", "hospital", "医院", "医疗", "pacs",
    ]),
    ("教育系统", [
        "edu", "教务", "校园", "school", "教学", "考试",
    ]),
    ("开发协作", [
        "gitlab", "gitea", "jenkins", "git", "svn", "jira", "sonarqube", "禅道", "zentao",
    ]),
    ("即时通讯", [
        "im", "bigant", "通讯", "即时",
    ]),
    ("文件网盘", [
        "kod", "网盘", "lightpicture", "pan", "cloud", "filecloud", "seafile", "nextcloud",
    ]),
]

# 短关键词（<=4 字符）必须整 token 匹配，避免子串误命中
_SHORT_KW_THRESHOLD = 4


def _tokenize(text: str) -> list[str]:
    """按常见分隔符切词（保留连字符内部结构，但整词匹配用）。"""
    import re
    return [t for t in re.split(r"[^a-z0-9\u4e00-\u9fff]+", text.lower()) if t]


def classify_template(tags: str | None, name: str | None = "") -> str:
    """模板指纹/名称 → 通用系统类型。未命中返回「其他系统」。"""
    text = f"{tags or ''} {name or ''}".lower()
    tokens = _tokenize(text)
    token_set = set(tokens)
    for category, keywords in CATEGORY_RULES:
        if not keywords:
            continue
        for kw in keywords:
            if len(kw) <= _SHORT_KW_THRESHOLD:
                if kw in token_set:
                    return category
            elif kw in text:
                return category
    return "其他系统"


# ICP 备案号首字符 → 省份（31 个省级行政区）
ICP_PROVINCE_PREFIX: dict[str, str] = {
    "京": "北京", "津": "天津", "冀": "河北", "晋": "山西", "蒙": "内蒙古",
    "辽": "辽宁", "吉": "吉林", "黑": "黑龙江", "沪": "上海", "苏": "江苏",
    "浙": "浙江", "皖": "安徽", "闽": "福建", "赣": "江西", "鲁": "山东",
    "豫": "河南", "鄂": "湖北", "湘": "湖南", "粤": "广东", "桂": "广西",
    "琼": "海南", "渝": "重庆", "川": "四川", "黔": "贵州", "滇": "云南",
    "藏": "西藏", "陕": "陕西", "甘": "甘肃", "青": "青海", "宁": "宁夏",
    "新": "新疆",
}


def province_from_icp(icp_number: str | None) -> str | None:
    """从 ICP 备案号推导省份；无法识别返回 None。"""
    if not icp_number:
        return None
    first = icp_number.strip()[:1]
    return ICP_PROVINCE_PREFIX.get(first)
