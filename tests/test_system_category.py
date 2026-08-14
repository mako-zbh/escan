"""单元测试 — 系统类型分类与 ICP 省份推导"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from escan.utils.system_category import classify_template, province_from_icp


class TestClassifyTemplate:
    @pytest.mark.parametrize(
        "tags,name,expected",
        [
            ("seeyon-oa", "", "OA 办公"),
            ("jinhe-oa", "金和协同办公", "OA 办公"),
            ("lean-mes", "", "ERP·进销存"),
            ("kingdee-eas", "金蝶EAS", "ERP·进销存"),
            ("wordpress", "", "CMS·建站"),
            ("dlink", "", "网络设备"),
            ("hikvision-camera", "", "监控安防"),
            ("mysql", "", "数据库·中间件"),
            ("bigant-im", "即时通讯系统", "即时通讯"),
            ("lightpicture", "相册系统", "文件网盘"),
            ("gitlab", "", "开发协作"),
            ("shanghai-kent", "上海肯特仪表", "其他系统"),
            ("", "", "其他系统"),
            (None, None, "其他系统"),
        ],
    )
    def test_categories(self, tags, name, expected):
        assert classify_template(tags, name) == expected

    def test_short_keyword_requires_whole_token(self):
        """短关键词（oa/mes）不得子串误命中（如 'load'、'mesmerize'）。"""
        assert classify_template("load-balancer", "") == "其他系统"
        assert classify_template("mesmerize", "") == "其他系统"
        # 整 token 命中才生效
        assert classify_template("some-oa", "") == "OA 办公"

    def test_rule_order_first_match_wins(self):
        """oa 排在 mes 之前：同时含两者时归 OA。"""
        assert classify_template("oa-mes", "") == "OA 办公"


class TestProvinceFromIcp:
    @pytest.mark.parametrize(
        "icp,expected",
        [
            ("京ICP备2021000001号-1", "北京"),
            ("沪ICP备2021000002号-2", "上海"),
            ("辽ICP备2021007719号-1", "辽宁"),
            ("鲁ICP备15027566号-1", "山东"),
            ("粤ICP备2020000001号", "广东"),
        ],
    )
    def test_known_prefixes(self, icp, expected):
        assert province_from_icp(icp) == expected

    @pytest.mark.parametrize("icp", [None, "", "ICP备123号", "123456", "X京ICP"])
    def test_invalid_returns_none(self, icp):
        assert province_from_icp(icp) is None
