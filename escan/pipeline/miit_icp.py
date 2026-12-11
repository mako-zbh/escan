"""MIIT ICP 备案查询 — 兼容门面（Wave4 收敛：实现迁至 icp/miit.py）。

实现已收敛至 escan/pipeline/icp/miit.py，本文件只为旧导入路径
`escan.pipeline.miit_icp` 保留兼容。导入末尾以 `sys.modules[__name__]`
将本模块体替换为 icp.miit —— 二者成为同一模块对象，测试经
`escan.pipeline.miit_icp.*` 打桩（monkeypatch query_icp_batch /
query_icp_single / _query_single_async 等）与实现内部命名空间保持一致，
打桩始终生效。
"""

import sys

from .icp import miit as _impl
from .icp.miit import (
    _get_beian as _get_beian,
)
from .icp.miit import (
    _miit_lock as _miit_lock,
)
from .icp.miit import (
    _parse_miit_results as _parse_miit_results,
)
from .icp.miit import (
    _query_single_async as _query_single_async,
)
from .icp.miit import (
    batch_query_icp as batch_query_icp,
)
from .icp.miit import (
    enrich_icp_with_api as enrich_icp_with_api,
)
from .icp.miit import (
    format_output as format_output,
)
from .icp.miit import (
    query_icp_batch as query_icp_batch,
)
from .icp.miit import (
    query_icp_single as query_icp_single,
)

# 模块体替换：escan.pipeline.miit_icp 与 escan.pipeline.icp.miit 同一模块
sys.modules[__name__] = _impl
