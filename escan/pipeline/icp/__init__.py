"""ICP 子系统包 — 多源聚合查询（sources）+ MIIT 官方 API（miit）+ 熔断器（ratelimit）。

兼容门面：原 escan/pipeline/icp.py 的全部模块级名称自本包 re-export，
旧导入路径 `from escan.pipeline.icp import ...` 保持可用，调用方零改动。
（冗余别名形式 `x as x` 显式声明公共 API，防 lint 误删。）

MIIT 官方 API 实现见子模块 miit（旧导入路径 escan.pipeline.miit_icp
为其兼容门面）；vendored icp_query 的 sys.path 注入收拢于 miit 模块一处。
"""

from .sources import (
    AIZHAN_URL as AIZHAN_URL,
)
from .sources import (
    ICP_API_URL as ICP_API_URL,
)
from .sources import (
    IP138_URL as IP138_URL,
)
from .sources import (
    MAX_RETRIES as MAX_RETRIES,
)
from .sources import (
    RETRY_BACKOFF as RETRY_BACKOFF,
)
from .sources import (
    _build_icp_api_headers as _build_icp_api_headers,
)
from .sources import (
    _build_session as _build_session,
)
from .sources import (
    _query_aizhan as _query_aizhan,
)
from .sources import (
    batch_query_icp as batch_query_icp,
)
from .sources import (
    batch_query_icp_api as batch_query_icp_api,
)
from .sources import (
    enrich_icp_with_api as enrich_icp_with_api,
)
from .sources import (
    format_output as format_output,
)
from .sources import (
    parse_aizhan_html as parse_aizhan_html,
)
from .sources import (
    parse_ip138_html as parse_ip138_html,
)
from .sources import (
    query_icp_api as query_icp_api,
)
from .sources import (
    query_ip as query_ip,
)
from .sources import (
    query_ip138 as query_ip138,
)
