"""数据访问层 — 所有 CRUD 操作（按领域拆包，D-08）。

原单文件 dao.py 拆为领域子模块；本门面全量 re-export，
保持旧导入路径 `from escan.database.dao import <函数>` 不变。
冗余别名形式（`import x as x`）为刻意为之：防止 ruff F401 自动删除 re-export。
"""

from .asset_library import get_asset_library_detail as get_asset_library_detail
from .asset_library import get_asset_library_stats as get_asset_library_stats
from .asset_library import list_asset_host_ports as list_asset_host_ports
from .asset_library import list_asset_library as list_asset_library
from .asset_library import list_asset_library_hosts as list_asset_library_hosts
from .asset_library import mark_assets_icp_checked as mark_assets_icp_checked
from .asset_library import refresh_asset_library as refresh_asset_library
from .assets import get_assets_by_task as get_assets_by_task
from .assets import get_existing_asset_keys as get_existing_asset_keys
from .assets import insert_discovered_assets as insert_discovered_assets
from .cache import clean_expired_cache as clean_expired_cache
from .cache import get_cached_assets as get_cached_assets
from .cache import set_cached_assets as set_cached_assets
from .checkpoint import get_checkpoint_output_dir as get_checkpoint_output_dir
from .checkpoint import load_checkpoint_from_db as load_checkpoint_from_db
from .checkpoint import upsert_checkpoint as upsert_checkpoint
from .coverage import upsert_template_coverage as upsert_template_coverage
from .coverage import upsert_template_icp_stats as upsert_template_icp_stats
from .dedup import insert_dedup_entry as insert_dedup_entry
from .dedup import load_dedup_index as load_dedup_index
from .dedup import rebuild_dedup_index as rebuild_dedup_index
from .icp import insert_icp_enrich_results as insert_icp_enrich_results
from .icp import insert_icp_results as insert_icp_results
from .intel import count_intel_entries_by_status as count_intel_entries_by_status
from .logs import delete_scan_logs as delete_scan_logs
from .logs import delete_scan_task as delete_scan_task
from .logs import get_scan_logs as get_scan_logs
from .logs import get_scan_logs_since as get_scan_logs_since
from .logs import insert_scan_log as insert_scan_log
from .logs import prune_old_scan_logs as prune_old_scan_logs
from .logs import update_task_current_step as update_task_current_step
from .results import (
    _VULN_HOST_EXPR as _VULN_HOST_EXPR,
)
from .results import (
    _VULN_ICP_EXISTS_SQL as _VULN_ICP_EXISTS_SQL,
)
from .results import (
    _VULN_ICP_LATERAL as _VULN_ICP_LATERAL,
)
from .results import (
    _VULN_ICP_NOT_EXISTS_SQL as _VULN_ICP_NOT_EXISTS_SQL,
)
from .results import (
    _build_vuln_where as _build_vuln_where,
)
from .results import count_scan_results as count_scan_results
from .results import export_vulnerabilities as export_vulnerabilities
from .results import get_scan_results_by_task as get_scan_results_by_task
from .results import insert_host_results as insert_host_results
from .results import insert_scan_results as insert_scan_results
from .results import list_task_hosts as list_task_hosts
from .results import list_vulnerabilities as list_vulnerabilities
from .stats import get_db_stats as get_db_stats
from .stats import get_severity_distribution as get_severity_distribution
from .tasks import complete_scan_task as complete_scan_task
from .tasks import count_scan_tasks as count_scan_tasks
from .tasks import create_scan_task as create_scan_task
from .tasks import get_scan_task_detail as get_scan_task_detail
from .tasks import get_scan_task_resume_info as get_scan_task_resume_info
from .tasks import get_scan_task_state as get_scan_task_state
from .tasks import get_scan_task_status as get_scan_task_status
from .tasks import list_scan_tasks as list_scan_tasks
from .tasks import mark_scan_task_running as mark_scan_task_running
from .tasks import mark_scan_task_stopped as mark_scan_task_stopped
from .tasks import prune_old_scan_data as prune_old_scan_data
from .tasks import reap_stale_tasks as reap_stale_tasks
from .tasks import update_scan_task_output_dir as update_scan_task_output_dir
from .templates import get_poc_template as get_poc_template
from .templates import get_poc_template_files as get_poc_template_files
from .templates import get_template_detail as get_template_detail
from .templates import list_template_categories as list_template_categories
from .templates import list_template_domains as list_template_domains
from .templates import list_template_icp as list_template_icp
from .templates import list_template_urls as list_template_urls
from .templates import list_template_vulns as list_template_vulns
from .templates import list_templates as list_templates
from .templates import upsert_poc_template as upsert_poc_template
