export interface ScanTask {
  task_id: string;
  task_type: string;
  engine: string;
  status: 'running' | 'completed' | 'stopped' | 'failed';
  current_step: number;
  step1_assets: number;
  step2_vulns: number;
  step3_hosts: number;
  step4_icp: number;
  output_dir: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface StatsResponse {
  template_count: number;
  task_count: number;
  asset_count: number;
  vuln_count: number;
  host_count: number;
  icp_count: number;
  cache_count: number;
  active_cache_count: number;
  schema_version: number;
  severity_dist: Record<string, number>;
  recent_tasks: Record<string, unknown>[];
  /** 后台数据治理最近一次运行的失败步骤（空 = 全部正常） */
  maintenance_errors?: string[];
}

export interface TemplateCategoryCount {
  category: string;
  count: number;
}

export interface TemplateItem {
  template_id: string;
  name: string;
  severity: string | null;
  category: string | null;
  fofa_query: string | null;
  file_path: string | null;
  created_at: string | null;
  updated_at: string | null;
  asset_count: number;
  hit_count: number;
  domain_count: number;
  icp_count: number;
}

export interface TemplateListResponse {
  items: TemplateItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface TemplateDetail {
  template_id: string;
  name: string;
  severity: string | null;
  tags: string | null;
  fofa_query: string | null;
  file_path: string | null;
  api_truncated: boolean;
  created_at: string | null;
  updated_at: string | null;
  tasks: ScanTask[];
  icp_summary: {
    ips_queried: number;
    ips_with_data: number;
    domains_found: number;
    domains_with_icp: number;
    icp_api_supplement: number;
  };
}

export interface Asset {
  asset_id: string;
  task_id: string;
  url: string;
  host: string | null;
  port: number | null;
  scheme: string | null;
  title: string | null;
  engine: string | null;
  discovered_at: string | null;
  icp_number: string | null;
  icp_company: string | null;
  icp_domain: string | null;
}

export interface HostEntry {
  host_result_id: string;
  task_id: string;
  template_name: string;
  host: string;
  is_ip: boolean;
  extracted_at: string | null;
}

export interface ICPResult {
  icp_result_id: string;
  task_id: string;
  ip_address: string | null;
  domain: string | null;
  icp_number: string | null;
  source: string | null;
  company: string | null;
  queried_at: string | null;
  asset_id: string | null;
}

export interface VulnResult {
  result_id: string;
  task_id: string;
  protocol: string | null;
  severity: string | null;
  matched_url: string;
  raw_line: string | null;
  scanned_at: string | null;
}

export interface VulnerabilityItem {
  vuln_name: string | null;
  severity: string | null;
  asset: string | null;
  scanned_at: string | null;
  icp_domain: string | null;
  icp_number: string | null;
  icp_company: string | null;
  /** 分组去重后该行折叠的原始命中数（主域 × 漏洞 × 备案号 去重口径） */
  hit_count: number;
}

export interface VulnerabilityListResponse {
  items: VulnerabilityItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface ScanLog {
  id: number;
  task_id: string;
  step: number | null;
  level: string;
  message: string;
  created_at: string | null;
}

export interface TaskListResponse {
  items: ScanTask[];
  total: number;
}

export interface ScanTriggerRequest {
  type: 'categorized' | 'categorized-incremental';
  engine: 'fofa' | 'hunter';
  poc?: string;
  region?: string;
  size?: number;
  /** 勾选的模板 ID；非空时仅扫描这些模板（精确选择） */
  template_ids?: string[];
}

export interface ScanTriggerResponse {
  task_id: string;
  status: string;
}

export interface ICPQueryRequest {
  search: string;
}

export interface ICPQueryResponse {
  items: Record<string, unknown>[];
  total: number;
  search: string;
}

// Proxy Pool
export interface ProxyStatusItem {
  url: string;
  failures: number;
  in_cooldown: boolean;
  cooldown_remaining: number;
}

export interface ProxyStatusResponse {
  total: number;
  available: number;
  in_cooldown: number;
  strategy: string;
  cooldown_seconds: number;
  max_failures: number;
  proxies: ProxyStatusItem[];
  toggles: {
    fofa: boolean;
    hunter: boolean;
    nuclei: boolean;
    icp: boolean;
    deepseek: boolean;
  };
  file_path: string;
  pool_loaded: boolean;
}

export interface ProxyTestRequest {
  url: string;
}

export interface ProxyTestResponse {
  url: string;
  success: boolean;
  latency_ms: number;
  error: string | null;
}

export interface ProxyAddRequest {
  url: string;
}

export interface ProxyRemoveRequest {
  url: string;
}

export interface ProxyBatchTestResult {
  url: string;
  success: boolean;
  latency_ms: number;
  error: string | null;
}

export interface ProxyBatchTestResponse {
  results: ProxyBatchTestResult[];
  total: number;
  success_count: number;
  fail_count: number;
}

export interface ProxyBatchAddResponse {
  message: string;
  total_requested: number;
  added: number;
  skipped: number;
  failed: number;
  failed_details: ProxyBatchTestResult[] | null;
}

export interface SSEProgressEvent {
  step: number | null;
  message: string;
  current: number | null;
  total: number | null;
}

export interface SSELogEvent {
  id: number | null;
  step: number | null;
  level: string;
  message: string;
  created_at: string | null;
}

// 资产库
export interface AssetItem {
  host: string;
  port: number;
  scheme: string;
  title: string | null;
  fingerprints: string[];
  category: string | null;
  engines: string[];
  icp_number: string | null;
  icp_company: string | null;
  icp_province: string | null;
  icp_nature: string | null;
  icp_checked_at: string | null;
  template_count: number;
  url_count: number;
  task_count: number;
  vuln_count: number;
  severity_max: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  // 实体×指纹合并行（列表接口才有；host/port/scheme 为代表成员）
  entity_type?: 'ip' | 'domain';
  entity?: string;
  components?: string[] | null;
  member_count?: number;
  member_hosts?: string[];
  member_ports?: number[];
}

export interface AssetListResponse {
  items: AssetItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface AssetBucket {
  [key: string]: unknown;
  count: number;
}

export interface AssetStatsResponse {
  total: number;
  logical_total?: number; // 逻辑资产数（实体×指纹合并口径，列表 total 同源）
  with_icp: number;
  with_vuln: number;
  checked_no_icp: number;
  category_count: number;
  province_count: number;
  by_category: Array<{ category: string; count: number; with_icp: number }>;
  top_provinces: Array<{ province: string; count: number }>;
  top_fingerprints: Array<{ fingerprint: string; count: number }>;
  top_companies: Array<{ company: string; count: number }>;
  severity_dist: Record<string, number>;
  engine_dist: Record<string, number>;
}

export interface AssetDetail {
  host: string;
  port: number;
  scheme: string;
  title: string | null;
  fingerprints: string[];
  category: string | null;
  engines: string[];
  icp_number: string | null;
  icp_company: string | null;
  icp_province: string | null;
  icp_nature: string | null;
  template_count: number;
  url_count: number;
  task_count: number;
  vuln_count: number;
  severity_max: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  urls: Array<{ url: string; title: string | null; template_id: string; engine: string | null; discovered_at: string | null }>;
  fingerprint_rows: Array<{ fingerprint: string; category: string | null; count: number }>;
  icp_rows: Array<{ ip: string | null; domain: string | null; icp_number: string | null; source: string | null; province: string | null; company: string | null; nature: string | null }>;
  icp_checked_at: string | null;
  vulns: Array<{ url: string; severity: string | null; template_name: string | null; scanned_at: string | null }>;
  tasks: Array<{ task_id: string; task_type: string; status: string; started_at: string | null; completed_at: string | null }>;
}

// 设置页
export interface SettingsFieldMeta {
  key: string;
  label: string;
  type: 'text' | 'password' | 'select' | 'switch' | 'number';
  default: string;
  group: string;
  options?: Array<[string, string]>;
  readonly?: boolean;
  description?: string;
}

export interface SettingsMetaResponse {
  groups: string[];
  fields: SettingsFieldMeta[];
}

export interface SettingsValuesResponse {
  values: Record<string, string>;
}

// 情报源（漏洞情报统一接入）
export interface IntelEntry {
  id: number;
  source: string;
  source_id: string;
  status: 'pending' | 'imported' | 'duplicate' | 'invalid' | 'rejected';
  title: string;
  cve: string;
  fingerprint: string;
  fofa_query: string;
  category: string;
  severity: string;
  template_id: string;
  error: string;
  created_at: string;
  imported_at: string;
}

export interface IntelStatsResponse {
  counts: Record<string, number>;
  total: number;
}

export interface IntelEntryListResponse {
  items: IntelEntry[];
  total: number;
}

export interface IntelSyncStatusResponse {
  task_id: string;
  status: string;
  error: string;
  logs: ScanLog[];
}
