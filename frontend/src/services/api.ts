import type {
  StatsResponse,
  TemplateListResponse,
  TemplateDetail,
  Asset,
  HostEntry,
  ICPResult,
  VulnResult,
  VulnerabilityListResponse,
  TaskListResponse,
  ScanTask,
  ScanTriggerRequest,
  ScanTriggerResponse,
  ScanLog,
  ICPQueryResponse,
  AssetItem,
  AssetListResponse,
  AssetStatsResponse,
  AssetDetail,
} from '../types';

const API_BASE = '/api';

/** 读取 JWT token */
export function getToken(): string | null {
  try {
    return localStorage.getItem('escan_jwt');
  } catch {
    return null;
  }
}

/** 清除 token 并跳转登录页（401 拦截用，SSE hook 复用） */
export function handleUnauthorized() {
  localStorage.removeItem('escan_jwt');
  if (window.location.pathname !== '/login') {
    window.location.href = '/login';
  }
}

/** 构建请求头，注入 Authorization: Bearer <jwt> */
function buildHeaders(extra?: HeadersInit): HeadersInit {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const token = getToken();
  if (token) headers['Authorization'] = `Bearer ${token}`;
  if (extra) Object.assign(headers, extra as Record<string, string>);
  return headers;
}

async function fetchJSON<T>(path: string, init?: RequestInit): Promise<T> {
  // 先拆出调用方 headers，再与鉴权/JSON 头合并，避免整体覆盖 Authorization
  const { headers: extraHeaders, ...rest } = init ?? {};
  const res = await fetch(`${API_BASE}${path}`, {
    ...rest,
    headers: buildHeaders(extraHeaders),
  });
  if (res.status === 401) {
    handleUnauthorized();
    throw new Error('登录已过期，请重新登录');
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || err.error || `HTTP ${res.status}`);
  }
  return res.json();
}

/** 获取 SSE 流 URL（附加 token query 参数，EventSource 不支持 header） */
export function sseUrl(path: string): string {
  const token = getToken();
  const sep = path.includes('?') ? '&' : '?';
  return `${API_BASE}${path}${token ? `${sep}token=${encodeURIComponent(token)}` : ''}`;
}

// Auth
export const login = (username: string, password: string) =>
  fetchJSON<{ token: string; expires_at: string; username: string }>('/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  });

export const checkAuth = () =>
  fetchJSON<{ valid: boolean; auth_enabled?: boolean; username?: string }>('/auth/check');

// System
export const getHealth = () => fetchJSON<{ status: string }>('/health');
export const getStats = () => fetchJSON<StatsResponse>('/stats');
export const getSeverity = () => fetchJSON<Record<string, number>>('/severity');

// Templates
export const getTemplates = (
  params: Record<string, string | number> = {}
) => {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v) qs.set(k, String(v)); });
  return fetchJSON<TemplateListResponse>(`/templates?${qs}`);
};

/** 系统类型分布（分类筛选下拉数据源；值由模板 tags/名称自动分类而来） */
export const getTemplateCategories = () =>
  fetchJSON<{ category: string; count: number }[]>('/templates/categories');

export const getTemplateDetail = (id: string) =>
  fetchJSON<TemplateDetail>(`/templates/${id}`);

/** 把 nuclei-poc 目录模板登记进 DB（仅登记不扫描）；返回 {total, added, updated, skipped, poc_dir} */
export const syncTemplates = () =>
  fetchJSON<{ total: number; added: number; updated: number; skipped: number; poc_dir: string }>(
    '/templates/sync',
    { method: 'POST' },
  );

export const getTemplateUrls = (id: string, taskId?: string) =>
  fetchJSON<Asset[]>(`/templates/${id}/urls${taskId ? `?task_id=${taskId}` : ''}`);

export const getTemplateDomains = (id: string, taskId?: string) =>
  fetchJSON<HostEntry[]>(`/templates/${id}/domains${taskId ? `?task_id=${taskId}` : ''}`);

export const getTemplateICP = (id: string, taskId?: string) =>
  fetchJSON<ICPResult[]>(`/templates/${id}/icp${taskId ? `?task_id=${taskId}` : ''}`);

export const getTemplateVulns = (id: string, taskId?: string) =>
  fetchJSON<VulnResult[]>(`/templates/${id}/vulns${taskId ? `?task_id=${taskId}` : ''}`);

// Tasks
export const getTasks = (limit = 20, offset = 0) =>
  fetchJSON<TaskListResponse>(`/tasks?limit=${limit}&offset=${offset}`);

// Scans
export const triggerScan = (data: ScanTriggerRequest) =>
  fetchJSON<ScanTriggerResponse>('/scans', {
    method: 'POST',
    body: JSON.stringify(data),
  });

export const getScanStatus = (taskId: string) =>
  fetchJSON<ScanTask>(`/scans/${taskId}`);

export const getScanLogs = (taskId: string, since = 0, limit = 200) =>
  fetchJSON<ScanLog[]>(`/scans/${taskId}/logs?since=${since}&limit=${limit}`);

export const stopScan = (taskId: string) =>
  fetchJSON<{ task_id: string; status: string }>(`/scans/${taskId}/stop`, {
    method: 'POST',
  });

export const resumeScan = (taskId: string) =>
  fetchJSON<{ task_id: string; status: string }>(`/scans/${taskId}/resume`, {
    method: 'POST',
  });

export const deleteScanLogs = (taskId: string) =>
  fetchJSON<{ task_id: string; deleted: number }>(`/scans/${taskId}/logs`, {
    method: 'DELETE',
  });

export const deleteScanTask = (taskId: string) =>
  fetchJSON<{ task_id: string; deleted: Record<string, number> }>(`/scans/${taskId}`, {
    method: 'DELETE',
  });

// ICP
export const queryICP = (search: string) =>
  fetchJSON<ICPQueryResponse>('/icp/query', {
    method: 'POST',
    body: JSON.stringify({ search }),
  });

// Vulnerabilities
export const getVulnerabilities = (
  params: Record<string, string | number> = {}
) => {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => { if (v) qs.set(k, String(v)); });
  return fetchJSON<VulnerabilityListResponse>(`/vulnerabilities?${qs}`);
};

/** 导出漏洞 CSV：fetch + Blob 下载（携带 Authorization 头，支持认证模式） */
export async function downloadVulnerabilitiesExport(
  params: Record<string, string> = {}
): Promise<void> {
  const qs = new URLSearchParams(params);
  const res = await fetch(`${API_BASE}/vulnerabilities/export?${qs}`, {
    headers: buildHeaders(),
  });
  if (res.status === 401) {
    handleUnauthorized();
    throw new Error('登录已过期，请重新登录');
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || err.error || `HTTP ${res.status}`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vulnerabilities.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

// Proxy Pool
export const getProxyStatus = () =>
  fetchJSON<import('../types').ProxyStatusResponse>('/proxy/status');

export const testProxy = (url: string) =>
  fetchJSON<import('../types').ProxyTestResponse>('/proxy/test', {
    method: 'POST',
    body: JSON.stringify({ url }),
  });

export const addProxy = (url: string) =>
  fetchJSON<{ message: string; url: string; total: number }>('/proxy/add', {
    method: 'POST',
    body: JSON.stringify({ url }),
  });

export const removeProxy = (url: string) =>
  fetchJSON<{ message: string; url: string; total: number }>('/proxy/remove', {
    method: 'DELETE',
    body: JSON.stringify({ url }),
  });

export const updateProxyToggles = (toggles: Record<string, boolean | null>) =>
  fetchJSON<{ message: string; toggles: Record<string, string> }>('/proxy/toggle', {
    method: 'PUT',
    body: JSON.stringify(toggles),
  });

export const batchTestProxies = (urls: string[], markPool: boolean = false) =>
  fetchJSON<import('../types').ProxyBatchTestResponse>('/proxy/batch-test', {
    method: 'POST',
    body: JSON.stringify({ urls, mark_pool: markPool }),
  });

export const batchAddProxies = (urls: string[], testBeforeAdd: boolean = false) =>
  fetchJSON<import('../types').ProxyBatchAddResponse>('/proxy/batch-add', {
    method: 'POST',
    body: JSON.stringify({ urls, test_before_add: testBeforeAdd }),
  });

// Asset Library（资产库）
export const getAssets = (
  params: Record<string, string | number | boolean> = {}
) => {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== '' && v !== false) qs.set(k, String(v));
  });
  return fetchJSON<AssetListResponse>(`/assets?${qs}`);
};

export const getAssetStats = () => fetchJSON<AssetStatsResponse>('/assets/stats');

export const getAssetHostPorts = (host: string) =>
  fetchJSON<AssetItem[]>(`/assets/host-ports?host=${encodeURIComponent(host)}`);

export const getAssetDetail = (host: string, port: number) =>
  fetchJSON<AssetDetail>(`/assets/${encodeURIComponent(host)}/${port}`);

export const refreshAssets = () =>
  fetchJSON<{ rows: number; elapsed_ms: number }>('/assets/refresh', { method: 'POST' });

export const getAssetsExportUrl = (params: Record<string, string> = {}) => {
  const qs = new URLSearchParams(params);
  return `${API_BASE}/assets/export?${qs}`;
};

export const startIcpEnrich = (data: {
  only_missing: boolean;
  vuln_only: boolean;
  category: string;
  province: string;
  limit?: number;
}) =>
  fetchJSON<{ task_id: string; status: string }>('/icp/enrich', {
    method: 'POST',
    body: JSON.stringify(data),
  });

// Settings（设置页固定表单）
export const getSettingsMeta = () => fetchJSON<import('../types').SettingsMetaResponse>('/settings/meta');
export const getSettings = () => fetchJSON<import('../types').SettingsValuesResponse>('/settings');
export const saveSettings = (values: Record<string, string>) =>
  fetchJSON<{ message: string; updated: number }>('/settings', {
    method: 'PUT',
    body: JSON.stringify({ values }),
  });

// Intel（漏洞情报统一接入）
export const getIntelStats = () => fetchJSON<import('../types').IntelStatsResponse>('/intel/stats');
export const getIntelEntries = (params: {
  status?: string; source?: string; limit?: number; offset?: number;
}) => {
  const qs = new URLSearchParams();
  if (params.status) qs.set('status', params.status);
  if (params.source) qs.set('source', params.source);
  qs.set('limit', String(params.limit ?? 50));
  qs.set('offset', String(params.offset ?? 0));
  return fetchJSON<import('../types').IntelEntryListResponse>(`/intel/entries?${qs}`);
};
export const startIntelSync = (data: {
  source: string; limit?: number; dry_run: boolean;
  backfill_ai: boolean; auto_approve: boolean;
}) =>
  fetchJSON<{ task_id: string; status: string }>('/intel/sync', {
    method: 'POST', body: JSON.stringify(data),
  });
export const getIntelSyncStatus = (taskId: string) =>
  fetchJSON<import('../types').IntelSyncStatusResponse>(`/intel/sync/${taskId}`);
export const reviewIntelEntry = (id: number, action: 'approve' | 'reject') =>
  fetchJSON<{ ok: boolean; status: string; message: string }>(`/intel/entries/${id}/review`, {
    method: 'POST', body: JSON.stringify({ action }),
  });
