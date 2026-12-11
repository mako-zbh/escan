/**
 * TanStack Query 集中层：queryKeys、查询 hooks 与变更 hooks。
 *
 * 约定：
 * - services/api.ts 仍是唯一 fetch 层；本文件只做缓存/失效编排。
 * - 列表数据 staleTime 30s；变更类操作（mutation）成功后精准 invalidate。
 * - 实时数据（SSE 日志/进度）不进缓存：SSE hook 保持原样，
 *   仅在事件回调里触发 invalidate（如任务列表）。
 */

import {
  useMutation,
  useQuery,
  useQueryClient,
  keepPreviousData,
} from '@tanstack/react-query';
import * as api from '../services/api';
import type { ScanTriggerRequest } from '../types';

export const queryKeys = {
  health: ['health'] as const,
  stats: ['stats'] as const,
  severity: ['severity'] as const,
  templates: {
    all: ['templates'] as const,
    list: (params: Record<string, string | number>) => ['templates', params] as const,
    detail: (id: string) => ['templates', 'detail', id] as const,
  },
  tasks: ['tasks'] as const,
  scans: {
    status: (taskId: string) => ['scans', taskId] as const,
    logs: (taskId: string, since: number) => ['scans', taskId, 'logs', since] as const,
  },
  vulns: {
    list: (params: Record<string, string | number>) => ['vulnerabilities', params] as const,
  },
  assets: {
    list: (params: Record<string, string | number | boolean>) => ['assets', params] as const,
    stats: ['assets', 'stats'] as const,
    hostPorts: (host: string) => ['assets', 'host-ports', host] as const,
    detail: (host: string, port: number) => ['assets', 'detail', host, port] as const,
  },
  intel: {
    stats: ['intel', 'stats'] as const,
    entries: (params: { status?: string; source?: string; limit?: number; offset?: number }) =>
      ['intel', 'entries', params] as const,
    sync: (taskId: string) => ['intel', 'sync', taskId] as const,
  },
  proxy: ['proxy', 'status'] as const,
  settings: {
    meta: ['settings', 'meta'] as const,
    values: ['settings', 'values'] as const,
  },
} as const;

// ---- 查询 hooks ----

export const useStats = () =>
  useQuery({ queryKey: queryKeys.stats, queryFn: api.getStats });

export const useSeverity = () =>
  useQuery({ queryKey: queryKeys.severity, queryFn: api.getSeverity });

export const useTemplates = (params: Record<string, string | number>) =>
  useQuery({
    queryKey: queryKeys.templates.list(params),
    queryFn: () => api.getTemplates(params),
    placeholderData: keepPreviousData,
  });

export const useTemplateCategories = () =>
  useQuery({
    queryKey: queryKeys.templates.all,
    queryFn: () => api.getTemplateCategories(),
  });

export const useTemplateDetail = (id: string) =>
  useQuery({
    queryKey: queryKeys.templates.detail(id),
    queryFn: () => api.getTemplateDetail(id),
    enabled: !!id,
  });

/** 同步 nuclei-poc 目录模板到模板库（仅登记不扫描） */
export const useSyncTemplates = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.syncTemplates(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.templates.all });
    },
  });
};

export const useTasks = (limit = 20, offset = 0) =>
  useQuery({
    queryKey: queryKeys.tasks,
    queryFn: () => api.getTasks(limit, offset),
  });

/** 任务列表：有运行中任务时 5s 轮询（替代手写 pollRef）。 */
export const useTasksWithPolling = (limit = 20, offset = 0) =>
  useQuery({
    queryKey: queryKeys.tasks,
    queryFn: () => api.getTasks(limit, offset),
    refetchInterval: (query) => {
      const items = query.state.data?.items ?? [];
      return items.some((t) => t.status === 'running') ? 5000 : false;
    },
  });

export const useScanLogs = (taskId: string, since = 0) =>
  useQuery({
    queryKey: queryKeys.scans.logs(taskId, since),
    queryFn: () => api.getScanLogs(taskId, since, 200),
    enabled: !!taskId,
  });

export const useVulnerabilities = (params: Record<string, string | number>) =>
  useQuery({
    queryKey: queryKeys.vulns.list(params),
    queryFn: () => api.getVulnerabilities(params),
    placeholderData: keepPreviousData,
  });

export const useAssets = (params: Record<string, string | number | boolean>) =>
  useQuery({
    queryKey: queryKeys.assets.list(params),
    queryFn: () => api.getAssets(params),
    placeholderData: keepPreviousData,
  });

export const useAssetStats = () =>
  useQuery({ queryKey: queryKeys.assets.stats, queryFn: api.getAssetStats });

export const useAssetDetail = (host: string, port: number) =>
  useQuery({
    queryKey: queryKeys.assets.detail(host, port),
    queryFn: () => api.getAssetDetail(host, port),
    enabled: !!host && port > 0,
  });

export const useIntelStats = () =>
  useQuery({ queryKey: queryKeys.intel.stats, queryFn: api.getIntelStats });

export const useIntelEntries = (params: {
  status?: string; source?: string; limit?: number; offset?: number;
}) =>
  useQuery({
    queryKey: queryKeys.intel.entries(params),
    queryFn: () => api.getIntelEntries(params),
  });

/** 情报同步进度：任务存在时 2s 轮询（替代手写 setInterval）。 */
export const useIntelSyncStatus = (taskId: string | null) =>
  useQuery({
    queryKey: queryKeys.intel.sync(taskId ?? ''),
    queryFn: () => api.getIntelSyncStatus(taskId!),
    enabled: !!taskId,
    refetchInterval: 2000,
  });

export const useProxyStatus = () =>
  useQuery({ queryKey: queryKeys.proxy, queryFn: api.getProxyStatus });

export const useSettingsMeta = () =>
  useQuery({ queryKey: queryKeys.settings.meta, queryFn: api.getSettingsMeta });

export const useSettingsValues = () =>
  useQuery({ queryKey: queryKeys.settings.values, queryFn: api.getSettings });

// ---- 变更 hooks（成功后 invalidate 相关查询） ----

export const useStartScan = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: ScanTriggerRequest) => api.triggerScan(data),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useStopScan = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (taskId: string) => api.stopScan(taskId),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useResumeScan = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (taskId: string) => api.resumeScan(taskId),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useDeleteScan = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (taskId: string) => api.deleteScanTask(taskId),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useDeleteScanLogs = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (taskId: string) => api.deleteScanLogs(taskId),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useIcpEnrich = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: Parameters<typeof api.startIcpEnrich>[0]) => api.startIcpEnrich(data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: queryKeys.tasks });
      qc.invalidateQueries({ queryKey: queryKeys.assets.stats });
    },
  });
};

export const useIntelSync = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (data: Parameters<typeof api.startIntelSync>[0]) => api.startIntelSync(data),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.tasks }),
  });
};

export const useReviewIntelEntry = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, action }: { id: number; action: 'approve' | 'reject' }) =>
      api.reviewIntelEntry(id, action),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['intel'] });
      qc.invalidateQueries({ queryKey: queryKeys.templates.all });
    },
  });
};

export const useRefreshAssets = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.refreshAssets(),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['assets'] });
    },
  });
};

export const useSaveSettings = () => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (values: Record<string, string>) => api.saveSettings(values),
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.settings.values }),
  });
};

export const useProxyMutation = <T,>(fn: (arg: T) => Promise<unknown>) => {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => qc.invalidateQueries({ queryKey: queryKeys.proxy }),
  });
};
