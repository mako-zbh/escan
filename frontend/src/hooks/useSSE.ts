import { useState, useCallback } from 'react';
import type { SSEProgressEvent } from '../types';
import { useSSEStream } from './useSSEStream';
import { sseUrl } from '../services/api';

/**
 * 订阅扫描进度 SSE 流（/api/scans/:id/stream）。
 *
 * 连接管理由 useSSEStream 统一处理；本 hook 仅维护 progress 数据 + error 状态。
 */
export function useSSE(taskId: string | null) {
  const [data, setData] = useState<SSEProgressEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const url = taskId ? sseUrl(`/scans/${taskId}/stream`) : null;

  // handlers 用 useCallback 稳定引用（useSSEStream 内部存 ref，但仍传稳定值更安全）
  const onEvent = useCallback((eventType: string, parsed: unknown) => {
    if (eventType === 'progress') {
      setData(parsed as SSEProgressEvent);
    }
  }, []);

  const onConnect = useCallback(() => {
    setError(null);
  }, []);

  const onDisconnect = useCallback((err: string | null) => {
    setError(err);
  }, []);

  const connected = useSSEStream(url, { onEvent, onConnect, onDisconnect });

  return { data, connected, error };
}
