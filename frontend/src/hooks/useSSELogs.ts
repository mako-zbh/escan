import { useState, useCallback } from 'react';
import type { SSELogEvent } from '../types';
import { useSSEStream } from './useSSEStream';
import { sseUrl } from '../services/api';

/**
 * 订阅扫描日志 SSE 流（/api/scans/:id/logs/stream）。
 *
 * 连接管理由 useSSEStream 统一处理；本 hook 仅维护日志数组（保留最近 500 条）。
 */
export function useSSELogs(taskId: string | null) {
  const [logs, setLogs] = useState<SSELogEvent[]>([]);

  const url = taskId ? sseUrl(`/scans/${taskId}/logs/stream`) : null;

  const onEvent = useCallback((eventType: string, parsed: unknown) => {
    if (eventType === 'log') {
      // 保留最近 500 条，避免内存无限增长
      setLogs(prev => [...prev.slice(-499), parsed as SSELogEvent]);
    }
  }, []);

  const connected = useSSEStream(url, { onEvent });

  return { logs, connected };
}
