import { useState, useEffect, useRef, useCallback } from 'react';
import { handleUnauthorized } from '../services/api';

/**
 * SSE 事件处理器接口。
 * - onEvent: 收到事件时调用（已 JSON.parse）
 * - onDone: 收到 event:done 时调用（流结束）
 * - onConnect: 连接成功
 * - onDisconnect: 连接断开（error 为 undefined 表示正常 done）
 */
export interface SSEHandlers {
  onEvent: (eventType: string, data: unknown) => void;
  onDone?: () => void;
  onConnect?: () => void;
  onDisconnect?: (error: string | null) => void;
}

const BASE_RETRY_MS = 3000;
const MAX_RETRY_MS = 30000;

/**
 * 通用 SSE 流连接 hook — 管理 fetch reader、断线重连（指数退避 3s→30s）、cleanup。
 *
 * - 服务端/网络在未发送 done 事件时关闭流 → 视为断连并重连
 *   （修复此前静默断开后 connected 恒为 true 的问题）
 * - HTTP 401 → 清理 token 跳转登录，不无限重连
 * - 收到 done → 正常结束，不重连
 *
 * 被 useSSE（进度）和 useSSELogs（日志流）共用。
 *
 * @param url SSE 端点 URL（taskId 为 null 时不连接）
 * @param handlers 事件处理器
 * @returns connected 连接状态
 */
export function useSSEStream(url: string | null, handlers: SSEHandlers): boolean {
  const [connected, setConnected] = useState(false);
  const readerRef = useRef<ReadableStreamDefaultReader<Uint8Array> | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  // 稳定引用：handlers 存 ref，避免每次渲染重建连接
  const handlersRef = useRef(handlers);

  // ref 只能在 effect 中更新（react-hooks 规则）
  useEffect(() => {
    handlersRef.current = handlers;
  });

  const cleanup = useCallback(() => {
    readerRef.current?.cancel().catch(() => {});
    abortRef.current?.abort();
    readerRef.current = null;
    abortRef.current = null;
  }, []);

  useEffect(() => {
    if (!url) return;

    let cancelled = false;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;
    let attempt = 0;

    const connect = async () => {
      cleanup();

      const controller = new AbortController();
      abortRef.current = controller;

      try {
        const res = await fetch(url, {
          signal: controller.signal,
          headers: { Accept: 'text/event-stream' },
        });

        if (res.status === 401) {
          // token 失效：清理并跳登录，不重连
          handleUnauthorized();
          return;
        }
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (!res.body) throw new Error('No response body');
        if (cancelled) return;

        attempt = 0; // 连接成功，重置退避
        setConnected(true);
        handlersRef.current.onConnect?.();

        const reader = res.body.getReader();
        readerRef.current = reader;
        const decoder = new TextDecoder();
        let buffer = '';
        let receivedDone = false;

        while (!cancelled && !receivedDone) {
          const { done, value } = await reader.read();
          if (done) {
            // 流在未收到 done 事件时被关闭 → 视为断连，走重连
            throw new Error('stream closed');
          }

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() || '';

          let eventType = '';
          let eventData = '';

          for (const line of lines) {
            if (line.startsWith('event:')) {
              eventType = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              // 兼容 data: 与 data: 带空格两种格式
              eventData = line.slice(5).replace(/^ /, '');
            } else if (line === '' && eventData) {
              try {
                const parsed: unknown = JSON.parse(eventData);
                if (eventType === 'done') {
                  receivedDone = true;
                  setConnected(false);
                  handlersRef.current.onDone?.();
                  handlersRef.current.onDisconnect?.(null);
                  break;
                }
                handlersRef.current.onEvent(eventType, parsed);
              } catch {
                // skip unparseable events
              }
              eventType = '';
              eventData = '';
            }
          }
        }
      } catch (err) {
        if (cancelled) return;
        const msg = err instanceof Error ? err.message : 'SSE error';
        setConnected(false);
        handlersRef.current.onDisconnect?.(msg);
        // 指数退避：3s → 6s → 12s → ... 上限 30s
        const delay = Math.min(BASE_RETRY_MS * 2 ** attempt, MAX_RETRY_MS);
        attempt += 1;
        retryTimer = setTimeout(connect, delay);
      }
    };

    connect();

    return () => {
      cancelled = true;
      cleanup();
      if (retryTimer !== undefined) clearTimeout(retryTimer);
    };
  }, [url, cleanup]);

  return connected;
}
