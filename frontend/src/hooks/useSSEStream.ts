import { useState, useEffect, useRef, useCallback } from 'react';

/**
 * SSE 事件处理器接口。
 * - onEvent: 收到事件时调用（已 JSON.parse）
 * - onDone: 收到 event:done 时调用（流结束）
 * - onConnect: 连接成功
 * - onDisconnect: 连接断开（error 为 undefined 表示正常 done）
 */
export interface SSEHandlers {
  onEvent: (eventType: string, data: any) => void;
  onDone?: () => void;
  onConnect?: () => void;
  onDisconnect?: (error: string | null) => void;
}

/**
 * 通用 SSE 流连接 hook — 管理 fetch reader、断线重连（3s 固定退避）、cleanup。
 *
 * 被 useSSE（进度）和 useSSELogs（日志流）共用，消除两者 ~80 行重复的
 * 连接管理代码，并修复 retryTimer 未初始化的问题。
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
  handlersRef.current = handlers;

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

    const connect = async () => {
      cleanup();

      const controller = new AbortController();
      abortRef.current = controller;

      try {
        const res = await fetch(url, {
          signal: controller.signal,
          headers: { Accept: 'text/event-stream' },
        });

        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (!res.body) throw new Error('No response body');

        setConnected(true);
        handlersRef.current.onConnect?.();

        const reader = res.body.getReader();
        readerRef.current = reader;
        const decoder = new TextDecoder();
        let buffer = '';

        while (!cancelled) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() || '';

          let eventType = '';
          let eventData = '';

          for (const line of lines) {
            if (line.startsWith('event: ')) {
              eventType = line.slice(7).trim();
            } else if (line.startsWith('data: ')) {
              eventData = line.slice(6);
            } else if (line === '' && eventData) {
              try {
                const parsed = JSON.parse(eventData);
                if (eventType === 'done') {
                  setConnected(false);
                  handlersRef.current.onDone?.();
                  handlersRef.current.onDisconnect?.(null);
                  return;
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
        if (!cancelled) {
          const msg = err instanceof Error ? err.message : 'SSE error';
          setConnected(false);
          handlersRef.current.onDisconnect?.(msg);
          // 固定 3s 退避重连
          retryTimer = setTimeout(connect, 3000);
        }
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
