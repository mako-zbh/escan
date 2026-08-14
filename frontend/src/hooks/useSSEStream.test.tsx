/**
 * 首批 vitest 测试：SSE 流 hook（断线重连/清理）+ TanStack Query 查询 hook。
 *
 * 依赖已装的 @testing-library/react + jsdom；不再有"装了依赖零测试"的空白。
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { renderHook, act } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useSSEStream } from './useSSEStream';

// ---------- SSE 流 ----------

/** 构造一个可手动控制结束的 ReadableStream（发送完 chunks 后关闭 = 服务端静默断开） */
function makeStream(chunks: string[]) {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const enc = new TextEncoder();
      for (const chunk of chunks) {
        controller.enqueue(enc.encode(chunk));
      }
      controller.close(); // 未发送 done 事件即关闭 → hook 视为断连并退避重连
    },
  });
}

function streamResponse(body: ReadableStream<Uint8Array>, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    body,
  } as Response;
}

describe('useSSEStream', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('收到 event → onEvent；流静默关闭 → 指数退避重连', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(streamResponse(makeStream(['event: progress\ndata: {"step":1}\n\n'])))
      .mockResolvedValueOnce(streamResponse(makeStream(['event: progress\ndata: {"step":2}\n\n'])));

    vi.stubGlobal('fetch', fetchMock);
    const onEvent = vi.fn();
    const onConnect = vi.fn();
    const onDisconnect = vi.fn();

    renderHook(() =>
      useSSEStream('http://x/api/stream', { onEvent, onConnect, onDisconnect }),
    );

    await act(async () => {
      await vi.advanceTimersByTimeAsync(10);
    });
    expect(onEvent).toHaveBeenCalledWith('progress', { step: 1 });
    expect(onConnect).toHaveBeenCalledTimes(1); // 连接成功过（随后流关闭又断开）

    // 流静默关闭 → onDisconnect('stream closed')，退避 3s 后重连
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3000 + 10);
    });
    expect(onDisconnect).toHaveBeenCalledWith('stream closed');
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(onEvent).toHaveBeenCalledWith('progress', { step: 2 });
  });

  it('url 为 null 时不发起连接', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    renderHook(() => useSSEStream(null, { onEvent: () => {} }));
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('HTTP 401 → 不重连（handleUnauthorized 路径）', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 401, body: null } as Response);
    vi.stubGlobal('fetch', fetchMock);
    const onDisconnect = vi.fn();
    renderHook(() =>
      useSSEStream('http://x/api/stream', { onEvent: () => {}, onDisconnect }),
    );
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10);
    });
    // 401 直接返回，不进入退避重连（不会第二次 fetch）
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(onDisconnect).not.toHaveBeenCalled();
  });
});

// ---------- TanStack Query 查询 hook ----------

function wrapper({ children }: { children: React.ReactNode }) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

function Probe() {
  const { data, isLoading, error } = useProbeQuery();
  if (isLoading) return <p>loading</p>;
  if (error) return <p>error</p>;
  return <p>value: {String(data)}</p>;
}

import { useQuery } from '@tanstack/react-query';

const useProbeQuery = () =>
  useQuery({
    queryKey: ['probe'],
    queryFn: () => Promise.resolve(42),
  });

describe('TanStack Query integration', () => {
  it('查询 hook 渲染数据（loading → value）', async () => {
    render(<Probe />, { wrapper });
    expect(screen.getByText('loading')).toBeInTheDocument();
    await waitFor(() => expect(screen.getByText('value: 42')).toBeInTheDocument());
  });
});
