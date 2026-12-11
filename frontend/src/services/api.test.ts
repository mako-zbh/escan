import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getAssets, getSeverity, getTemplates, sseUrl } from './api';

// jsdom 下 window.location 赋 href 会触发真实导航，替换为可断言的桩
const mockLocation = { pathname: '/', href: '' };

function okResponse(body: unknown, status = 200): Response {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: `Status-${status}`,
    json: async () => body,
  } as unknown as Response;
}

beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(window, 'location', {
    value: mockLocation, writable: true, configurable: true,
  });
  mockLocation.href = '';
  vi.restoreAllMocks();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('fetchJSON 鉴权与错误处理', () => {
  it('有 token 注入 Authorization: Bearer 头', async () => {
    localStorage.setItem('escan_jwt', 'tok-1');
    const fetchMock = vi.fn().mockResolvedValue(okResponse({ items: [], total: 0 }));
    vi.stubGlobal('fetch', fetchMock);

    await getTemplates({});
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>).Authorization).toBe('Bearer tok-1');
  });

  it('无 token 不带 Authorization 头', async () => {
    const fetchMock = vi.fn().mockResolvedValue(okResponse({}));
    vi.stubGlobal('fetch', fetchMock);

    await getSeverity();
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect((init.headers as Record<string, string>).Authorization).toBeUndefined();
  });

  it('401 → 清 token、跳登录页、抛中文提示', async () => {
    localStorage.setItem('escan_jwt', 'expired');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(okResponse({}, 401)));

    await expect(getSeverity()).rejects.toThrow('登录已过期');
    expect(localStorage.getItem('escan_jwt')).toBeNull();
    expect(mockLocation.href).toBe('/login');
  });

  it('后端错误 detail 透出；非 JSON 错误回退 statusText', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: false, status: 429, statusText: 'Too Many Requests',
      json: async () => ({ detail: '限流中' }),
    } as unknown as Response));
    await expect(getSeverity()).rejects.toThrow('限流中');

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: false, status: 500, statusText: 'Boom',
      json: async () => { throw new Error('not json'); },
    } as unknown as Response));
    await expect(getSeverity()).rejects.toThrow('Boom');
  });
});

describe('sseUrl', () => {
  it('有 token 追加 query 参数；已有 ? 时用 & 连接并对 token 编码', () => {
    localStorage.setItem('escan_jwt', 'a b&c');
    expect(sseUrl('/scan/x/logs')).toBe('/api/scan/x/logs?token=a%20b%26c');
    expect(sseUrl('/scan/x/logs?since=1')).toBe('/api/scan/x/logs?since=1&token=a%20b%26c');
  });

  it('无 token 原样返回', () => {
    localStorage.clear();
    expect(sseUrl('/x')).toBe('/api/x');
  });
});

describe('查询参数过滤', () => {
  it('getTemplates 空值参数不进 query string', async () => {
    const fetchMock = vi.fn().mockResolvedValue(okResponse({ items: [], total: 0 }));
    vi.stubGlobal('fetch', fetchMock);

    await getTemplates({ limit: 10, search: '', offset: 0 });
    const [url] = fetchMock.mock.calls[0] as [string];
    expect(url).toBe('/api/templates?limit=10');
  });

  it('getAssets 过滤空串与 false', async () => {
    const fetchMock = vi.fn().mockResolvedValue(okResponse({ items: [], total: 0 }));
    vi.stubGlobal('fetch', fetchMock);

    await getAssets({ has_vuln: true, search: '', icp: false });
    const [url] = fetchMock.mock.calls[0] as [string];
    expect(url).toBe('/api/assets?has_vuln=true');
  });
});
