import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import {
  testProxy, addProxy, removeProxy, updateProxyToggles,
  batchTestProxies, batchAddProxies,
} from '../services/api';
import { useProxyStatus } from '../hooks/queries';
import { useToast } from '../components/toastContext';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card, CardHeader, CardTitle, CardDescription, CardContent,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Separator } from '@/components/ui/separator';
import { Skeleton } from '@/components/ui/skeleton';
import { Switch } from '@/components/ui/switch';
import {
  Table, TableHeader, TableBody, TableHead, TableRow, TableCell,
} from '@/components/ui/table';
import { Textarea } from '@/components/ui/textarea';
import { Tooltip, TooltipTrigger, TooltipContent } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import {
  Globe, LoaderCircle, Clock, Trash2, Plus, FlaskConical, Activity,
  CheckCircle2, XCircle, Loader2, Save, ListChecks,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import type { ProxyBatchTestResult } from '../types';

type ToggleKey = 'fofa' | 'hunter' | 'nuclei' | 'icp' | 'deepseek';
type ToggleState = Record<ToggleKey, boolean>;

const TOGGLE_DEFAULTS: ToggleState = {
  fofa: false, hunter: false, nuclei: false, icp: false, deepseek: false,
};

const TOGGLE_ITEMS: { key: ToggleKey; label: string; desc: string }[] = [
  { key: 'fofa', label: 'FOFA 资产查询', desc: 'FOFA API / 代理接口' },
  { key: 'hunter', label: 'Hunter 资产查询', desc: '奇安信鹰图 API / 代理接口' },
  { key: 'nuclei', label: 'Nuclei 漏洞扫描', desc: 'nuclei -p 标志' },
  { key: 'icp', label: 'ICP IP 反查', desc: '爱站 aizhan / ip138' },
  { key: 'deepseek', label: 'DeepSeek AI', desc: 'POC 模板生成 API' },
];

export default function Proxy() {
  const { showToast } = useToast();
  // 状态走 TanStack Query（变更后自动失效刷新）；开关保留本地编辑态
  const { data: status, isLoading, refetch: refetchStatus } = useProxyStatus();
  const qc = useQueryClient();
  const [addUrl, setAddUrl] = useState('');
  const [testing, setTesting] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<Record<string, { ok: boolean; ms: number; error?: string }>>({});
  // Batch state
  const [batchInput, setBatchInput] = useState('');
  const [testBeforeAdd, setTestBeforeAdd] = useState(false);
  const [batchTesting, setBatchTesting] = useState(false);
  const [batchAdding, setBatchAdding] = useState(false);
  // 健康检查：url → 测试结果；随池状态联动（成功清零/失败冷却）
  const [healthChecking, setHealthChecking] = useState(false);
  const [healthResults, setHealthResults] = useState<Record<string, ProxyBatchTestResult>>({});
  const [batchResults, setBatchResults] = useState<ProxyBatchTestResult[] | null>(null);
  const [toggles, setToggles] = useState<ToggleState | null>(null);
  const togglesBase = toggles ?? status?.toggles ?? TOGGLE_DEFAULTS;
  const [saving, setSaving] = useState(false);

  const invalidateProxy = () =>
    qc.invalidateQueries({ queryKey: ['proxy', 'status'] });

  const handleAdd = async () => {
    const url = addUrl.trim();
    if (!url) return;
    try {
      await addProxy(url);
      showToast('代理已添加', 'success');
      setAddUrl('');
      invalidateProxy();
    } catch (e) {
      showToast(`添加失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
  };

  const handleRemove = async (url: string) => {
    try {
      await removeProxy(url);
      showToast('代理已删除', 'success');
      invalidateProxy();
    } catch (e) {
      showToast(`删除失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
  };

  const handleTest = async (url: string) => {
    setTesting(url);
    try {
      const r = await testProxy(url);
      setTestResult(prev => ({ ...prev, [url]: { ok: r.success, ms: r.latency_ms, error: r.error ?? undefined } }));
    } catch {
      setTestResult(prev => ({ ...prev, [url]: { ok: false, ms: 0, error: '请求失败' } }));
    }
    setTesting(null);
  };

  const handleTestInput = async () => {
    const url = addUrl.trim();
    if (!url) return;
    await handleTest(url);
  };

  const handleToggleSave = async () => {
    setSaving(true);
    try {
      const body: Record<string, boolean | null> = {};
      for (const [k, v] of Object.entries(togglesBase)) {
        body[k] = v;
      }
      await updateProxyToggles(body);
      showToast('开关已保存', 'success');
      invalidateProxy();
    } catch (e) {
      showToast(`保存失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
    setSaving(false);
  };

  // --- Batch handlers ---
  const batchUrls = batchInput.split('\n').map(l => l.trim()).filter(Boolean);
  const handleHealthCheck = async () => {
    if (proxies.length === 0 || healthChecking) return;
    setHealthChecking(true);
    setHealthResults({});
    try {
      const merged: Record<string, ProxyBatchTestResult> = {};
      // batch-test 上限 200/次，超出分块顺序测试
      const CHUNK = 200;
      let ok = 0;
      for (let i = 0; i < proxies.length; i += CHUNK) {
        const urls = proxies.slice(i, i + CHUNK).map(p => p.url);
        const res = await batchTestProxies(urls, true);
        res.results.forEach(r => { merged[r.url] = r; if (r.success) ok += 1; });
      }
      setHealthResults(merged);
      showToast(
        `健康检查完成: ${ok}/${proxies.length} 可用` +
        (ok < proxies.length ? `，失败项已计入池冷却计数` : ''),
        ok === proxies.length ? 'success' : 'info',
      );
      await refetchStatus();   // 池计数已回写，刷新状态表
    } catch (e) {
      showToast(`健康检查失败: ${e instanceof Error ? e.message : e}`, 'error');
    } finally {
      setHealthChecking(false);
    }
  };


  const handleBatchTest = async () => {
    if (batchUrls.length === 0) return;
    setBatchTesting(true);
    setBatchResults(null);
    try {
      const r = await batchTestProxies(batchUrls);
      setBatchResults(r.results);
      showToast(
        `验证完成: ${r.success_count}/${r.total} 可用`,
        r.success_count > 0 ? 'success' : 'error',
      );
    } catch (e) {
      showToast(`批量验证失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
    setBatchTesting(false);
  };

  const handleBatchAdd = async () => {
    if (batchUrls.length === 0) return;
    setBatchAdding(true);
    try {
      const r = await batchAddProxies(batchUrls, testBeforeAdd);
      showToast(r.message, r.added > 0 ? 'success' : 'info');
      setBatchInput('');
      setBatchResults(null);
      invalidateProxy();
    } catch (e) {
      showToast(`批量添加失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
    setBatchAdding(false);
  };

  if (isLoading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-40 w-full" />
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-56 w-full" />
        <Skeleton className="h-64 w-full" />
        <Skeleton className="h-56 w-full" />
      </div>
    );
  }

  const proxies = status?.proxies ?? [];
  const available = status?.available ?? 0;
  const trimmedAddUrl = addUrl.trim();
  const singleTest = trimmedAddUrl ? testResult[trimmedAddUrl] : undefined;

  const stats: { icon: LucideIcon; label: string; value: number; tone: string }[] = [
    { icon: Globe, label: '总数', value: status?.total ?? 0, tone: 'text-foreground' },
    { icon: LoaderCircle, label: '可用', value: available, tone: 'text-emerald-400' },
    { icon: Clock, label: '冷却中', value: status?.in_cooldown ?? 0, tone: 'text-amber-400' },
  ];

  return (
    <div className="space-y-4">
      <h1 className="text-xl font-semibold">代理池管理</h1>

      {/* ① 池状态概览 */}
      <Card>
        <CardHeader>
          <CardTitle>池状态概览</CardTitle>
          <CardDescription>当前代理池的运行状态与冷却策略</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-3 gap-3">
            {stats.map(({ icon: Icon, label, value, tone }) => (
              <div key={label} className="rounded-lg border border-border/60 bg-muted/40 p-3">
                <div className="flex items-center gap-1.5 text-muted-foreground">
                  <Icon className="size-4" />
                  <span className="text-xs">{label}</span>
                </div>
                <div className={cn('mt-2 text-2xl font-semibold', tone)}>{value}</div>
              </div>
            ))}
          </div>
          <Separator />
          <div className="flex flex-wrap gap-x-6 gap-y-2 text-sm">
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">策略</span>
              <span className="font-medium">{status?.strategy ?? '-'}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">冷却时长</span>
              <span className="font-medium">{status?.cooldown_seconds ?? 0}s</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">最大失败次数</span>
              <span className="font-medium">{status?.max_failures ?? 0}</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-muted-foreground">池状态</span>
              <span className={cn('font-medium', status?.pool_loaded ? 'text-emerald-400' : 'text-muted-foreground')}>
                {status?.pool_loaded ? '运行中' : '未加载'}
              </span>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* ② 单个代理 */}
      <Card>
        <CardHeader>
          <CardTitle>添加代理</CardTitle>
          <CardDescription>输入单个代理 URL，可直接添加或先测试连通性</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex gap-2">
            <Input
              placeholder="http://host:port 或 socks5://host:port"
              value={addUrl}
              onChange={e => setAddUrl(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter') handleAdd(); }}
              className="flex-1"
            />
            <Button onClick={handleAdd} disabled={!trimmedAddUrl}>
              <Plus className="size-4" />
              添加
            </Button>
            <Button variant="outline" onClick={handleTestInput} disabled={!trimmedAddUrl || testing !== null}>
              {testing !== null ? <Loader2 className="size-4 animate-spin" /> : <FlaskConical className="size-4" />}
              测试
            </Button>
          </div>
          {testing === trimmedAddUrl ? (
            <div className="flex items-center gap-2 text-sm text-muted-foreground">
              <Loader2 className="size-4 animate-spin" />
              测试中...
            </div>
          ) : singleTest ? (
            singleTest.ok ? (
              <div className="flex items-center gap-2 text-sm text-emerald-400">
                <CheckCircle2 className="size-4" />
                可用 · {singleTest.ms}ms
              </div>
            ) : (
              <div className="flex items-start gap-2 text-sm text-red-400">
                <XCircle className="mt-0.5 size-4 shrink-0" />
                <span>失败{singleTest.error ? `：${singleTest.error}` : ''}</span>
              </div>
            )
          ) : null}
        </CardContent>
      </Card>

      {/* ③ 批量添加 */}
      <Card>
        <CardHeader>
          <CardTitle>批量添加代理</CardTitle>
          <CardDescription>每行一个代理 URL，支持 http/https/socks5 协议</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <Textarea
            placeholder={`http://user:pass@host:port\nhttp://host:port\nsocks5://host:port`}
            value={batchInput}
            onChange={e => setBatchInput(e.target.value)}
            rows={6}
            className="min-h-28 font-mono text-xs"
          />
          <div className="flex flex-wrap items-center gap-4">
            <Label htmlFor="test-before-add" className="flex items-center gap-2 text-sm font-normal">
              <Checkbox
                id="test-before-add"
                checked={testBeforeAdd}
                onCheckedChange={(checked) => setTestBeforeAdd(checked === true)}
              />
              添加前先验证连通性
            </Label>
            <span className="text-xs text-muted-foreground">共 {batchUrls.length} 个 URL</span>
            <div className="ml-auto flex gap-2">
              <Button
                variant="outline"
                onClick={handleBatchTest}
                disabled={batchUrls.length === 0 || batchTesting}
              >
                {batchTesting ? <Loader2 className="size-4 animate-spin" /> : <ListChecks className="size-4" />}
                批量验证
              </Button>
              <Button
                onClick={handleBatchAdd}
                disabled={batchUrls.length === 0 || batchAdding}
              >
                {batchAdding ? <Loader2 className="size-4 animate-spin" /> : <Plus className="size-4" />}
                批量添加
              </Button>
            </div>
          </div>

          {batchResults && batchResults.length > 0 && (
            <div className="space-y-2">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>代理 URL</TableHead>
                    <TableHead className="w-20">耗时</TableHead>
                    <TableHead className="w-24">状态</TableHead>
                    <TableHead>错误信息</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {batchResults.map(r => (
                    <TableRow key={r.url}>
                      <TableCell className="max-w-[280px] truncate font-mono text-xs">{r.url}</TableCell>
                      <TableCell className="font-mono text-xs">
                        {r.success ? `${r.latency_ms}ms` : '-'}
                      </TableCell>
                      <TableCell>
                        {r.success ? (
                          <Badge className="bg-emerald-500/15 text-emerald-400">可用</Badge>
                        ) : (
                          <Badge className="bg-red-500/15 text-red-400">失败</Badge>
                        )}
                      </TableCell>
                      <TableCell className="max-w-[280px] truncate text-xs text-muted-foreground">
                        {r.error ?? '-'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <div className="text-xs text-muted-foreground">
                可用: {batchResults.filter(r => r.success).length} / 总计: {batchResults.length}
              </div>
            </div>
          )}
        </CardContent>
      </Card>

      {/* ④ 代理列表 */}
      <Card>
        <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <div>
            <CardTitle>代理列表</CardTitle>
            {proxies.length > 0 && (
              <CardDescription>文件: {status?.file_path ?? '-'}</CardDescription>
            )}
          </div>
          {proxies.length > 0 && (
            <Button
              variant="outline"
              size="sm"
              onClick={handleHealthCheck}
              disabled={healthChecking}
            >
              {healthChecking
                ? <Loader2 className="size-4 animate-spin" />
                : <Activity className="size-4" />}
              {healthChecking ? '检测中...' : `健康检查 (${proxies.length})`}
            </Button>
          )}
        </div>
      </CardHeader>
        <CardContent>
          {proxies.length === 0 ? (
            <p className="text-sm text-muted-foreground">暂无代理 — 请添加代理 URL 或编辑 proxies.txt</p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>代理 URL</TableHead>
                  <TableHead className="w-28">健康检查</TableHead>
                  <TableHead className="w-24">失败次数</TableHead>
                  <TableHead className="w-28">状态</TableHead>
                  <TableHead className="w-16 text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {proxies.map(p => {
                  const cool = p.in_cooldown;
                  return (
                    <TableRow key={p.url}>
                      <TableCell>
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="block max-w-[360px] cursor-default truncate font-mono text-xs">
                              {p.url}
                            </span>
                          </TooltipTrigger>
                          <TooltipContent>{p.url}</TooltipContent>
                        </Tooltip>
                      </TableCell>
                      <TableCell>
                        {(() => {
                          const h = healthResults[p.url];
                          if (!h) return <span className="text-xs text-muted-foreground">-</span>;
                          return h.success ? (
                            <Badge className="bg-emerald-500/15 text-emerald-400">
                              {h.latency_ms} ms
                            </Badge>
                          ) : (
                            <Badge className="bg-red-500/15 text-red-400">
                              失败
                            </Badge>
                          );
                        })()}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{p.failures}</TableCell>
                      <TableCell>
                        {cool ? (
                          <Badge className="bg-amber-500/15 text-amber-400">冷却中</Badge>
                        ) : (
                          <Badge className="bg-emerald-500/15 text-emerald-400">可用</Badge>
                        )}
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          variant="ghost"
                          size="icon"
                          className="text-muted-foreground hover:text-destructive"
                          onClick={() => handleRemove(p.url)}
                        >
                          <Trash2 className="size-4" />
                          <span className="sr-only">删除</span>
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* ⑤ 组件开关 */}
      <Card>
        <CardHeader>
          <CardTitle>组件开关</CardTitle>
          <CardDescription>启用后对应组件将通过代理池发起请求；ICP 政府查询始终直连。</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            {TOGGLE_ITEMS.map(item => (
              <div
                key={item.key}
                className="flex items-center justify-between gap-4 rounded-lg border border-border/60 px-3 py-2.5"
              >
                <div>
                  <div className="text-sm font-medium">{item.label}</div>
                  <div className="text-xs text-muted-foreground">{item.desc}</div>
                </div>
                <Switch
                  checked={togglesBase[item.key]}
                  onCheckedChange={(checked) => setToggles(prev => ({ ...(prev ?? TOGGLE_DEFAULTS), [item.key]: checked }))}
                />
              </div>
            ))}
          </div>
          <Button onClick={handleToggleSave} disabled={saving}>
            {saving ? <Loader2 className="size-4 animate-spin" /> : <Save className="size-4" />}
            保存开关
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
