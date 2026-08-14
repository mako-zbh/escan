import { useCallback, useEffect, useRef, useState } from 'react';
import {
  getIntelStats, getIntelEntries, startIntelSync,
  getIntelSyncStatus, reviewIntelEntry,
} from '../services/api';
import type { IntelEntry, IntelSyncStatusResponse } from '../types';
import { useToast } from '../components/toastContext';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import {
  Card, CardHeader, CardTitle, CardDescription, CardContent,
} from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Input } from '@/components/ui/input';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import {
  Table, TableHeader, TableBody, TableHead, TableRow, TableCell,
} from '@/components/ui/table';
import { cn } from '@/lib/utils';
import {
  RefreshCw, Inbox, LoaderCircle, CheckCircle2, XCircle,
  DownloadCloud, FlaskConical,
} from 'lucide-react';

const STATUS_META: Record<string, { label: string; cls: string }> = {
  pending: { label: '待审', cls: 'bg-amber-500/15 text-amber-400 border-amber-500/30' },
  imported: { label: '已入库', cls: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30' },
  duplicate: { label: '重复', cls: 'bg-sky-500/15 text-sky-400 border-sky-500/30' },
  invalid: { label: '无效', cls: 'bg-red-500/15 text-red-400 border-red-500/30' },
  rejected: { label: '已丢弃', cls: 'bg-zinc-500/15 text-zinc-400 border-zinc-500/30' },
};

const DEFAULT_SOURCES = 'official,md-dir';

export default function Intel() {
  const { showToast } = useToast();
  const [stats, setStats] = useState<Record<string, number>>({});
  const [entries, setEntries] = useState<IntelEntry[]>([]);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState('pending');
  const [loading, setLoading] = useState(true);

  const [source, setSource] = useState(DEFAULT_SOURCES);
  const [limit, setLimit] = useState('');
  const [dryRun, setDryRun] = useState(false);
  const [backfillAi, setBackfillAi] = useState(false);
  const [autoApprove, setAutoApprove] = useState(false);
  const [syncing, setSyncing] = useState(false);

  const [syncTask, setSyncTask] = useState<IntelSyncStatusResponse | null>(null);
  const [acting, setActing] = useState<number | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  const loadStats = useCallback(async () => {
    try {
      const res = await getIntelStats();
      setStats(res.counts);
    } catch { /* 统计失败不阻塞列表 */ }
  }, []);

  const loadEntries = useCallback(async () => {
    setLoading(true);
    try {
      const res = await getIntelEntries({ status: statusFilter, limit: 100 });
      setEntries(res.items);
      setTotal(res.total);
    } catch (e) {
      showToast(`加载失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    } finally {
      setLoading(false);
    }
  }, [statusFilter, showToast]);

  useEffect(() => { void Promise.resolve().then(loadStats); }, [loadStats]);
  useEffect(() => { void Promise.resolve().then(loadEntries); }, [loadEntries]);

  useEffect(() => () => {
    if (pollRef.current) clearInterval(pollRef.current);
  }, []);

  const stopPolling = () => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  };

  const pollSync = useCallback((taskId: string) => {
    stopPolling();
    pollRef.current = setInterval(async () => {
      try {
        const res = await getIntelSyncStatus(taskId);
        setSyncTask(res);
        if (res.status === 'completed' || res.status === 'failed' || res.status === 'stopped') {
          stopPolling();
          setSyncing(false);
          loadStats();
          loadEntries();
          showToast(
            res.status === 'completed' ? '情报同步完成' : `情报同步结束: ${res.status}`,
            res.status === 'completed' ? 'success' : 'error',
          );
        }
      } catch {
        stopPolling();
        setSyncing(false);
      }
    }, 2000);
  }, [loadStats, loadEntries, showToast]);

  const handleSync = async () => {
    setSyncing(true);
    setSyncTask(null);
    try {
      const res = await startIntelSync({
        source,
        limit: limit ? Number(limit) : undefined,
        dry_run: dryRun,
        backfill_ai: backfillAi,
        auto_approve: autoApprove,
      });
      pollSync(res.task_id);
    } catch (e) {
      setSyncing(false);
      showToast(`启动失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    }
  };

  const handleReview = async (entry: IntelEntry, action: 'approve' | 'reject') => {
    setActing(entry.id);
    try {
      const res = await reviewIntelEntry(entry.id, action);
      showToast(res.message || (action === 'approve' ? '已入库' : '已丢弃'), 'success');
    } catch (e) {
      showToast(`${action === 'approve' ? '入库' : '丢弃'}失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    } finally {
      setActing(null);
      loadStats();
      loadEntries();
    }
  };

  const running = syncTask && (syncTask.status === 'running' || syncTask.status === 'queued');

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">情报源</h1>
        <Button variant="outline" size="sm" onClick={() => { loadStats(); loadEntries(); }}>
          <RefreshCw className="size-4" /> 刷新
        </Button>
      </div>

      {/* 统计 */}
      <div className="flex flex-wrap gap-3">
        {Object.entries(STATUS_META).map(([key, meta]) => (
          <Card key={key} className="w-36 py-3">
            <CardContent className="flex items-center justify-between px-4 py-0">
              <span className="text-sm text-muted-foreground">{meta.label}</span>
              <span className="text-lg font-semibold">{stats[key] ?? 0}</span>
            </CardContent>
          </Card>
        ))}
        <Card className="w-36 py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <span className="text-sm text-muted-foreground">总计</span>
            <span className="text-lg font-semibold">
              {Object.values(stats).reduce((a, b) => a + b, 0)}
            </span>
          </CardContent>
        </Card>
      </div>

      {/* 同步 */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">漏洞来源同步</CardTitle>
          <CardDescription>
            多来源接入 → 清洗 → 自建库。默认 official（官方 nuclei-templates，仅收自带 FOFA/Hunter
            查询的模板）+ md-dir（本地归档）；awesome-poc 文章库量大需显式指定。
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <Input
              className="w-72"
              placeholder={`来源（逗号分隔，默认 ${DEFAULT_SOURCES}）`}
              value={source}
              onChange={(e) => setSource(e.target.value)}
            />
            <Input
              className="w-28"
              type="number"
              min={1}
              max={5000}
              placeholder="条数上限"
              value={limit}
              onChange={(e) => setLimit(e.target.value)}
            />
            <Button onClick={handleSync} disabled={syncing}>
              {syncing ? <LoaderCircle className="size-4 animate-spin" /> : <DownloadCloud className="size-4" />}
              {syncing ? '同步中...' : '开始同步'}
            </Button>
          </div>
          <div className="flex flex-wrap gap-5">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={dryRun} onCheckedChange={(v) => setDryRun(v === true)} />
              只预览不入库（dry-run）
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={backfillAi} onCheckedChange={(v) => setBackfillAi(v === true)} />
              <FlaskConical className="size-4 text-muted-foreground" />
              缺查询时 AI 兜底生成
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={autoApprove} onCheckedChange={(v) => setAutoApprove(v === true)} />
              无查询也入库
            </label>
          </div>

          {syncTask && (
            <div className="rounded-lg border border-border bg-muted/30 p-3">
              <div className="mb-2 flex items-center gap-2 text-sm">
                {running && <LoaderCircle className="size-4 animate-spin text-sky-400" />}
                <span className="font-medium">任务 {syncTask.task_id.slice(0, 8)}</span>
                <Badge variant="outline">{syncTask.status}</Badge>
              </div>
              <pre className="max-h-56 overflow-y-auto whitespace-pre-wrap text-xs text-muted-foreground">
                {syncTask.logs.slice(-15).map((l) => `[${l.level}] ${l.message}`).join('\n')}
              </pre>
              {syncTask.error && <p className="mt-1 text-xs text-red-400">{syncTask.error}</p>}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 条目队列 */}
      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <div>
            <CardTitle className="text-base">情报条目</CardTitle>
            <CardDescription>清洗结果与审阅队列（共 {total} 条）</CardDescription>
          </div>
          <Select value={statusFilter} onValueChange={setStatusFilter}>
            <SelectTrigger className="w-36">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="pending">待审</SelectItem>
              <SelectItem value="imported">已入库</SelectItem>
              <SelectItem value="duplicate">重复</SelectItem>
              <SelectItem value="invalid">无效</SelectItem>
              <SelectItem value="rejected">已丢弃</SelectItem>
            </SelectContent>
          </Select>
        </CardHeader>
        <CardContent>
          {loading ? (
            <p className="flex items-center gap-2 text-sm text-muted-foreground">
              <LoaderCircle className="size-4 animate-spin" /> 加载中...
            </p>
          ) : entries.length === 0 ? (
            <p className="flex items-center gap-2 py-6 text-sm text-muted-foreground">
              <Inbox className="size-4" /> 暂无条目
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-20">状态</TableHead>
                  <TableHead>标题</TableHead>
                  <TableHead className="w-40">来源</TableHead>
                  <TableHead className="w-40">指纹 / 查询</TableHead>
                  <TableHead className="w-28">入库模板</TableHead>
                  <TableHead className="w-28">说明</TableHead>
                  <TableHead className="w-32">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((entry) => {
                  const meta = STATUS_META[entry.status] ?? STATUS_META.rejected;
                  return (
                    <TableRow key={entry.id}>
                      <TableCell>
                        <Badge variant="outline" className={cn('border', meta.cls)}>
                          {meta.label}
                        </Badge>
                      </TableCell>
                      <TableCell className="max-w-64 truncate" title={entry.title}>
                        {entry.title || entry.source_id}
                      </TableCell>
                      <TableCell className="max-w-40 truncate text-muted-foreground" title={entry.source}>
                        {entry.source}
                      </TableCell>
                      <TableCell className="max-w-40 truncate text-muted-foreground">
                        {entry.fingerprint || '-'} {entry.fofa_query ? `→ ${entry.fofa_query}` : ''}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{entry.template_id || '-'}</TableCell>
                      <TableCell className="max-w-28 truncate text-muted-foreground" title={entry.error}>
                        {entry.error || '-'}
                      </TableCell>
                      <TableCell>
                        {entry.status === 'pending' && (
                          <div className="flex gap-1.5">
                            <Button
                              size="sm" variant="outline"
                              disabled={acting === entry.id}
                              onClick={() => handleReview(entry, 'approve')}
                            >
                              {acting === entry.id
                                ? <LoaderCircle className="size-3.5 animate-spin" />
                                : <CheckCircle2 className="size-3.5" />}
                              入库
                            </Button>
                            <Button
                              size="sm" variant="ghost"
                              disabled={acting === entry.id}
                              onClick={() => handleReview(entry, 'reject')}
                            >
                              <XCircle className="size-3.5" /> 丢弃
                            </Button>
                          </div>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
