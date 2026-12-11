import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTemplates, useSyncTemplates, useStartScan } from '../hooks/queries';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { RefreshCw, Play } from 'lucide-react';
import FilterBar from '../components/FilterBar';
import Pagination from '../components/Pagination';
import { severityBadgeClass } from '../utils/format';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';

const PAGE_SIZE = 30;
const COLUMN_COUNT = 8;

export default function Templates() {
  const navigate = useNavigate();
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const syncM = useSyncTemplates();
  const scanM = useStartScan();
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const toggleRow = (id: string) => {
    setSelected(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id); else next.add(id);
      return next;
    });
  };
  const togglePage = () => {
    setSelected(prev => {
      const pageIds = items.map(t => t.template_id);
      const allOn = pageIds.every(id => prev.has(id));
      const next = new Set(prev);
      pageIds.forEach(id => (allOn ? next.delete(id) : next.add(id)));
      return next;
    });
  };
  const startSelected = () => {
    if (selected.size === 0) return;
    scanM.mutate(
      { type: 'categorized', engine: 'fofa', template_ids: [...selected] },
      { onSuccess: () => setSelected(new Set()) },
    );
  };

  // TanStack Query：筛选/分页参数进 queryKey，过期响应由缓存层天然丢弃（替代 seqRef）
  const {
    data, isLoading, error,
  } = useTemplates({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp });
  const items = data?.items ?? [];
  const total = data?.total ?? 0;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">模板库</h1>
          <p className="text-sm text-muted-foreground">共 {total} 个模板</p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => syncM.mutate()}
            disabled={syncM.isPending}
          >
            <RefreshCw className={`size-4 ${syncM.isPending ? 'animate-spin' : ''}`} />
            同步模板目录
          </Button>
          <Button
            size="sm"
            onClick={startSelected}
            disabled={selected.size === 0 || scanM.isPending}
          >
            <Play className="size-4" />
            {scanM.isPending ? '启动中...' : `扫描所选 (${selected.size})`}
          </Button>
        </div>
      </div>
      {scanM.data && (
        <p className="text-xs text-muted-foreground">
          扫描任务已启动：{scanM.data.task_id}（可在「扫描」页查看进度）
        </p>
      )}
      {scanM.isError && (
        <p className="text-xs text-destructive">
          启动失败：{scanM.error instanceof Error ? scanM.error.message : String(scanM.error)}
        </p>
      )}
      {syncM.data && (
        <p className="text-xs text-muted-foreground">
          上次同步：共 {syncM.data.total} 个 YAML，新增 {syncM.data.added}，更新 {syncM.data.updated}，跳过 {syncM.data.skipped}（目录 {syncM.data.poc_dir}）
        </p>
      )}
      {syncM.isError && (
        <p className="text-xs text-destructive">同步失败：{String(syncM.error)}</p>
      )}

      <FilterBar
        search={search}
        severity={severity}
        hasIcp={hasIcp}
        onSearchChange={v => { setSearch(v); setOffset(0); }}
        onSeverityChange={v => { setSeverity(v); setOffset(0); }}
        onHasIcpChange={v => { setHasIcp(v); setOffset(0); }}
      />

      <Card>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox
                    checked={items.length > 0 && items.every(t => selected.has(t.template_id))}
                    onCheckedChange={togglePage}
                    aria-label="全选本页"
                  />
                </TableHead>
                <TableHead>模板名称</TableHead>
                <TableHead>级别</TableHead>
                <TableHead className="text-right">资产数</TableHead>
                <TableHead className="text-right">命中数</TableHead>
                <TableHead className="text-right">域名数</TableHead>
                <TableHead className="text-right">ICP 备案</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {error ? (
                <TableRow>
                  <TableCell colSpan={COLUMN_COUNT} className="h-24 text-center text-destructive">
                    加载失败: {error instanceof Error ? error.message : String(error)}
                  </TableCell>
                </TableRow>
              ) : isLoading ? (
                Array.from({ length: 5 }).map((_, i) => (
                  <TableRow key={i}>
                    <TableCell colSpan={COLUMN_COUNT} className="p-0">
                      <Skeleton className="h-10 w-full rounded-none" />
                    </TableCell>
                  </TableRow>
                ))
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={COLUMN_COUNT} className="h-24 text-center text-muted-foreground">
                    暂无数据
                  </TableCell>
                </TableRow>
              ) : (
                items.map(t => (
                  <TableRow
                    key={t.template_id}
                    className="cursor-pointer"
                    onClick={() => navigate(`/templates/${t.template_id}`)}
                  >
                    <TableCell className="w-10" onClick={e => e.stopPropagation()}>
                      <Checkbox
                        checked={selected.has(t.template_id)}
                        onCheckedChange={() => toggleRow(t.template_id)}
                        aria-label={`选择 ${t.name}`}
                      />
                    </TableCell>
                    <TableCell className="font-medium">{t.name}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={severityBadgeClass(t.severity)}>
                        {t.severity || '-'}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{t.asset_count}</TableCell>
                    <TableCell className="text-right tabular-nums">{t.hit_count}</TableCell>
                    <TableCell className="text-right tabular-nums">{t.domain_count}</TableCell>
                    <TableCell className="text-right tabular-nums">{t.icp_count}</TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Pagination total={total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
    </div>
  );
}
