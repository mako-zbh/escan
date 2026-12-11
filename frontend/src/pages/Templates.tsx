import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useTemplates, useTemplateCategories, useSyncTemplates, useStartScan } from '../hooks/queries';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { RefreshCw, Play } from 'lucide-react';
import { useToast } from '../components/toastContext';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '../components/ui/input';
import { Label } from '../components/ui/label';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import type { ScanTriggerRequest } from '../types';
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
const COLUMN_COUNT = 9;

export default function Templates() {
  const navigate = useNavigate();
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [category, setCategory] = useState('');
  const syncM = useSyncTemplates();
  const { data: categories } = useTemplateCategories();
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
  // 启动弹窗参数（与扫描页新建任务一致；poc 由勾选模板生成故不提供）
  const [dialogOpen, setDialogOpen] = useState(false);
  const [scanType, setScanType] = useState<'categorized' | 'categorized-incremental'>('categorized');
  const [engine, setEngine] = useState<'fofa' | 'hunter'>('fofa');
  const [region, setRegion] = useState('');
  const [assetSize, setAssetSize] = useState('100');
  const { showToast } = useToast();

  const startSelected = async () => {
    if (selected.size === 0) return;
    const req: ScanTriggerRequest = {
      type: scanType,
      engine,
      template_ids: [...selected],
      region: region || undefined,
      size: parseInt(assetSize, 10) || 100,
    };
    try {
      const res = await scanM.mutateAsync(req);
      showToast(`扫描已启动: ${res.task_id.slice(-8)}（${selected.size} 个模板）`, 'success');
      setDialogOpen(false);
      setSelected(new Set());
    } catch (e) {
      showToast(`启动失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
  };

  // TanStack Query：筛选/分页参数进 queryKey，过期响应由缓存层天然丢弃（替代 seqRef）
  const {
    data, isLoading, error,
  } = useTemplates({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp, category });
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
            onClick={() => setDialogOpen(true)}
            disabled={selected.size === 0 || scanM.isPending}
          >
            <Play className="size-4" />
            {scanM.isPending ? '启动中...' : `扫描所选 (${selected.size})`}
          </Button>
        </div>
      </div>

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
        category={category}
        onCategoryChange={v => { setCategory(v); setOffset(0); }}
        categories={categories ?? []}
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
                <TableHead>分类</TableHead>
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
                      <Badge variant="secondary">{t.category || '其他系统'}</Badge>
                    </TableCell>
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

      {/* 启动参数弹窗：与扫描页新建任务字段一致（poc 由勾选模板生成，不提供） */}
      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>启动勾选扫描（{selected.size} 个模板）</DialogTitle>
            <DialogDescription>
              仅扫描勾选的模板；模板目录由系统自动生成，其余参数与新建扫描任务一致。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-4 py-2">
            <div className="flex flex-col gap-1.5">
              <Label>扫描类型</Label>
              <Select value={scanType} onValueChange={v => setScanType(v === 'categorized-incremental' ? 'categorized-incremental' : 'categorized')}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="categorized">分类扫描 (Categorized)</SelectItem>
                  <SelectItem value="categorized-incremental">增量扫描 (Incremental)</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label>引擎</Label>
              <Select value={engine} onValueChange={v => setEngine(v === 'hunter' ? 'hunter' : 'fofa')}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fofa">FOFA</SelectItem>
                  <SelectItem value="hunter">Hunter</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tpl-scan-region">地域</Label>
              <Input
                id="tpl-scan-region"
                placeholder="可选, 如 CN/北京"
                value={region}
                onChange={e => setRegion(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="tpl-scan-size">每模板资产数</Label>
              <Input
                id="tpl-scan-size"
                type="number"
                min={1}
                max={10000}
                value={assetSize}
                onChange={e => setAssetSize(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDialogOpen(false)}>取消</Button>
            <Button onClick={startSelected} disabled={scanM.isPending}>
              <Play className="size-4" />
              {scanM.isPending ? '启动中...' : '启动扫描'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
