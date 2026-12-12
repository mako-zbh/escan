import { Fragment, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Globe, BadgeCheck, Boxes, RefreshCw, Download, ChevronDown,
  ChevronRight, ShieldAlert, Search, X, ScanSearch,
} from 'lucide-react';
import {
  getAssetHostPorts, getAssetsExportUrl,
} from '../services/api';
import {
  useAssets, useAssetStats, useIcpEnrich, useRefreshAssets,
} from '../hooks/queries';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import { Checkbox } from '@/components/ui/checkbox';
import { useToast } from '../components/toastContext';
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { severityBadgeClass, formatShortDate } from '../utils/format';
import type { AssetItem } from '../types';

const PAGE_SIZE = 50;

export default function AssetLibrary() {
  const { showToast } = useToast();
  const [offset, setOffset] = useState(0);
  const [category, setCategory] = useState('');
  const [province, setProvince] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [vulnOnly, setVulnOnly] = useState(false);
  const [q, setQ] = useState('');
  const [expandedHost, setExpandedHost] = useState<string | null>(null);
  const [hostPorts, setHostPorts] = useState<AssetItem[]>([]);
  const [enrichOpen, setEnrichOpen] = useState(false);
  const [enrichOnlyMissing, setEnrichOnlyMissing] = useState(true);
  const [enrichVulnOnly, setEnrichVulnOnly] = useState(true);
  const [enrichLimit, setEnrichLimit] = useState('');

  // TanStack Query：列表/统计 + 变更后失效
  const {
    data, isLoading, error,
  } = useAssets({
    limit: PAGE_SIZE, offset, category, icp_province: province,
    has_icp: hasIcp, vuln_only: vulnOnly, q,
  });
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const { data: statsData } = useAssetStats();
  const stats = statsData ?? null;
  const refreshM = useRefreshAssets();
  const enrichM = useIcpEnrich();

  const handleRefresh = async () => {
    try {
      await refreshM.mutateAsync();
    } catch (e) {
      showToast(`刷新失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    }
  };

  const toggleExpand = async (host: string) => {
    if (expandedHost === host) {
      setExpandedHost(null);
      return;
    }
    setExpandedHost(host);
    try {
      setHostPorts(await getAssetHostPorts(host));
    } catch {
      setHostPorts([]);
    }
  };

  const clearFilters = () => {
    setCategory('');
    setProvince('');
    setHasIcp('');
    setVulnOnly(false);
    setQ('');
    setOffset(0);
  };

  const handleEnrich = async () => {
    try {
      const res = await enrichM.mutateAsync({
        only_missing: enrichOnlyMissing,
        vuln_only: enrichVulnOnly,
        category,
        province,
        limit: enrichLimit ? Number(enrichLimit) : undefined,
      });
      showToast(`ICP 补全任务已启动: ${res.task_id.slice(-8)}，可在「扫描任务」页查看进度`, 'success');
      setEnrichOpen(false);
    } catch (e) {
      showToast(`启动失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    }
  };

  const exportHref = getAssetsExportUrl({
    category, icp_province: province, has_icp: hasIcp, q,
  });

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <h1 className="text-xl font-semibold">资产库</h1>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => setEnrichOpen(true)}>
            <ScanSearch className="size-4" /> ICP 补全
          </Button>
          <Button variant="outline" size="sm" onClick={handleRefresh} disabled={refreshM.isPending}>
            <RefreshCw className={`size-4 ${refreshM.isPending ? 'animate-spin' : ''}`} />
            刷新
          </Button>
          <Button variant="outline" size="sm" asChild>
            <a href={exportHref} target="_blank" rel="noreferrer">
              <Download className="size-4" /> 导出 CSV
            </a>
          </Button>
        </div>
      </div>

      {/* 统计卡 */}
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {[
          { label: '资产总数', value: stats?.logical_total ?? stats?.total, icon: Globe },
          { label: '系统类型数', value: stats?.category_count, icon: Boxes },
          { label: '有备案资产', value: stats?.with_icp, icon: BadgeCheck },
          { label: '已查无备案', value: stats?.checked_no_icp, icon: Search },
          { label: '有漏洞主机', value: stats?.with_vuln, icon: ShieldAlert },
        ].map(({ label, value, icon: Icon }) => (
          <Card key={label}>
            <CardContent className="flex items-center gap-4 pt-6">
              <div className="rounded-lg bg-muted p-2.5">
                <Icon className="size-5 text-muted-foreground" />
              </div>
              <div>
                <p className="text-sm text-muted-foreground">{label}</p>
                <p className="text-2xl font-bold">
                  {value === undefined ? '—' : value.toLocaleString()}
                </p>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* 聚类统计面板 */}
      {stats && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">聚类统计</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div>
              <p className="mb-1.5 text-xs text-muted-foreground">系统类型分布（点击筛选）</p>
              <div className="flex flex-wrap gap-1.5">
                {stats.by_category.map((c) => (
                  <button
                    key={c.category}
                    type="button"
                    onClick={() => { setCategory(category === c.category ? '' : c.category); setOffset(0); }}
                    className={`rounded-md border px-2 py-0.5 text-xs transition-colors ${
                      category === c.category
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border hover:bg-muted'
                    }`}
                  >
                    {c.category} <span className="opacity-60">{c.count}</span>
                  </button>
                ))}
              </div>
            </div>
            {stats.top_provinces.length > 0 && (
              <div>
                <p className="mb-1.5 text-xs text-muted-foreground">备案省份 TOP（点击筛选）</p>
                <div className="flex flex-wrap gap-1.5">
                  {stats.top_provinces.map((p) => (
                    <button
                      key={p.province}
                      type="button"
                      onClick={() => { setProvince(province === p.province ? '' : p.province); setOffset(0); }}
                      className={`rounded-md border px-2 py-0.5 text-xs transition-colors ${
                        province === p.province
                          ? 'border-primary bg-primary/10 text-primary'
                          : 'border-border hover:bg-muted'
                      }`}
                    >
                      {p.province} <span className="opacity-60">{p.count}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      )}

      {/* 筛选条 */}
      <Card>
        <CardContent className="flex flex-wrap items-center gap-2 pt-4">
          <Select value={category} onValueChange={(v) => { setCategory(v === 'all' ? '' : v); setOffset(0); }}>
            <SelectTrigger className="w-40">
              <SelectValue placeholder="系统类型" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部类型</SelectItem>
              {(stats?.by_category ?? []).map((c) => (
                <SelectItem key={c.category} value={c.category}>{c.category}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={province} onValueChange={(v) => { setProvince(v === 'all' ? '' : v); setOffset(0); }}>
            <SelectTrigger className="w-36">
              <SelectValue placeholder="备案省份" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部省份</SelectItem>
              {(stats?.top_provinces ?? []).map((p) => (
                <SelectItem key={p.province} value={p.province}>{p.province}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Select value={hasIcp} onValueChange={(v) => { setHasIcp(v); setOffset(0); }}>
            <SelectTrigger className="w-32">
              <SelectValue placeholder="备案状态" />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="">全部</SelectItem>
              <SelectItem value="1">有备案</SelectItem>
              <SelectItem value="0">无备案</SelectItem>
              <SelectItem value="checked">已查无备案</SelectItem>
            </SelectContent>
          </Select>
          <Button
            variant={vulnOnly ? 'default' : 'outline'}
            size="sm"
            onClick={() => { setVulnOnly(!vulnOnly); setOffset(0); }}
          >
            <ShieldAlert className="size-4" /> 仅有漏洞
          </Button>
          <div className="relative min-w-56 flex-1">
            <Search className="absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder="搜索 host / 标题 / 备案号 / 备案主体 / 指纹"
              value={q}
              onChange={(e) => { setQ(e.target.value); setOffset(0); }}
            />
          </div>
          <Button variant="ghost" size="sm" onClick={clearFilters}>
            <X className="size-4" /> 清除
          </Button>
        </CardContent>
      </Card>

      {error && <p className="text-sm text-red-400">加载失败: {error instanceof Error ? error.message : String(error)}</p>}

      {/* ICP 补全对话框 */}
      <Dialog open={enrichOpen} onOpenChange={setEnrichOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>ICP 备案补全</DialogTitle>
            <DialogDescription>
              对资产库内的主机批量重新查询备案并更新数据。IP 反查用 ip138，备案查询用内置 icp_query（工信部官方），爱站作为备用。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={enrichOnlyMissing}
                onCheckedChange={(v) => setEnrichOnlyMissing(v === true)}
              />
              仅补全无备案的资产（推荐）
            </label>
            <label className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={enrichVulnOnly}
                onCheckedChange={(v) => setEnrichVulnOnly(v === true)}
              />
              仅查有漏洞的资产（默认，避免全库查询）
            </label>
            <div className="flex items-center gap-2 text-sm">
              <span className="shrink-0 text-muted-foreground">数量上限</span>
              <Input
                type="number"
                min={1}
                max={50000}
                placeholder="不填 = 全部"
                value={enrichLimit}
                onChange={(e) => setEnrichLimit(e.target.value)}
              />
            </div>
            {(category || province) && (
              <p className="text-xs text-muted-foreground">
                将按当前筛选执行：{category || '全部分类'} · {province || '全部省份'}
              </p>
            )}
            <p className="text-xs text-muted-foreground">
              全量约 3 万+ 主机、耗时数小时；支持断点续跑（CLI: escan pipeline icp-enrich --resume），
              进度在「扫描任务」页查看。
            </p>
          </div>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setEnrichOpen(false)}>取消</Button>
            <Button onClick={handleEnrich} disabled={enrichM.isPending}>
              {enrichM.isPending ? '启动中...' : '启动补全'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 资产表 */}
      <Card>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-8" />
              <TableHead>主机</TableHead>
              <TableHead className="w-20 text-right">端口</TableHead>
              <TableHead>系统类型</TableHead>
              <TableHead>指纹</TableHead>
              <TableHead>备案</TableHead>
              <TableHead className="w-16 text-right">漏洞</TableHead>
              <TableHead className="w-24">最近发现</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {isLoading && Array.from({ length: 8 }).map((_, i) => (
              <TableRow key={i}>
                <TableCell colSpan={8}><Skeleton className="h-6 w-full" /></TableCell>
              </TableRow>
            ))}
            {!isLoading && items.length === 0 && (
              <TableRow><TableCell colSpan={8} className="text-center text-muted-foreground">暂无资产</TableCell></TableRow>
            )}
            {!isLoading && items.map((a) => (
              <Fragment key={`${a.host}:${a.port}:${a.scheme}`}>
                <TableRow>
                  <TableCell>
                    <Button variant="ghost" size="icon" className="size-7" onClick={() => toggleExpand(a.host)}>
                      {expandedHost === a.host ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                    </Button>
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-1.5">
                      <Link to={`/assets/${encodeURIComponent(a.host)}/${a.port}`} className="font-mono text-sm hover:underline">
                        {a.host}
                      </Link>
                      {(a.member_count ?? 1) > 1 && (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                              {a.member_count} 入口
                            </span>
                          </TooltipTrigger>
                          <TooltipContent className="max-w-72 break-all font-mono text-[11px]">
                            {(a.member_hosts ?? []).join(' · ')}
                          </TooltipContent>
                        </Tooltip>
                      )}
                    </div>
                    {a.title && <p className="max-w-56 truncate text-xs text-muted-foreground">{a.title}</p>}
                  </TableCell>
                  <TableCell className="text-right font-mono">{a.port}</TableCell>
                  <TableCell>
                    {a.category ? <Badge variant="outline">{a.category}</Badge> : '—'}
                  </TableCell>
                  <TableCell>
                    <div className="flex max-w-64 flex-wrap gap-1">
                      {a.fingerprints.slice(0, 3).map((f) => (
                        <span key={f} className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">{f}</span>
                      ))}
                      {a.fingerprints.length > 3 && (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <span className="rounded bg-muted px-1.5 py-0.5 text-[11px]">+{a.fingerprints.length - 3}</span>
                          </TooltipTrigger>
                          <TooltipContent>{a.fingerprints.join(', ')}</TooltipContent>
                        </Tooltip>
                      )}
                    </div>
                  </TableCell>
                  <TableCell>
                    {a.icp_number ? (
                      <div>
                        <p className="text-xs">{a.icp_province ?? ''}</p>
                        <p className="max-w-44 truncate font-mono text-[11px] text-muted-foreground">{a.icp_company ?? a.icp_number}</p>
                      </div>
                    ) : (
                      <span className="text-xs text-muted-foreground">
                        {a.icp_checked_at ? '已查无备案' : '未备案'}
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    {a.vuln_count > 0 ? (
                      <span className="flex items-center justify-end gap-1">
                        <Badge variant="outline" className={severityBadgeClass(a.severity_max)}>{a.vuln_count}</Badge>
                      </span>
                    ) : <span className="text-xs text-muted-foreground">—</span>}
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{formatShortDate(a.last_seen_at)}</TableCell>
                </TableRow>
                {expandedHost === a.host && hostPorts.map((hp) => (
                  <TableRow key={`${hp.host}:${hp.port}:${hp.scheme}-sub`} className="bg-muted/30">                    <TableCell />
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      <Link to={`/assets/${encodeURIComponent(hp.host)}/${hp.port}`} className="hover:underline">
                        {hp.scheme}://{hp.host}:{hp.port}
                      </Link>
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{hp.port}</TableCell>
                    <TableCell>{hp.category ? <Badge variant="outline">{hp.category}</Badge> : '—'}</TableCell>
                    <TableCell colSpan={4} className="text-xs text-muted-foreground">
                      {hp.vuln_count > 0 ? `漏洞 ${hp.vuln_count}` : '无漏洞'} · 模板 {hp.template_count} · {formatShortDate(hp.last_seen_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </Fragment>
            ))}
          </TableBody>
        </Table>
        <div className="flex items-center justify-between border-t p-3 text-sm text-muted-foreground">
          <span>共 {total.toLocaleString()} 个资产</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}>上一页</Button>
            <Button variant="outline" size="sm" disabled={offset + PAGE_SIZE >= total} onClick={() => setOffset(offset + PAGE_SIZE)}>下一页</Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
