import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Globe, BadgeCheck, ShieldAlert } from 'lucide-react';
import { getAssetDetail } from '../services/api';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import {
  Table, TableHeader, TableBody, TableRow, TableHead, TableCell,
} from '@/components/ui/table';
import { severityBadgeClass, formatDateTime } from '../utils/format';
import type { AssetDetail } from '../types';

export default function AssetDetailPage() {
  const { host = '', port = '' } = useParams<{ host: string; port: string }>();
  const [detail, setDetail] = useState<AssetDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!host || !port) return;
    void Promise.resolve().then(async () => {
      setLoading(true);
      setError('');
      try {
        setDetail(await getAssetDetail(host, Number(port)));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        setLoading(false);
      }
    });
  }, [host, port]);

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }
  if (!detail) {
    return (
      <div className="space-y-4">
        <Button variant="ghost" size="sm" asChild>
          <Link to="/assets"><ArrowLeft className="size-4" /> 返回资产库</Link>
        </Button>
        <p className="text-sm text-red-400">资产不存在或加载失败: {error}</p>
      </div>
    );
  }

  const infoRows = [
    { label: '主机', value: `${detail.scheme}://${detail.host}:${detail.port}` },
    { label: '标题', value: detail.title ?? '—' },
    { label: '系统类型', value: detail.category ?? '其他系统' },
    { label: '来源引擎', value: detail.engines.join(', ') || '—' },
    { label: '备案号', value: detail.icp_number ?? '未备案' },
    { label: '备案主体', value: detail.icp_company ?? '—' },
    { label: '备案省份', value: detail.icp_province ?? '—' },
    { label: '单位性质', value: detail.icp_nature ?? '—' },
    { label: '关联模板', value: String(detail.template_count) },
    { label: 'URL 数', value: String(detail.url_count) },
    { label: '漏洞命中', value: String(detail.vuln_count) },
    { label: '首次发现', value: formatDateTime(detail.first_seen_at) },
    { label: '最近发现', value: formatDateTime(detail.last_seen_at) },
  ];

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-3">
        <Button variant="ghost" size="sm" asChild>
          <Link to="/assets"><ArrowLeft className="size-4" /> 资产库</Link>
        </Button>
        <h1 className="font-mono text-lg font-semibold">{detail.host}:{detail.port}</h1>
        {detail.category && <Badge variant="outline">{detail.category}</Badge>}
        {detail.vuln_count > 0 && (
          <Badge variant="outline" className={severityBadgeClass(detail.severity_max)}>
            <ShieldAlert className="mr-1 size-3" /> {detail.vuln_count} 漏洞
          </Badge>
        )}
      </div>

      <Tabs defaultValue="overview">
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="urls">URL 明细 ({detail.urls.length})</TabsTrigger>
          <TabsTrigger value="icp">ICP 备案 ({detail.icp_rows.length})</TabsTrigger>
          <TabsTrigger value="vulns">漏洞命中 ({detail.vulns.length})</TabsTrigger>
          <TabsTrigger value="tasks">任务时间线 ({detail.tasks.length})</TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="space-y-4">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <Globe className="size-4" /> 资产信息
              </CardTitle>
            </CardHeader>
            <CardContent>
              <div className="grid gap-x-8 gap-y-2 sm:grid-cols-2 xl:grid-cols-3">
                {infoRows.map((r) => (
                  <div key={r.label} className="flex gap-2 text-sm">
                    <span className="w-20 shrink-0 text-muted-foreground">{r.label}</span>
                    <span className="min-w-0 break-all">{r.value}</span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center gap-2 text-base">
                <BadgeCheck className="size-4" /> 识别指纹
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              {detail.fingerprint_rows.length === 0 && (
                <span className="text-sm text-muted-foreground">未识别到产品指纹</span>
              )}
              {detail.fingerprint_rows.map((f) => (
                <span key={f.fingerprint} className="flex items-center gap-1.5 rounded-md border border-border px-2 py-1 font-mono text-xs">
                  {f.fingerprint}
                  {f.category && <Badge variant="outline">{f.category}</Badge>}
                  <span className="text-muted-foreground">×{f.count}</span>
                </span>
              ))}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="urls">
          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>URL</TableHead>
                  <TableHead>标题</TableHead>
                  <TableHead>模板</TableHead>
                  <TableHead className="w-40">发现时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.urls.length === 0 && (
                  <TableRow><TableCell colSpan={4} className="text-center text-muted-foreground">暂无 URL</TableCell></TableRow>
                )}
                {detail.urls.map((u) => (
                  <TableRow key={u.url}>
                    <TableCell className="max-w-96 truncate font-mono text-xs">{u.url}</TableCell>
                    <TableCell className="max-w-48 truncate text-xs text-muted-foreground">{u.title ?? '—'}</TableCell>
                    <TableCell className="font-mono text-xs">{u.template_id}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatDateTime(u.discovered_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </TabsContent>

        <TabsContent value="icp">
          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>域名/IP</TableHead>
                  <TableHead>备案号</TableHead>
                  <TableHead>主体</TableHead>
                  <TableHead>性质</TableHead>
                  <TableHead>省份</TableHead>
                  <TableHead>来源</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.icp_rows.length === 0 && (
                  <TableRow><TableCell colSpan={6} className="text-center text-muted-foreground">暂无备案信息</TableCell></TableRow>
                )}
                {detail.icp_rows.map((r, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-mono text-xs">{r.domain ?? r.ip ?? '—'}</TableCell>
                    <TableCell className="font-mono text-xs">{r.icp_number ?? '—'}</TableCell>
                    <TableCell className="text-xs">{r.company ?? '—'}</TableCell>
                    <TableCell className="text-xs">{r.nature ?? '—'}</TableCell>
                    <TableCell className="text-xs">{r.province ?? '—'}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{r.source ?? '—'}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </TabsContent>

        <TabsContent value="vulns">
          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>URL</TableHead>
                  <TableHead>模板</TableHead>
                  <TableHead className="w-24">级别</TableHead>
                  <TableHead className="w-40">扫描时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.vulns.length === 0 && (
                  <TableRow><TableCell colSpan={4} className="text-center text-muted-foreground">暂无漏洞命中</TableCell></TableRow>
                )}
                {detail.vulns.map((v, i) => (
                  <TableRow key={i}>
                    <TableCell className="max-w-96 truncate font-mono text-xs">{v.url}</TableCell>
                    <TableCell className="max-w-56 truncate text-xs">{v.template_name ?? '—'}</TableCell>
                    <TableCell>
                      {v.severity ? <Badge variant="outline" className={severityBadgeClass(v.severity)}>{v.severity}</Badge> : '—'}
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatDateTime(v.scanned_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </TabsContent>

        <TabsContent value="tasks">
          <Card>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>任务</TableHead>
                  <TableHead>类型</TableHead>
                  <TableHead className="w-24">状态</TableHead>
                  <TableHead className="w-40">开始时间</TableHead>
                  <TableHead className="w-40">完成时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.tasks.length === 0 && (
                  <TableRow><TableCell colSpan={5} className="text-center text-muted-foreground">暂无任务记录</TableCell></TableRow>
                )}
                {detail.tasks.map((t) => (
                  <TableRow key={t.task_id}>
                    <TableCell className="font-mono text-xs">{t.task_id.slice(0, 8)}…</TableCell>
                    <TableCell className="text-xs">{t.task_type}</TableCell>
                    <TableCell><Badge variant="outline">{t.status}</Badge></TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatDateTime(t.started_at)}</TableCell>
                    <TableCell className="text-xs text-muted-foreground">{formatDateTime(t.completed_at)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Card>
        </TabsContent>
      </Tabs>
    </div>
  );
}
