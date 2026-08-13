import { useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  getTemplateDetail,
  getTemplateUrls,
  getTemplateDomains,
  getTemplateICP,
  getTemplateVulns,
} from '../services/api';
import { severityBadgeClass, formatDateTime } from '../utils/format';
import type { TemplateDetail, Asset, HostEntry, ICPResult, VulnResult } from '../types';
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
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';

type Tab = 'urls' | 'domains' | 'icp' | 'vulns';

function LoadingRows({ cols }: { cols: number }) {
  return (
    <>
      {Array.from({ length: 4 }).map((_, i) => (
        <TableRow key={i}>
          <TableCell colSpan={cols} className="p-0">
            <Skeleton className="h-10 w-full rounded-none" />
          </TableCell>
        </TableRow>
      ))}
    </>
  );
}

function EmptyRow({ cols }: { cols: number }) {
  return (
    <TableRow>
      <TableCell colSpan={cols} className="h-24 text-center text-muted-foreground">
        暂无数据
      </TableCell>
    </TableRow>
  );
}

export default function TemplateDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [detail, setDetail] = useState<TemplateDetail | null>(null);
  const [tab, setTab] = useState<Tab>('urls');
  const [urls, setUrls] = useState<Asset[]>([]);
  const [domains, setDomains] = useState<HostEntry[]>([]);
  const [icp, setIcp] = useState<ICPResult[]>([]);
  const [vulns, setVulns] = useState<VulnResult[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!id) return;
    getTemplateDetail(id).then(setDetail).catch(() => {});
  }, [id]);

  useEffect(() => {
    if (!id) return;
    // 微任务延迟：避免在 effect 体内同步 setState（React 19 lint 规则）
    void Promise.resolve().then(() => {
      setLoading(true);
      const load = async () => {
        try {
          if (tab === 'urls') setUrls(await getTemplateUrls(id));
          else if (tab === 'domains') setDomains(await getTemplateDomains(id));
          else if (tab === 'icp') setIcp(await getTemplateICP(id));
          else setVulns(await getTemplateVulns(id));
        } catch {
          // 加载失败保留空列表
        } finally {
          setLoading(false);
        }
      };
      void load();
    });
  }, [id, tab]);

  if (!detail) {
    return (
      <div className="flex flex-col gap-4">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-4 w-96" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }

  const tasks = detail.tasks ?? [];
  const tabs: { key: Tab; label: string; count: number }[] = [
    { key: 'urls', label: '资产 URL', count: tasks.reduce((s, t) => s + t.step1_assets, 0) },
    { key: 'domains', label: '域名 / IP', count: tasks.reduce((s, t) => s + t.step3_hosts, 0) },
    { key: 'icp', label: 'ICP 备案', count: detail.icp_summary?.domains_with_icp ?? 0 },
    { key: 'vulns', label: '漏洞结果', count: tasks.reduce((s, t) => s + t.step2_vulns, 0) },
  ];

  const handleTabChange = (value: string) => {
    if (value === 'urls' || value === 'domains' || value === 'icp' || value === 'vulns') {
      setTab(value);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-3">
        <h1 className="text-2xl font-semibold tracking-tight">{detail.name}</h1>
        <Badge variant="outline" className={severityBadgeClass(detail.severity)}>
          {detail.severity || '-'}
        </Badge>
      </div>

      <div className="space-y-1 text-sm text-muted-foreground">
        {detail.fofa_query && <p>FOFA: <span className="font-mono">{detail.fofa_query}</span></p>}
        {detail.file_path && <p>文件: <span className="font-mono">{detail.file_path}</span></p>}
      </div>

      <Tabs value={tab} onValueChange={handleTabChange} className="w-full">
        <TabsList>
          {tabs.map(t => (
            <TabsTrigger key={t.key} value={t.key}>
              {t.label} ({t.count})
            </TabsTrigger>
          ))}
        </TabsList>

        <Card className="mt-3">
          <CardContent className="p-0">
            <TabsContent value="urls">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>URL</TableHead>
                    <TableHead>Host</TableHead>
                    <TableHead className="text-right">端口</TableHead>
                    <TableHead>标题</TableHead>
                    <TableHead>ICP 备案</TableHead>
                    <TableHead>备案主体</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading ? (
                    <LoadingRows cols={6} />
                  ) : urls.length === 0 ? (
                    <EmptyRow cols={6} />
                  ) : (
                    urls.map(a => (
                      <TableRow key={a.asset_id}>
                        <TableCell className="max-w-[320px]">
                          <span className="block truncate font-mono" title={a.url}>{a.url}</span>
                        </TableCell>
                        <TableCell>{a.host || '-'}</TableCell>
                        <TableCell className="text-right tabular-nums">{a.port ?? '-'}</TableCell>
                        <TableCell>{a.title || '-'}</TableCell>
                        <TableCell>{a.icp_number || '-'}</TableCell>
                        <TableCell>{a.icp_company || '-'}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TabsContent>

            <TabsContent value="domains">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Host</TableHead>
                    <TableHead>类型</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading ? (
                    <LoadingRows cols={2} />
                  ) : domains.length === 0 ? (
                    <EmptyRow cols={2} />
                  ) : (
                    domains.map(h => (
                      <TableRow key={h.host_result_id}>
                        <TableCell className="font-mono">{h.host}</TableCell>
                        <TableCell>{h.is_ip ? 'IP' : '域名'}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TabsContent>

            <TabsContent value="icp">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>IP</TableHead>
                    <TableHead>域名</TableHead>
                    <TableHead>备案号</TableHead>
                    <TableHead>备案主体</TableHead>
                    <TableHead>数据源</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading ? (
                    <LoadingRows cols={5} />
                  ) : icp.length === 0 ? (
                    <EmptyRow cols={5} />
                  ) : (
                    icp.map(r => (
                      <TableRow key={r.icp_result_id}>
                        <TableCell className="font-mono">{r.ip_address || '-'}</TableCell>
                        <TableCell>{r.domain || '-'}</TableCell>
                        <TableCell>{r.icp_number || '-'}</TableCell>
                        <TableCell>{r.company || '-'}</TableCell>
                        <TableCell>{r.source || '-'}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TabsContent>

            <TabsContent value="vulns">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>级别</TableHead>
                    <TableHead>URL</TableHead>
                    <TableHead>协议</TableHead>
                    <TableHead>时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {loading ? (
                    <LoadingRows cols={4} />
                  ) : vulns.length === 0 ? (
                    <EmptyRow cols={4} />
                  ) : (
                    vulns.map(v => (
                      <TableRow key={v.result_id}>
                        <TableCell>
                          <Badge variant="outline" className={severityBadgeClass(v.severity)}>
                            {v.severity || '-'}
                          </Badge>
                        </TableCell>
                        <TableCell className="max-w-[320px]">
                          <span className="block truncate font-mono" title={v.matched_url}>{v.matched_url}</span>
                        </TableCell>
                        <TableCell>{v.protocol || '-'}</TableCell>
                        <TableCell>{formatDateTime(v.scanned_at)}</TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TabsContent>
          </CardContent>
        </Card>
      </Tabs>
    </div>
  );
}
