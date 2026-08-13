import { useEffect, useState, useCallback, useRef } from 'react';
import { getVulnerabilities, downloadVulnerabilitiesExport } from '../services/api';
import FilterBar from '../components/FilterBar';
import Pagination from '../components/Pagination';
import { severityBadgeClass, formatDateTime } from '../utils/format';
import type { VulnerabilityItem } from '../types';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Skeleton } from '@/components/ui/skeleton';
import { Download } from 'lucide-react';

const PAGE_SIZE = 40;
const COLUMN_COUNT = 7;

export default function Vulnerabilities() {
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const fetchData = useCallback(async () => {
    const seq = ++seqRef.current; // 防竞态：过期响应直接丢弃
    setLoading(true);
    setError('');
    try {
      const res = await getVulnerabilities({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp });
      if (seq !== seqRef.current) return;
      setItems(res.items);
      setTotal(res.total);
    } catch (e) {
      if (seq === seqRef.current) {
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }, [offset, search, severity, hasIcp]);

  // 微任务延迟执行：避免在 effect 体内同步 setState（React 19 lint 规则）
  useEffect(() => { void Promise.resolve().then(fetchData); }, [fetchData]);

  const handleExport = async () => {
    setExporting(true);
    try {
      await downloadVulnerabilitiesExport({ severity, search, has_icp: hasIcp });
    } catch (e) {
      window.alert(`导出失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">漏洞概览</h1>
          <p className="text-sm text-muted-foreground">共 {total} 条漏洞记录</p>
        </div>
        <Button type="button" variant="outline" onClick={handleExport} disabled={exporting}>
          <Download className="size-4" />
          {exporting ? '导出中...' : '导出 CSV'}
        </Button>
      </div>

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
                <TableHead>漏洞名称</TableHead>
                <TableHead>级别</TableHead>
                <TableHead>资产 URL</TableHead>
                <TableHead>ICP 域名</TableHead>
                <TableHead>备案号</TableHead>
                <TableHead>备案主体</TableHead>
                <TableHead>扫描时间</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {error ? (
                <TableRow>
                  <TableCell colSpan={COLUMN_COUNT} className="h-24 text-center text-destructive">
                    加载失败: {error}
                  </TableCell>
                </TableRow>
              ) : loading ? (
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
                items.map((v, i) => (
                  <TableRow key={i}>
                    <TableCell className="font-medium">{v.vuln_name || '-'}</TableCell>
                    <TableCell>
                      <Badge variant="outline" className={severityBadgeClass(v.severity)}>
                        {v.severity || '-'}
                      </Badge>
                    </TableCell>
                    <TableCell className="max-w-[320px]">
                      <span className="block truncate font-mono" title={v.asset ?? ''}>
                        {v.asset || '-'}
                      </span>
                    </TableCell>
                    <TableCell>{v.icp_domain || '-'}</TableCell>
                    <TableCell>{v.icp_number || '-'}</TableCell>
                    <TableCell>{v.icp_company || '-'}</TableCell>
                    <TableCell>{formatDateTime(v.scanned_at)}</TableCell>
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
