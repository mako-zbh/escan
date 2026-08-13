import { useEffect, useState, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { getTemplates } from '../services/api';
import FilterBar from '../components/FilterBar';
import Pagination from '../components/Pagination';
import { severityBadgeClass } from '../utils/format';
import type { TemplateItem } from '../types';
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
const COLUMN_COUNT = 6;

export default function Templates() {
  const navigate = useNavigate();
  const [items, setItems] = useState<TemplateItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const fetchData = useCallback(async () => {
    const seq = ++seqRef.current; // 防竞态：过期响应直接丢弃
    setLoading(true);
    setError('');
    try {
      const res = await getTemplates({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp });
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

  return (
    <div className="flex flex-col gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">模板库</h1>
        <p className="text-sm text-muted-foreground">共 {total} 个模板</p>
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
                items.map(t => (
                  <TableRow
                    key={t.template_id}
                    className="cursor-pointer"
                    onClick={() => navigate(`/templates/${t.template_id}`)}
                  >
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
