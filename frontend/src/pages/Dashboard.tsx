import { FileCode2, ListChecks, Globe, Bug, Server, BadgeCheck } from 'lucide-react';
import { useSeverity, useStats } from '../hooks/queries';
import StatsCard from '../components/StatsCard';
import SeverityChart from '../components/SeverityChart';
import { Card, CardContent } from '@/components/ui/card';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Badge } from '@/components/ui/badge';
import { Skeleton } from '@/components/ui/skeleton';
import { formatShortDate } from '../utils/format';

interface RecentTask {
  taskId: string;
  status: string;
  startedAt: string | null;
  step1Assets: number;
}

/** 防御式读取 recent_tasks 行（Record<string, unknown>），字段缺失时回退为安全默认值 */
function toRecentTask(raw: Record<string, unknown>): RecentTask {
  return {
    taskId: typeof raw.task_id === 'string' ? raw.task_id : '',
    status: typeof raw.status === 'string' ? raw.status : '',
    startedAt: typeof raw.started_at === 'string' ? raw.started_at : null,
    step1Assets: typeof raw.step1_assets === 'number' ? raw.step1_assets : 0,
  };
}

export default function Dashboard() {
  // 统计与严重级别分布均走 TanStack Query
  const { data: stats, isLoading } = useStats();
  const { data: severityData } = useSeverity();
  const severity = severityData ?? {};

  const recentTasks = (stats?.recent_tasks ?? []).slice(0, 5).map(toRecentTask);

  return (
    <div className="space-y-6">
      <h1 className="text-xl font-semibold">仪表盘</h1>

      {stats?.maintenance_errors?.length ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200"
        >
          <span aria-hidden>⚠️</span>
          <div>
            <p className="font-medium">
              后台数据治理有 {stats.maintenance_errors.length} 步失败
            </p>
            <p className="mt-0.5 text-xs opacity-80">
              {stats.maintenance_errors.join('；')}
            </p>
          </div>
        </div>
      ) : null}

      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
        {isLoading ? (
          Array.from({ length: 6 }).map((_, index) => (
            <Card key={index}>
              <CardContent className="flex items-center gap-4">
                <Skeleton className="h-10 w-10 shrink-0 rounded-lg" />
                <div className="flex-1 space-y-2">
                  <Skeleton className="h-4 w-24" />
                  <Skeleton className="h-6 w-14" />
                </div>
              </CardContent>
            </Card>
          ))
        ) : (
          <>
            <StatsCard label="模板总数" value={stats?.template_count ?? 0} icon={FileCode2} />
            <StatsCard label="扫描任务" value={stats?.task_count ?? 0} icon={ListChecks} />
            <StatsCard label="发现资产" value={stats?.asset_count ?? 0} icon={Globe} />
            <StatsCard label="漏洞数量" value={stats?.vuln_count ?? 0} icon={Bug} />
            <StatsCard label="主机数量" value={stats?.host_count ?? 0} icon={Server} />
            <StatsCard label="ICP 备案" value={stats?.icp_count ?? 0} icon={BadgeCheck} />
          </>
        )}
      </div>

      <Card>
        <CardContent className="grid gap-6 lg:grid-cols-2">
          <SeverityChart data={severity} />
          <div>
            <h2 className="mb-4 text-base font-semibold">最近扫描任务</h2>
            {recentTasks.length > 0 ? (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>任务</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead>资产数</TableHead>
                    <TableHead>开始时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {recentTasks.map((task, index) => (
                    <TableRow key={task.taskId || `task-${index}`}>
                      <TableCell className="font-mono" title={task.taskId}>
                        {task.taskId ? `…${task.taskId.slice(-8)}` : '-'}
                      </TableCell>
                      <TableCell>
                        <Badge variant="outline">{task.status || '-'}</Badge>
                      </TableCell>
                      <TableCell>{task.step1Assets}</TableCell>
                      <TableCell>{formatShortDate(task.startedAt)}</TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : (
              <p className="text-sm text-muted-foreground">暂无任务记录</p>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
