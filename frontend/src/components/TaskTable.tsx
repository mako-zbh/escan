import type { ScanTask } from '../types';
import { formatDateTime } from '../utils/format';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '../components/ui/table';
import { Tooltip, TooltipContent, TooltipTrigger } from '../components/ui/tooltip';
import { Play, ScrollText, Square, Trash2 } from 'lucide-react';

interface Props {
  tasks: ScanTask[];
  onStop: (taskId: string) => void;
  onResume: (taskId: string) => void;
  onDelete: (taskId: string) => void;
  onViewLogs: (taskId: string) => void;
}

const statusLabel: Record<ScanTask['status'], string> = {
  running: '运行中',
  completed: '已完成',
  stopped: '已停止',
  failed: '失败',
};

const statusClass: Record<ScanTask['status'], string> = {
  running: 'border-blue-500/30 bg-blue-500/15 text-blue-400',
  completed: 'border-emerald-500/30 bg-emerald-500/15 text-emerald-400',
  stopped: 'border-slate-500/30 bg-slate-500/15 text-slate-400',
  failed: 'border-red-500/30 bg-red-500/15 text-red-400',
};

export default function TaskTable({ tasks, onStop, onResume, onDelete, onViewLogs }: Props) {
  if (tasks.length === 0) {
    return <p className="py-6 text-center text-sm text-muted-foreground">暂无扫描任务</p>;
  }

  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>任务 ID</TableHead>
          <TableHead>类型</TableHead>
          <TableHead>引擎</TableHead>
          <TableHead>状态</TableHead>
          <TableHead>步骤</TableHead>
          <TableHead>资产</TableHead>
          <TableHead>漏洞</TableHead>
          <TableHead>主机</TableHead>
          <TableHead>ICP</TableHead>
          <TableHead>开始时间</TableHead>
          <TableHead className="text-right">操作</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {tasks.map(t => (
          <TableRow key={t.task_id}>
            <TableCell title={t.task_id} className="font-mono">...{t.task_id.slice(-8)}</TableCell>
            <TableCell>{t.task_type}</TableCell>
            <TableCell>{t.engine}</TableCell>
            <TableCell>
              <Badge variant="outline" className={statusClass[t.status]}>
                {statusLabel[t.status]}
              </Badge>
            </TableCell>
            <TableCell>{t.current_step}</TableCell>
            <TableCell>{t.step1_assets}</TableCell>
            <TableCell>{t.step2_vulns}</TableCell>
            <TableCell>{t.step3_hosts}</TableCell>
            <TableCell>{t.step4_icp}</TableCell>
            <TableCell>{formatDateTime(t.started_at)}</TableCell>
            <TableCell className="text-right">
              <div className="flex items-center justify-end gap-0.5">
                {t.status === 'running' && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        className="text-amber-400 hover:text-amber-300"
                        onClick={() => onStop(t.task_id)}
                      >
                        <Square className="size-4" />
                        <span className="sr-only">停止</span>
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>停止</TooltipContent>
                  </Tooltip>
                )}
                {t.status === 'stopped' && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        className="text-blue-400 hover:text-blue-300"
                        onClick={() => onResume(t.task_id)}
                      >
                        <Play className="size-4" />
                        <span className="sr-only">继续</span>
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>继续</TooltipContent>
                  </Tooltip>
                )}
                <Tooltip>
                  <TooltipTrigger asChild>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      onClick={() => onViewLogs(t.task_id)}
                    >
                      <ScrollText className="size-4" />
                      <span className="sr-only">查看日志</span>
                    </Button>
                  </TooltipTrigger>
                  <TooltipContent>查看日志</TooltipContent>
                </Tooltip>
                {t.status !== 'running' && (
                  <Tooltip>
                    <TooltipTrigger asChild>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        className="text-red-400 hover:text-red-300"
                        onClick={() => onDelete(t.task_id)}
                      >
                        <Trash2 className="size-4" />
                        <span className="sr-only">删除</span>
                      </Button>
                    </TooltipTrigger>
                    <TooltipContent>删除</TooltipContent>
                  </Tooltip>
                )}
              </div>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}
