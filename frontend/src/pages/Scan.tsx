import { useEffect, useState } from 'react';
import { Play } from 'lucide-react';
import { getScanLogs } from '../services/api';
import {
  useTasksWithPolling,
  useStartScan,
  useStopScan,
  useResumeScan,
  useDeleteScan,
} from '../hooks/queries';
import { useSSE } from '../hooks/useSSE';
import { useSSELogs } from '../hooks/useSSELogs';
import TaskTable from '../components/TaskTable';
import LogViewer from '../components/LogViewer';
import ConfirmDialog from '../components/ConfirmDialog';
import { useToast } from '../components/toastContext';
import { Alert, AlertDescription, AlertTitle } from '../components/ui/alert';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../components/ui/card';
import { Input } from '../components/ui/input';
import { Label } from '../components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '../components/ui/select';
import { cn } from '@/lib/utils';
import type { SSELogEvent } from '../types';

type ScanType = 'categorized' | 'categorized-incremental';
type Engine = 'fofa' | 'hunter';

export default function Scan() {
  const { showToast } = useToast();
  const [scanType, setScanType] = useState<ScanType>('categorized');
  const [engine, setEngine] = useState<Engine>('hunter');
  const [poc, setPoc] = useState('');
  const [region, setRegion] = useState('');
  const [assetSize, setAssetSize] = useState('100');

  // Log viewer state（须在 SSE hook 之前声明：实时流订阅目标依赖它）
  const [logViewerTask, setLogViewerTask] = useState<string | null>(null);
  const [logViewerLogs, setLogViewerLogs] = useState<SSELogEvent[]>([]);

  // 任务列表：TanStack Query + 有 running 任务时 5s 轮询
  const { data: taskData, refetch: refetchTasks } = useTasksWithPolling(20, 0);
  const tasks = taskData?.items ?? [];

  // SSE 实时流（保持原样，不进缓存）
  const activeTask = tasks.find(t => t.status === 'running');
  // 日志实时流订阅目标：正在查看且仍在运行的任务优先
  // （修复多任务并存时查看非首个 running 任务日志不实时的问题），
  // 否则回退到第一个运行中任务
  const logViewerRunning = !!logViewerTask && tasks.some(t => t.task_id === logViewerTask && t.status === 'running');
  const liveLogTask = logViewerRunning ? logViewerTask : (activeTask?.task_id ?? null);
  const { data: progress, connected: progressConnected } = useSSE(activeTask?.task_id ?? null);
  const { logs: sseLogs, connected: sseConnected } = useSSELogs(liveLogTask);

  // Confirm dialog
  const [confirm, setConfirm] = useState<{ title: string; message: string; action: () => void } | null>(null);

  const startScan = useStartScan();
  const stopScanM = useStopScan();
  const resumeScanM = useResumeScan();
  const deleteScanM = useDeleteScan();

  const handleScanTypeChange = (value: string) => {
    setScanType(value === 'categorized-incremental' ? 'categorized-incremental' : 'categorized');
  };

  const handleEngineChange = (value: string) => {
    setEngine(value === 'hunter' ? 'hunter' : 'fofa');
  };

  const handleTrigger = async () => {
    try {
      const res = await startScan.mutateAsync({
        type: scanType,
        engine,
        poc: poc || undefined,
        region: region || undefined,
        size: parseInt(assetSize, 10) || 100,
      });
      showToast(`扫描已启动: ${res.task_id.slice(-8)}`, 'success');
    } catch (e) {
      showToast(`启动失败: ${e instanceof Error ? e.message : e}`, 'error');
    }
  };

  const handleStop = (taskId: string) => {
    setConfirm({ title: '停止扫描', message: `确认停止任务 ${taskId.slice(-8)}？`, action: async () => {
      try {
        await stopScanM.mutateAsync(taskId);
        showToast('扫描已停止', 'info');
      } catch (e) {
        showToast(`停止失败: ${e instanceof Error ? e.message : e}`, 'error');
      }
      setConfirm(null);
    }});
  };

  const handleResume = (taskId: string) => {
    setConfirm({ title: '继续扫描', message: `确认继续任务 ${taskId.slice(-8)}？`, action: async () => {
      try {
        await resumeScanM.mutateAsync(taskId);
        showToast('扫描已恢复', 'info');
      } catch (e) {
        showToast(`继续失败: ${e instanceof Error ? e.message : e}`, 'error');
      }
      setConfirm(null);
    }});
  };

  const handleDelete = (taskId: string) => {
    setConfirm({ title: '删除任务', message: `确认删除任务 ${taskId.slice(-8)}？此操作不可恢复。`, action: async () => {
      try {
        await deleteScanM.mutateAsync(taskId);
        showToast('任务已删除', 'info');
      } catch (e) {
        showToast(`删除失败: ${e instanceof Error ? e.message : e}`, 'error');
      }
      setConfirm(null);
    }});
  };

  const handleViewLogs = async (taskId: string) => {
    setLogViewerTask(taskId);
    const isRunning = tasks.some(t => t.task_id === taskId && t.status === 'running');
    if (isRunning) {
      // 运行中任务：直接挂 SSE 实时流（无论是否为列表第一个 running）
      setLogViewerLogs(sseLogs);
    } else {
      try {
        const logs = await getScanLogs(taskId, 0, 500);
        setLogViewerLogs(logs);
      } catch {
        setLogViewerLogs([]);
      }
    }
  };

  // SSE 事件到达时顺带刷新任务列表（节流交给 query 的 refetchInterval）
  useEffect(() => {
    const running = taskData?.items.some(t => t.status === 'running') ?? false;
    if (progress && !running) {
      void Promise.resolve().then(() => refetchTasks());
    }
  }, [progress, taskData, refetchTasks]);

  // Sync SSE logs to log viewer when watching the live-log task
  useEffect(() => {
    if (logViewerTask && logViewerTask === liveLogTask) {
      void Promise.resolve().then(() => setLogViewerLogs(sseLogs));
    }
  }, [sseLogs, logViewerTask, liveLogTask]);

  return (
    <div className="flex flex-col gap-6">
      <div>
        <h2 className="text-lg font-semibold">扫描任务</h2>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>启动新扫描</CardTitle>
          <CardDescription>配置扫描类型、引擎与资产数量后启动任务</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex flex-col gap-1.5">
              <Label>扫描类型</Label>
              <Select value={scanType} onValueChange={handleScanTypeChange}>
                <SelectTrigger className="w-48">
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
              <Select value={engine} onValueChange={handleEngineChange}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="fofa">FOFA</SelectItem>
                  <SelectItem value="hunter">Hunter</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="scan-poc">POC 目录</Label>
              <Input
                id="scan-poc"
                className="w-48"
                placeholder="可选"
                value={poc}
                onChange={e => setPoc(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="scan-region">地域</Label>
              <Input
                id="scan-region"
                className="w-36"
                placeholder="可选, 如 CN/北京"
                value={region}
                onChange={e => setRegion(e.target.value)}
              />
            </div>
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="scan-asset-size">资产数</Label>
              <Input
                id="scan-asset-size"
                className="w-28"
                type="number"
                min={1}
                max={10000}
                placeholder="100"
                value={assetSize}
                onChange={e => setAssetSize(e.target.value)}
                title="每模板查询资产数量"
              />
            </div>
            <Button onClick={handleTrigger} disabled={startScan.isPending}>
              <Play className="size-4" />
              {startScan.isPending ? '启动中...' : '启动扫描'}
            </Button>
          </div>
        </CardContent>
      </Card>

      {activeTask && progress && (
        <Alert className="border-primary/40">
          <AlertTitle className="flex items-center gap-2">
            任务 {activeTask.task_id.slice(-8)} 运行中
            <Badge
              variant="outline"
              className={cn(
                'gap-1.5',
                progressConnected
                  ? 'border-emerald-500/30 bg-emerald-500/15 text-emerald-400'
                  : 'border-slate-500/30 bg-slate-500/15 text-slate-400',
              )}
            >
              <span className={cn('size-1.5 rounded-full', progressConnected ? 'bg-emerald-500' : 'bg-slate-500')} />
              {progressConnected ? '已连接' : '未连接'}
            </Badge>
          </AlertTitle>
          <AlertDescription>{progress.message}</AlertDescription>
        </Alert>
      )}

      <div>
        <h3 className="mb-2 text-base font-medium">任务列表</h3>
        <TaskTable
          tasks={tasks}
          onStop={handleStop}
          onResume={handleResume}
          onDelete={handleDelete}
          onViewLogs={handleViewLogs}
        />
      </div>

      {logViewerTask && (
        <LogViewer
          logs={logViewerLogs}
          connected={logViewerTask === liveLogTask ? sseConnected : false}
          onClose={() => setLogViewerTask(null)}
        />
      )}

      <ConfirmDialog
        open={!!confirm}
        title={confirm?.title ?? ''}
        message={confirm?.message ?? ''}
        onConfirm={() => confirm?.action()}
        onCancel={() => setConfirm(null)}
      />
    </div>
  );
}
