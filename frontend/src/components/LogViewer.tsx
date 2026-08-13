import { useEffect, useRef } from 'react';
import type { SSELogEvent } from '../types';
import { cn } from '@/lib/utils';
import { Badge } from '../components/ui/badge';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '../components/ui/dialog';
import { ScrollArea } from '../components/ui/scroll-area';

interface Props {
  logs: SSELogEvent[];
  connected: boolean;
  onClose: () => void;
}

const levelClass: Record<string, string> = {
  ERROR: 'text-red-400',
  WARNING: 'text-yellow-400',
  INFO: 'text-blue-400',
};

function resolveLevelClass(level: string): string {
  return levelClass[level] ?? 'text-slate-400';
}

export default function LogViewer({ logs, connected, onClose }: Props) {
  const bottomRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [logs]);

  return (
    <Dialog open onOpenChange={open => { if (!open) onClose(); }}>
      <DialogContent className="gap-3 sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            扫描日志
            {connected && (
              <Badge
                variant="outline"
                className="gap-1.5 border-emerald-500/30 bg-emerald-500/15 text-emerald-400"
              >
                <span className="size-1.5 rounded-full bg-emerald-500" />
                实时
              </Badge>
            )}
          </DialogTitle>
          <DialogDescription>共 {logs.length} 条日志</DialogDescription>
        </DialogHeader>
        <ScrollArea className="h-[60vh] rounded-md border bg-muted/30 p-3">
          {logs.length === 0 ? (
            <p className="text-sm text-muted-foreground">暂无日志...</p>
          ) : (
            <div className="flex flex-col gap-1">
              {logs.map((log, idx) => (
                <div
                  key={`${log.id ?? 'sse'}-${idx}`}
                  className="flex gap-2 font-mono text-xs leading-relaxed"
                >
                  <span className="shrink-0 text-muted-foreground">
                    {log.created_at ? new Date(log.created_at).toLocaleTimeString('zh-CN') : ''}
                  </span>
                  <span className={cn('shrink-0 font-semibold', resolveLevelClass(log.level))}>
                    [{log.level}]
                  </span>
                  <span className={cn('whitespace-pre-wrap break-all', resolveLevelClass(log.level))}>
                    {log.message}
                  </span>
                </div>
              ))}
              <div ref={bottomRef} />
            </div>
          )}
        </ScrollArea>
      </DialogContent>
    </Dialog>
  );
}
