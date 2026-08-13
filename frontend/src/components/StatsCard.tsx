import type { LucideIcon } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/card';

interface StatsCardProps {
  label: string;
  value: number | string;
  icon: LucideIcon;
}

/** 统计卡片：图标 + 标签 + 数值，基于 shadcn Card 渲染 */
export default function StatsCard({ label, value, icon: Icon }: StatsCardProps) {
  return (
    <Card>
      <CardContent className="flex items-center gap-4">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-muted text-muted-foreground">
          <Icon className="h-5 w-5" />
        </div>
        <div className="min-w-0">
          <p className="text-sm text-muted-foreground">{label}</p>
          <p className="mt-1 text-2xl font-bold leading-none">{value}</p>
        </div>
      </CardContent>
    </Card>
  );
}
