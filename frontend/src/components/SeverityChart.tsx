import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import { severityColor } from '../utils/format';
import { Card, CardHeader, CardTitle, CardContent } from '@/components/ui/card';

interface Props {
  data: Record<string, number>;
}

export default function SeverityChart({ data }: Props) {
  const chartRef = useRef<HTMLDivElement>(null);
  const instanceRef = useRef<echarts.ECharts | null>(null);

  const hasData = Object.values(data).some((count) => count > 0);

  useEffect(() => {
    if (!chartRef.current) return;

    const instance = echarts.init(chartRef.current);
    instanceRef.current = instance;

    const chartData = Object.entries(data)
      .filter(([, count]) => count > 0)
      .map(([name, value]) => ({ name, value }));

    instance.setOption({
      tooltip: { trigger: 'item', formatter: '{b}: {c} ({d}%)' },
      series: [
        {
          type: 'pie',
          radius: ['45%', '75%'],
          center: ['50%', '50%'],
          label: { show: true, formatter: '{b}\n{d}%' },
          data: chartData,
          itemStyle: {
            color: (params: { name: string }) => severityColor(params.name),
          },
          emphasis: {
            itemStyle: { shadowBlur: 10, shadowColor: 'rgba(0,0,0,0.2)' },
          },
        },
      ],
    });

    const handleResize = () => instance.resize();
    window.addEventListener('resize', handleResize);

    return () => {
      window.removeEventListener('resize', handleResize);
      instance.dispose(); // 卸载时释放 echarts 实例
      instanceRef.current = null;
    };
  }, [data]);

  return (
    <Card>
      <CardHeader>
        <CardTitle>漏洞等级分布</CardTitle>
      </CardHeader>
      <CardContent>
        {hasData ? (
          <div ref={chartRef} className="h-[300px] w-full" />
        ) : (
          <div className="flex h-[300px] items-center justify-center text-sm text-muted-foreground">
            暂无漏洞数据
          </div>
        )}
      </CardContent>
    </Card>
  );
}
