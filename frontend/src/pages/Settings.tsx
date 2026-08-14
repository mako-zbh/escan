import { useState } from 'react';
import { Save, RotateCcw } from 'lucide-react';
import { useSaveSettings, useSettingsMeta, useSettingsValues } from '../hooks/queries';
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Switch } from '@/components/ui/switch';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { Skeleton } from '@/components/ui/skeleton';
import { useToast } from '../components/toastContext';
import type { SettingsFieldMeta } from '../types';

export default function Settings() {
  const { showToast } = useToast();
  // 元数据与当前值走 TanStack Query；表单编辑态保持本地（dirty 对比语义不变）
  const { data: meta } = useSettingsMeta();
  const { data: valuesData } = useSettingsValues();
  const saveM = useSaveSettings();
  const [values, setValues] = useState<Record<string, string>>(valuesData?.values ?? {});
  const [loaded, setLoaded] = useState<Record<string, string> | null>(null);

  // 查询结果到达后初始化编辑态（仅一次；loaded 保存的是上次保存/加载的基准）
  const base = loaded ?? valuesData?.values ?? {};
  const initValues = valuesData?.values ?? {};
  if (Object.keys(values).length === 0 && Object.keys(initValues).length > 0) {
    setValues(initValues);
  }

  const dirty = Object.keys(values).some((k) => values[k] !== base[k]);

  const handleSave = async () => {
    try {
      const res = await saveM.mutateAsync(values);
      setLoaded({ ...values });
      showToast(`已保存并生效（${res.updated} 项）`, 'success');
    } catch (e) {
      showToast(`保存失败: ${e instanceof Error ? e.message : String(e)}`, 'error');
    }
  };

  const handleReset = () => {
    setValues({ ...base });
  };

  const renderField = (f: SettingsFieldMeta) => {
    const value = values[f.key] ?? '';
    switch (f.type) {
      case 'switch':
        return (
          <div className="flex items-center justify-between gap-4 rounded-lg border border-border p-3">
            <div className="min-w-0">
              <Label className="text-sm">{f.label}</Label>
              {f.description && <p className="text-xs text-muted-foreground">{f.description}</p>}
            </div>
            <Switch
              checked={value === '1'}
              disabled={f.readonly}
              onCheckedChange={(v) => setValues((p) => ({ ...p, [f.key]: v ? '1' : '0' }))}
            />
          </div>
        );
      case 'select':
        return (
          <div className="space-y-1.5">
            <Label className="text-sm">{f.label}</Label>
            <Select
              value={value || (f.options?.[0]?.[0] ?? '')}
              onValueChange={(v) => setValues((p) => ({ ...p, [f.key]: v }))}
            >
              <SelectTrigger className="w-full" disabled={f.readonly}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(f.options ?? []).map(([v, label]) => (
                  <SelectItem key={v} value={v}>{label}</SelectItem>
                ))}
              </SelectContent>
            </Select>
            {f.description && <p className="text-xs text-muted-foreground">{f.description}</p>}
          </div>
        );
      default:
        return (
          <div className="space-y-1.5">
            <Label className="text-sm">{f.label}</Label>
            <Input
              type={f.type === 'password' ? 'password' : f.type === 'number' ? 'number' : 'text'}
              value={value}
              disabled={f.readonly}
              onChange={(e) => setValues((p) => ({ ...p, [f.key]: e.target.value }))}
            />
            {f.description && <p className="text-xs text-muted-foreground">{f.description}</p>}
          </div>
        );
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold">设置</h1>
          <p className="text-sm text-muted-foreground">
            填入配置值保存后立即生效，无需重启。
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={handleReset} disabled={!dirty || saveM.isPending}>
            <RotateCcw className="size-4" /> 重置
          </Button>
          <Button size="sm" onClick={handleSave} disabled={saveM.isPending}>
            <Save className="size-4" /> {saveM.isPending ? '保存中...' : '保存并生效'}
          </Button>
        </div>
      </div>

      {!meta && (
        <div className="space-y-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <Skeleton key={i} className="h-32 w-full" />
          ))}
        </div>
      )}

      {meta && meta.groups.map((group) => {
        const fields = meta.fields.filter((f) => f.group === group);
        return (
          <Card key={group}>
            <CardHeader className="pb-3">
              <CardTitle className="text-base">{group}</CardTitle>
              <CardDescription>共 {fields.length} 项配置</CardDescription>
            </CardHeader>
            <CardContent className="grid gap-x-8 gap-y-4 md:grid-cols-2">
              {fields.map((f) => (
                <div key={f.key}>{renderField(f)}</div>
              ))}
            </CardContent>
          </Card>
        );
      })}
    </div>
  );
}
