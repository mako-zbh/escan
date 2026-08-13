export function formatDateTime(iso: string | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return d.toLocaleString('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatShortDate(iso: string | null): string {
  if (!iso) return '-';
  const d = new Date(iso);
  return d.toLocaleString('zh-CN', {
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function truncate(str: string, len = 60): string {
  if (!str) return '';
  return str.length > len ? str.slice(0, len) + '...' : str;
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/** 严重度 → Tailwind 徽章样式（与 shadcn Badge 组合使用） */
export function severityBadgeClass(severity: string | null): string {
  switch (severity?.toLowerCase()) {
    case 'critical': return 'border-red-500/30 bg-red-500/15 text-red-400';
    case 'high': return 'border-orange-500/30 bg-orange-500/15 text-orange-400';
    case 'medium': return 'border-yellow-500/30 bg-yellow-500/15 text-yellow-400';
    case 'low': return 'border-blue-500/30 bg-blue-500/15 text-blue-400';
    case 'info': return 'border-slate-500/30 bg-slate-500/15 text-slate-400';
    default: return 'border-border bg-muted/50 text-muted-foreground';
  }
}

export function severityColor(severity: string | null): string {
  switch (severity?.toLowerCase()) {
    case 'critical': return '#dc2626';
    case 'high': return '#ea580c';
    case 'medium': return '#ca8a04';
    case 'low': return '#2563eb';
    case 'info': return '#6b7280';
    default: return '#9ca3af';
  }
}
