import { Input } from '@/components/ui/input';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { X } from 'lucide-react';

interface TemplateCategoryOption {
  category: string;
  count: number;
}

interface FilterBarProps {
  search: string;
  severity: string;
  hasIcp: string;
  onSearchChange: (value: string) => void;
  onSeverityChange: (value: string) => void;
  onHasIcpChange: (value: string) => void;
  /** 模板库专用：系统类型（tags 自动分类）筛选，不传则不显示 */
  category?: string;
  onCategoryChange?: (value: string) => void;
  categories?: TemplateCategoryOption[];
}

const SEVERITY_OPTIONS = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
];

const ICP_OPTIONS = [
  { value: '', label: '全部' },
  { value: '1', label: '有备案' },
  { value: '0', label: '无备案' },
];

export default function FilterBar({
  search,
  severity,
  hasIcp,
  onSearchChange,
  onSeverityChange,
  onHasIcpChange,
  category,
  onCategoryChange,
  categories,
}: FilterBarProps) {
  const hasFilter =
    search !== '' || severity !== '' || hasIcp !== '' || (category ?? '') !== '';

  const clearFilters = () => {
    onSearchChange('');
    onSeverityChange('');
    onHasIcpChange('');
    onCategoryChange?.('');
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Input
        type="text"
        placeholder="搜索名称..."
        value={search}
        onChange={e => onSearchChange(e.target.value)}
        className="w-56"
      />

      {categories && onCategoryChange && (
        <Select value={category ?? ''} onValueChange={onCategoryChange}>
          <SelectTrigger className="w-40">
            <SelectValue placeholder="全部分类" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="">全部分类</SelectItem>
            {categories.map(c => (
              <SelectItem key={c.category} value={c.category}>
                {c.category} ({c.count})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      )}

      <Select value={severity} onValueChange={onSeverityChange}>
        <SelectTrigger className="w-36">
          <SelectValue placeholder="全部级别" />
        </SelectTrigger>
        <SelectContent>
          {SEVERITY_OPTIONS.map(opt => (
            <SelectItem key={opt.value} value={opt.value}>
              {opt.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Select value={hasIcp} onValueChange={onHasIcpChange}>
        <SelectTrigger className="w-32">
          <SelectValue placeholder="全部" />
        </SelectTrigger>
        <SelectContent>
          {ICP_OPTIONS.map(opt => (
            <SelectItem key={opt.value} value={opt.value}>
              {opt.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>

      <Button
        type="button"
        variant="ghost"
        size="sm"
        onClick={clearFilters}
        disabled={!hasFilter}
      >
        <X className="size-4" />
        清除
      </Button>
    </div>
  );
}
