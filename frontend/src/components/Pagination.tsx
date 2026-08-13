import {
  Pagination as PaginationRoot,
  PaginationContent,
  PaginationEllipsis,
  PaginationItem,
  PaginationLink,
  PaginationNext,
  PaginationPrevious,
} from '@/components/ui/pagination';

interface PaginationProps {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}

export default function Pagination({ total, limit, offset, onChange }: PaginationProps) {
  const totalPages = Math.ceil(total / limit);
  const currentPage = Math.floor(offset / limit) + 1;

  if (total <= 0) {
    return <p className="text-sm text-muted-foreground">共 0 条</p>;
  }

  if (totalPages <= 1) {
    return <p className="text-sm text-muted-foreground">共 {total} 条</p>;
  }

  // 生成页码列表，距离当前页过远的页码用省略号代替
  const items: Array<number | 'ellipsis'> = [];
  const delta = 2;
  for (let i = 1; i <= totalPages; i++) {
    if (i === 1 || i === totalPages || (i >= currentPage - delta && i <= currentPage + delta)) {
      items.push(i);
    } else if (items[items.length - 1] !== 'ellipsis') {
      items.push('ellipsis');
    }
  }

  return (
    <PaginationRoot className="mt-2">
      <PaginationContent>
        <PaginationItem>
          <PaginationPrevious
            text="上一页"
            onClick={() => onChange(offset - limit)}
            aria-disabled={currentPage <= 1}
            className={currentPage <= 1 ? 'pointer-events-none opacity-50' : undefined}
          />
        </PaginationItem>

        {items.map((item, i) =>
          item === 'ellipsis' ? (
            <PaginationItem key={`ellipsis-${i}`}>
              <PaginationEllipsis />
            </PaginationItem>
          ) : (
            <PaginationItem key={item}>
              <PaginationLink
                isActive={item === currentPage}
                onClick={() => onChange((item - 1) * limit)}
                className={
                  item === currentPage
                    ? 'bg-primary text-primary-foreground hover:bg-primary hover:text-primary-foreground'
                    : undefined
                }
              >
                {item}
              </PaginationLink>
            </PaginationItem>
          )
        )}

        <PaginationItem>
          <PaginationNext
            text="下一页"
            onClick={() => onChange(offset + limit)}
            aria-disabled={currentPage >= totalPages}
            className={currentPage >= totalPages ? 'pointer-events-none opacity-50' : undefined}
          />
        </PaginationItem>

        <PaginationItem className="flex items-center pl-2 text-sm text-muted-foreground">
          共 {total} 条
        </PaginationItem>
      </PaginationContent>
    </PaginationRoot>
  );
}
