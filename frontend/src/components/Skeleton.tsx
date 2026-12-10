/** Shimmering placeholder block. */
export function Skeleton({ className = "h-4 w-full" }: { className?: string }) {
  return <div className={`skeleton rounded-md ${className}`} aria-hidden="true" data-testid="skeleton" />;
}

/** A row of KPI-tile placeholders. */
export function SkeletonTiles({ count = 4 }: { count?: number }) {
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" role="status" aria-label="Loading data…">
      {Array.from({ length: count }).map((_, i) => <Skeleton key={i} className="h-[104px] w-full rounded-xl" />)}
    </div>
  );
}

/** Card-sized placeholder with a title bar and N lines. */
export function SkeletonCard({ lines = 4, className = "" }: { lines?: number; className?: string }) {
  return (
    <div className={`glass rounded-xl p-4 ${className}`} role="status" aria-label="Loading data…">
      <Skeleton className="mb-4 h-4 w-1/3" />
      <div className="space-y-2.5">
        {Array.from({ length: lines }).map((_, i) => <Skeleton key={i} className={`h-3 ${i % 3 === 2 ? "w-2/3" : "w-full"}`} />)}
      </div>
    </div>
  );
}
