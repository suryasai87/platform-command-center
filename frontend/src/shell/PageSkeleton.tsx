import { Skeleton, SkeletonCard, SkeletonTiles } from "../components/Skeleton";

/** Route-level loading state while a lazy page chunk downloads. */
export function PageSkeleton() {
  return (
    <div className="space-y-5" role="status" aria-label="Loading data…" data-testid="page-skeleton">
      <div className="space-y-2"><Skeleton className="h-7 w-64" /><Skeleton className="h-4 w-[28rem] max-w-full" /></div>
      <SkeletonTiles count={4} />
      <div className="grid gap-4 lg:grid-cols-2"><SkeletonCard lines={6} /><SkeletonCard lines={6} /></div>
    </div>
  );
}
