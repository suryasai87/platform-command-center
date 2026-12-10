import { RefreshCw, TriangleAlert } from "lucide-react";

/** A request failed. Reads normally degrade instead of failing, so this mostly means the backend is unreachable. */
export function ErrorState({ error, title = "This panel could not load", onRetry, compact = false }: {
  error: unknown;
  title?: string;
  onRetry?: () => void;
  compact?: boolean;
}) {
  const msg = error instanceof Error ? error.message : typeof error === "string" ? error : "Unknown error";
  return (
    <div role="alert" data-testid="error-state"
      className={`flex flex-col items-center justify-center gap-2 rounded-lg border border-destructive/40 bg-destructive/8 text-center ${compact ? "p-4" : "p-8"}`}>
      <TriangleAlert size={compact ? 18 : 24} className="text-destructive" />
      <div className="text-ui-base font-semibold">{title}</div>
      <div className="max-w-lg text-ui-xs leading-relaxed text-muted-foreground">{msg}</div>
      {onRetry && (
        <button onClick={onRetry} className="mt-1 inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">
          <RefreshCw size={13} /> Retry
        </button>
      )}
    </div>
  );
}
