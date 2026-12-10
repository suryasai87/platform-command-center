import { Inbox } from "lucide-react";
import { ReactNode } from "react";

/** Nothing to show (a filter matched no rows, a queue is empty). Not an error. */
export function EmptyState({ title, message, icon, action, compact = false }: {
  title: string;
  message?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
}) {
  return (
    <div className={`flex flex-col items-center justify-center rounded-lg border border-dashed border-border text-center ${compact ? "gap-1.5 p-4" : "gap-2 p-8"}`} data-testid="empty-state">
      <span className="text-muted-foreground">{icon ?? <Inbox size={compact ? 18 : 24} />}</span>
      <div className="text-ui-base font-semibold">{title}</div>
      {message && <div className="max-w-md text-ui-xs leading-relaxed text-muted-foreground">{message}</div>}
      {action}
    </div>
  );
}
