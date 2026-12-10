import { motion } from "framer-motion";
import { ReactNode } from "react";
import { ago, dateTime } from "../lib/format";

export interface TimelineItem {
  id: string;
  at: string | null;
  title: ReactNode;
  detail?: ReactNode;
  actor?: string | null;
  tone?: "default" | "success" | "warning" | "danger" | "info" | "violet";
  icon?: ReactNode;
}

const DOT: Record<NonNullable<TimelineItem["tone"]>, string> = {
  default: "bg-muted-foreground", success: "bg-success", warning: "bg-warning", danger: "bg-destructive", info: "bg-info", violet: "bg-violet",
};

/** Vertical event list (alert events, request history, privilege-change timeline). Newest first is the caller's job. */
export function Timeline({ items, empty = "No events yet.", testId = "timeline" }: { items: TimelineItem[]; empty?: ReactNode; testId?: string }) {
  if (!items.length) return <div className="text-ui-xs text-muted-foreground" data-testid={testId}>{empty}</div>;
  return (
    <ol className="relative space-y-3 pl-5" data-testid={testId}>
      <span className="absolute bottom-1 left-[5px] top-1 w-px bg-border" aria-hidden="true" />
      {items.map((it, i) => (
        <motion.li key={it.id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3, ease: "easeOut", delay: Math.min(i, 10) * 0.03 }}
          className="relative" data-testid="timeline-item">
          <span className={`absolute -left-5 top-1 grid h-[11px] w-[11px] place-items-center rounded-full ring-2 ring-background ${DOT[it.tone ?? "default"]}`} aria-hidden="true" />
          <div className="flex flex-wrap items-baseline gap-x-2">
            {it.icon && <span className="text-muted-foreground">{it.icon}</span>}
            <span className="text-ui-sm font-semibold">{it.title}</span>
            {it.at && <time dateTime={it.at} title={dateTime(it.at)} className="text-ui-2xs text-muted-foreground">{ago(it.at)}</time>}
            {it.actor && <span className="font-mono text-ui-2xs text-muted-foreground">{it.actor}</span>}
          </div>
          {it.detail && <div className="mt-0.5 text-ui-xs leading-relaxed text-muted-foreground">{it.detail}</div>}
        </motion.li>
      ))}
    </ol>
  );
}
