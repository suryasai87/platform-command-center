import { Bell } from "lucide-react";
import { Link } from "react-router-dom";
import { useApi } from "../hooks/useApi";
import type { AlertsSummary } from "../lib/types";

export const ALERTS_POLL_MS = 30_000;

/** Open-alert count for the bell: `open`, else the sum of `by_severity`. */
export function openCount(s: AlertsSummary | null | undefined): { open: number; critical: number } {
  if (!s || typeof s !== "object") return { open: 0, critical: 0 };
  const sev = s.by_severity ?? {};
  const open = typeof s.open === "number" ? s.open : Object.values(sev).reduce((a, b) => a + (typeof b === "number" ? b : 0), 0);
  const critical = typeof s.critical === "number" ? s.critical : typeof sev.critical === "number" ? sev.critical : 0;
  return { open, critical };
}

/** Alerts bell: polls GET /api/alerts/summary every 30 s (backend-workflow); 404 / empty / error → no badge. */
export function AlertsBell() {
  const res = useApi<AlertsSummary>("/alerts/summary", [], { pollMs: ALERTS_POLL_MS });
  const { open, critical } = res.error ? { open: 0, critical: 0 } : openCount(res.data);
  const label = open ? `Alerts: ${open} open${critical ? ` (${critical} critical)` : ""}` : "Alerts";
  return (
    <Link to="/security/alerts" aria-label={label} title={label} data-testid="alerts-bell"
      className="relative grid h-8 w-8 place-items-center rounded-lg border border-border hover:bg-accent">
      <Bell size={15} />
      {open > 0 && (
        <span data-testid="alerts-badge" data-critical={critical > 0 ? "true" : "false"}
          className={`absolute -right-1.5 -top-1.5 grid h-[18px] min-w-[18px] place-items-center rounded-full px-1 font-mono text-[10px] font-bold text-white ring-2 ring-background ${critical > 0 ? "bg-sev-critical" : "bg-sev-high"}`}>
          {open > 99 ? "99+" : open}
          {critical > 0 && <span className="absolute inset-0 rounded-full bg-sev-critical/60 [animation:pulse-ring_1.6s_ease-out_infinite]" aria-hidden="true" />}
        </span>
      )}
    </Link>
  );
}
