import type { Severity } from "../lib/types";

const CLS: Record<Severity, string> = {
  critical: "border-sev-critical/45 bg-sev-critical/14 text-sev-critical",
  high: "border-sev-high/45 bg-sev-high/12 text-sev-high",
  medium: "border-sev-medium/45 bg-sev-medium/12 text-sev-medium",
  low: "border-sev-low/40 bg-sev-low/10 text-sev-low",
};
const DOT: Record<Severity, string> = { critical: "bg-sev-critical", high: "bg-sev-high", medium: "bg-sev-medium", low: "bg-sev-low" };
export const SEVERITY_ORDER: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 };

/** Severity chip (critical / high / medium / low); unknown values render neutral. Optional count. */
export function SeverityBadge({ severity, count, className = "" }: { severity: Severity | string | null | undefined; count?: number; className?: string }) {
  const s = (severity ?? "").toLowerCase() as Severity;
  const known = s in CLS;
  if (!severity) return <span className="text-muted-foreground">—</span>;
  return (
    <span data-testid="severity-badge" data-severity={known ? s : "unknown"}
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2 py-px text-ui-2xs font-bold uppercase tracking-wide ${known ? CLS[s] : "border-border bg-muted text-muted-foreground"} ${className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${known ? DOT[s] : "bg-muted-foreground"}`} />
      {severity}
      {count !== undefined && <span className="font-mono">{count}</span>}
    </span>
  );
}
