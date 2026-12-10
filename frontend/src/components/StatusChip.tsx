export type Tone = "success" | "warning" | "danger" | "info" | "neutral" | "violet" | "primary";

const TONE: Record<Tone, string> = {
  success: "bg-success/12 text-success border-success/35",
  warning: "bg-warning/12 text-warning border-warning/40",
  danger: "bg-destructive/12 text-destructive border-destructive/40",
  info: "bg-info/12 text-info border-info/35",
  neutral: "bg-muted text-muted-foreground border-border",
  violet: "bg-violet/15 text-violet border-violet/40",
  primary: "bg-primary/12 text-primary border-primary/40",
};

// Workflow / alert / finding / coverage / job statuses → tone. Anything else is neutral unless a tone is passed.
const AUTO: Record<string, Tone> = {
  // alerts + findings
  OPEN: "danger", ACKNOWLEDGED: "warning", IN_REVIEW: "info", REMEDIATING: "violet", REMEDIATED: "success",
  DISMISSED: "neutral", FALSE_POSITIVE: "neutral", ACCEPTED_RISK: "warning",
  // remediation requests
  DRAFT: "neutral", PENDING_APPROVAL: "warning", APPROVED: "info", REJECTED: "danger", CANCELLED: "neutral",
  EXPIRED: "neutral", EXECUTING: "violet", EXECUTED: "success", FAILED: "danger", ROLLED_BACK: "warning", CLOSED: "neutral",
  DRY_RUN: "violet", LIVE: "success",
  // coverage + health + jobs
  PARTIAL: "warning", NOT_AVAILABLE: "neutral", OK: "success", SUCCESS: "success",
  RUNNING: "success", READY: "success", STOPPED: "neutral", TERMINATED: "neutral", PENDING: "info",
  // certifications
  ACTIVE: "info", PENDING_REVIEW: "warning", KEEP: "success", REVOKE: "danger", MODIFY: "warning",
};

/** Small status chip; tone auto-derived from common statuses (OPEN, PENDING_APPROVAL, EXECUTED, PARTIAL, …). */
export function StatusChip({ status, tone, label, className = "" }: { status: string | null | undefined; tone?: Tone; label?: string; className?: string }) {
  if (!status) return <span className="text-muted-foreground">—</span>;
  const t = tone ?? AUTO[status.toUpperCase()] ?? "neutral";
  return (
    <span data-testid="status-chip" data-tone={t}
      className={`inline-flex items-center whitespace-nowrap rounded-full border px-2 py-px text-ui-2xs font-bold uppercase tracking-wide ${TONE[t]} ${className}`}>
      {label ?? status.replace(/_/g, " ")}
    </span>
  );
}
