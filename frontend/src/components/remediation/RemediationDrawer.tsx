import { motion } from "framer-motion";
import { AlertTriangle, CheckCircle2, ExternalLink, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMe } from "../../context/Me";
import { ApiError, errorMessage, post } from "../../lib/api";
import { Drawer } from "../Drawer";
import { EmptyState } from "../EmptyState";
import { KeyValue } from "../KeyValue";
import { SeverityBadge } from "../SeverityBadge";
import { Skeleton } from "../Skeleton";
import { StatusChip } from "../StatusChip";
import { Button } from "../ui";
import { actionMeta, creatorRoles, writeBlocker } from "./actions";
import { ModeBanner, PlanView } from "./PlanView";
import type { OriginType, Plan, PreviewResponse, RemediationRequest } from "./types";

export const REASON_MIN = 10;

/** Default approval policy (contracts/actions.md; admin-editable — the request shows the rule actually applied). */
export function approvalHint(risk: string | null | undefined): string {
  switch (risk) {
    case "critical":
    case "high":
      return "Default policy: a second approver (not you) holding approver or platform admin must approve before it can run.";
    case "medium":
      return "Default policy: a second approver, or break-glass self-approval with a written justification (≥ 20 characters, flagged BREAK_GLASS and reviewed afterwards).";
    case "low":
      return "Default policy: self-approval is allowed.";
    default:
      return "The approval rule is applied by the server when the request is created.";
  }
}

function paramValue(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  if (Array.isArray(v)) return v.join(", ");
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

export interface RemediationDrawerProps {
  open: boolean;
  onClose: () => void;
  origin_type: OriginType | string;
  origin_id?: string | null;
  action_type: string;
  params: Record<string, unknown>;
  /** title override (defaults to the action label) */
  label?: string;
  /** called once the request exists */
  onCreated?: (request: RemediationRequest) => void;
  /** "Open request" in the success panel (RemediateButton swaps this drawer for the RequestDrawer) */
  onOpenRequest?: (requestId: string) => void;
}

/**
 * Plan → reason → request. Calls POST /api/remediation/preview on open (the ONE canonical plan: exact calls,
 * rollback, CLI, blast radius, risk, LIVE vs DRY-RUN + scope reason), collects a reason and creates the request with
 * POST /api/remediation/requests. Nothing on the platform changes here — execution needs approval + a signed token.
 */
export function RemediationDrawer({ open, onClose, origin_type, origin_id, action_type, params, label, onCreated, onOpenRequest }: RemediationDrawerProps) {
  const { me, can } = useMe();
  const meta = actionMeta(action_type);
  const paramsKey = JSON.stringify(params ?? {});
  const [plan, setPlan] = useState<Plan | null>(null);
  const [planErr, setPlanErr] = useState<ApiError | Error | null>(null);
  const [loading, setLoading] = useState(false);
  const [tick, setTick] = useState(0);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [existingId, setExistingId] = useState<string | null>(null);
  const [created, setCreated] = useState<RemediationRequest | null>(null);

  useEffect(() => {
    if (!open) return;
    setReason(""); setError(null); setCreated(null); setExistingId(null);
  }, [open, action_type, paramsKey]);

  useEffect(() => {
    if (!open) return;
    let alive = true;
    setLoading(true); setPlanErr(null); setPlan(null);
    post<PreviewResponse>("/remediation/preview", { action_type, params: JSON.parse(paramsKey) })
      .then((r) => { if (alive) setPlan(r?.plan ?? null); })
      .catch((e) => { if (alive) setPlanErr(e instanceof Error ? e : new Error(String(e))); })
      .finally(() => { if (alive) setLoading(false); });
    return () => { alive = false; };
  }, [open, action_type, paramsKey, tick]);

  const blocker = writeBlocker(me, can, creatorRoles(action_type));
  const reasonOk = reason.trim().length >= REASON_MIN;
  const isReview = action_type === "submit_for_review";
  const ready = !!plan && reasonOk && !blocker && !busy && !created;
  const items = useMemo(() => Object.entries(JSON.parse(paramsKey) as Record<string, unknown>).map(([k, v]) => ({
    label: k.replace(/_/g, " "), value: paramValue(v), mono: true,
  })), [paramsKey]);

  const submit = async () => {
    if (!ready) return;
    setBusy(true); setError(null); setExistingId(null);
    const p = JSON.parse(paramsKey) as Record<string, unknown>;
    if (isReview && !p.note) p.note = reason.trim();
    try {
      const req = await post<RemediationRequest>("/remediation/requests", {
        origin_type, origin_id: origin_id ?? null, action_type, params: p, reason: reason.trim(),
      });
      setCreated(req);
      onCreated?.(req);
    } catch (e) {
      setError(errorMessage(e));
      if (e instanceof ApiError && e.status === 409 && e.body && typeof e.body === "object") {
        const b = e.body as Record<string, unknown>;
        const id = (b.request_id ?? b.existing_request_id) as string | undefined;
        if (id) setExistingId(String(id));
      }
    } finally {
      setBusy(false);
    }
  };

  const notDeployed = planErr instanceof ApiError && (planErr.status === 404 || planErr.status === 405);

  return (
    <Drawer open={open} onClose={busy ? () => {} : onClose} width={640} testId="remediation-drawer"
      title={label ?? meta.label}
      subtitle={<>Plan → reason → request. Nothing changes until the request is approved and executed with a signed one-use token.</>}
      footer={created ? (
        <>
          <Button onClick={onClose}>Close</Button>
          {onOpenRequest
            ? <Button variant="primary" onClick={() => onOpenRequest(created.request_id)} data-testid="open-created-request">Open request</Button>
            : <Link to={`/remediation/${encodeURIComponent(created.request_id)}`} className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3.5 py-2 text-ui-sm font-semibold text-primary-foreground">Open request</Link>}
        </>
      ) : (
        <>
          <Button onClick={onClose} disabled={busy}>Cancel</Button>
          <Button variant="cta" onClick={submit} disabled={!ready} data-testid="remediation-submit" title={blocker ?? (!reasonOk ? `Give a reason (≥ ${REASON_MIN} characters)` : undefined)}>
            {busy ? "Creating…" : isReview ? "Open review" : "Submit for approval"}
          </Button>
        </>
      )}>
      <div className="space-y-4">
        <section className="rounded-lg border border-border p-3">
          <div className="mb-2 flex flex-wrap items-center gap-2 text-ui-xs">
            <span className="font-mono text-muted-foreground">{action_type}</span>
            <span className="text-muted-foreground">·</span>
            <span className="text-muted-foreground">origin</span>
            <span className="font-mono">{origin_type}{origin_id ? `:${origin_id.length > 18 ? `${origin_id.slice(0, 18)}…` : origin_id}` : ""}</span>
          </div>
          {items.length ? <KeyValue items={items} columns={2} testId="remediation-params" /> : <p className="text-ui-xs text-muted-foreground">No parameters.</p>}
        </section>

        {loading && (
          <div className="space-y-2" role="status" aria-label="Computing the plan…">
            <Skeleton className="h-14 w-full" />
            <Skeleton className="h-20 w-full" />
            <Skeleton className="h-10 w-2/3" />
          </div>
        )}
        {!loading && planErr && (notDeployed ? (
          <EmptyState compact icon={<Lock size={18} />} title="Remediation service not available yet"
            message="This build's backend does not serve POST /api/remediation/preview, so no plan can be computed and no request can be created. Nothing was changed." />
        ) : (
          <div role="alert" className="space-y-2 rounded-lg border border-destructive/40 bg-destructive/8 p-3 text-ui-xs" data-testid="plan-error">
            <div className="flex items-start gap-2 text-destructive"><AlertTriangle size={14} className="mt-px shrink-0" /> The plan could not be computed: {errorMessage(planErr)}</div>
            <Button size="sm" icon={<RefreshCw size={12} />} onClick={() => setTick((t) => t + 1)}>Retry</Button>
          </div>
        ))}
        {!loading && plan && (
          <>
            <ModeBanner mode={plan.mode} scopeReason={plan.scope_reason} />
            <div className="flex items-start gap-2 rounded-lg border border-border bg-muted/30 px-3 py-2 text-ui-xs leading-relaxed" data-testid="approval-hint">
              <ShieldCheck size={14} className="mt-px shrink-0 text-info" />
              <span><SeverityBadge severity={plan.risk} className="mr-1.5" />{approvalHint(plan.risk)}</span>
            </div>
            <PlanView plan={plan} />
          </>
        )}

        {created ? (
          <motion.div initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35, ease: "easeOut" }}
            className="rounded-lg border border-success/40 bg-success/10 p-3 text-ui-sm" data-testid="request-created" role="status">
            <div className="flex items-center gap-2 font-bold text-success"><CheckCircle2 size={16} /> {isReview ? "Review opened" : "Request created"}</div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-ui-xs">
              <span className="font-mono">{created.request_id}</span>
              <StatusChip status={created.status} />
              {created.mode && <StatusChip status={created.mode} label={created.mode === "live" ? "LIVE" : "DRY-RUN"} />}
            </div>
            <p className="mt-1.5 text-ui-xs text-muted-foreground">
              {isReview ? "Assigned to the review queue. No platform change is requested." : "Nothing has been changed yet — it now needs approval, then execution with a signed one-use token."}
            </p>
          </motion.div>
        ) : (
          <section className="space-y-1.5">
            <label className="block space-y-1">
              <span className="text-ui-xs font-semibold">Reason (recorded in the request and the audit chain)</span>
              <textarea name="remediation-reason" value={reason} onChange={(e) => setReason(e.target.value)} rows={3}
                placeholder="Why this change is needed — e.g. least privilege: contractor bot must not hold MANAGE on PII."
                data-testid="remediation-reason" disabled={!!blocker}
                className="w-full rounded-lg border border-border bg-card/60 px-3 py-2 text-ui-sm outline-none focus:border-ring disabled:opacity-60" />
              <span className="text-ui-2xs text-muted-foreground">At least {REASON_MIN} characters ({reason.trim().length}).</span>
            </label>
            {blocker && (
              <div className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-3 py-2 text-ui-xs" data-testid="remediation-blocker">
                <Lock size={13} className="mt-px shrink-0 text-warning" /> <span>You can review the plan, but cannot create the request: {blocker}</span>
              </div>
            )}
            {error && (
              <div role="alert" className="space-y-1.5 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid="remediation-error">
                <div className="flex items-start gap-2"><AlertTriangle size={14} className="mt-px shrink-0" /> {error}</div>
                {existingId && (onOpenRequest
                  ? <Button size="sm" onClick={() => onOpenRequest(existingId)}>Open the existing request</Button>
                  : <Link className="inline-flex items-center gap-1 font-semibold underline" to={`/remediation/${encodeURIComponent(existingId)}`}>Open the existing request <ExternalLink size={11} /></Link>)}
              </div>
            )}
          </section>
        )}
      </div>
    </Drawer>
  );
}
