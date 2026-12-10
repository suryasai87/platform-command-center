import { AlertTriangle, CheckCircle2, ExternalLink, Flame, Hash, Lock, Play, RotateCcw, ShieldCheck, ThumbsDown, ThumbsUp, XCircle } from "lucide-react";
import { ReactNode, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { ApiError, errorMessage, post } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { Drawer } from "../Drawer";
import { EmptyState } from "../EmptyState";
import { ErrorState } from "../ErrorState";
import { JsonView } from "../JsonView";
import { KeyValue } from "../KeyValue";
import { ConfirmModal, Modal } from "../Modal";
import { SeverityBadge } from "../SeverityBadge";
import { Skeleton } from "../Skeleton";
import { StatusChip } from "../StatusChip";
import { Timeline } from "../Timeline";
import { Button } from "../ui";
import { actionMeta, approverRoles, originRoute, targetSummary, writeBlocker } from "./actions";
import { Floating } from "./Floating";
import { ModeBanner, PlanView } from "./PlanView";
import type { ExecutePreview, RemediationRequest, RequestCan, RequestDetail } from "./types";

export const BREAK_GLASS_MIN = 20;
const POLL_MS = 3000;

function Section({ title, icon, children, testId }: { title: string; icon?: ReactNode; children: ReactNode; testId?: string }) {
  return (
    <section className="space-y-2" data-testid={testId}>
      <h3 className="flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">{icon}{title}</h3>
      {children}
    </section>
  );
}

function useCountdown(until: string | null): number | null {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!until) return;
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, [until]);
  if (!until) return null;
  const t = new Date(until).getTime();
  return Number.isNaN(t) ? null : Math.max(0, Math.round((t - now) / 1000));
}

/** Step 2 of execution: the server's fresh plan + one-use token; the user types the confirm word. */
function ExecuteModal({ preview, actionType, onCancel, onConfirm }: {
  preview: ExecutePreview | null;
  actionType: string;
  onCancel: () => void;
  onConfirm: (token: string) => Promise<void>;
}) {
  const word = actionMeta(actionType).confirm;
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const left = useCountdown(preview?.expires_at ?? null);
  useEffect(() => { setTyped(""); setError(null); setBusy(false); }, [preview]);
  const expired = left !== null && left <= 0;
  const live = preview?.mode === "live";
  const ready = !!preview && typed.trim() === word && !busy && !expired;
  const go = async () => {
    if (!ready || !preview) return;
    setBusy(true); setError(null);
    try { await onConfirm(preview.token); } catch (e) { setError(errorMessage(e)); } finally { setBusy(false); }
  };
  return (
    <Modal open={!!preview} onClose={busy ? () => {} : onCancel} dismissable={!busy} width={620} testId="execute-modal"
      title={live ? "Execute LIVE on the sandbox object" : "Record the dry-run execution"}
      footer={<>
        <Button onClick={onCancel} disabled={busy}>Cancel</Button>
        <Button variant={live ? "danger" : "primary"} onClick={go} disabled={!ready} data-testid="execute-confirm">
          {busy ? "Working…" : live ? "Execute LIVE" : "Record dry-run"}
        </Button>
      </>}>
      {preview && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void go(); }}>
          <ModeBanner mode={preview.mode} scopeReason={preview.plan?.scope_reason} testId="execute-mode-banner" />
          <div className="max-h-[38vh] overflow-y-auto pr-1"><PlanView plan={preview.plan} testId="execute-plan" /></div>
          <div className="flex items-center gap-2 text-ui-2xs text-muted-foreground" data-testid="token-expiry">
            <Lock size={12} /> Signed one-use token ·{" "}
            {expired ? <span className="font-semibold text-destructive">expired — close and start again</span>
              : left !== null ? <span className="font-mono">expires in {Math.floor(left / 60)}:{String(left % 60).padStart(2, "0")}</span> : "expiry unknown"}
          </div>
          <label className="block space-y-1">
            <span className="text-ui-xs font-semibold">Type <span className="font-mono text-destructive">{word}</span> to confirm</span>
            <input name="typed-confirm" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false}
              aria-label={`Type ${word} to confirm`} data-testid="execute-typed"
              className="w-full rounded-lg border border-border bg-card/60 px-3 py-2 font-mono text-ui-sm outline-none focus:border-ring" />
          </label>
          {error && (
            <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid="execute-error">
              <AlertTriangle size={14} className="mt-px shrink-0" /> {error}
            </div>
          )}
        </form>
      )}
    </Modal>
  );
}

function ResultBanner({ req }: { req: RemediationRequest }) {
  if (req.status === "executed" && req.mode !== "live") {
    return (
      <div className="flex items-start gap-2 rounded-lg border border-violet/45 bg-violet/10 px-3 py-2.5 text-ui-sm" data-testid="result-banner" data-result="dry_run">
        <CheckCircle2 size={16} className="mt-px shrink-0 text-violet" />
        <div><div className="font-bold text-violet">Dry-run — no change made</div>
          <div className="text-ui-xs text-muted-foreground">The exact calls were recorded as “would execute” {req.executed_at ? `on ${dateTime(req.executed_at)}` : ""}. Use the CLI equivalent to apply it manually if appropriate.</div></div>
      </div>
    );
  }
  if (req.status === "executed") {
    return (
      <div className="flex items-start gap-2 rounded-lg border border-success/45 bg-success/10 px-3 py-2.5 text-ui-sm" data-testid="result-banner" data-result="live">
        <CheckCircle2 size={16} className="mt-px shrink-0 text-success" />
        <div><div className="font-bold text-success">Executed LIVE on the sandbox object</div>
          <div className="text-ui-xs text-muted-foreground">{req.executed_at ? `${dateTime(req.executed_at)} · ` : ""}the poller confirms the change on its next cycle; a rollback is a new governed request.</div></div>
      </div>
    );
  }
  if (req.status === "failed") {
    return (
      <div className="flex items-start gap-2 rounded-lg border border-destructive/45 bg-destructive/10 px-3 py-2.5 text-ui-sm" data-testid="result-banner" data-result="failed">
        <XCircle size={16} className="mt-px shrink-0 text-destructive" />
        <div><div className="font-bold text-destructive">Execution failed</div><div className="text-ui-xs text-muted-foreground">See the execution log and the result below.</div></div>
      </div>
    );
  }
  if (req.status === "executing") {
    return (
      <div className="flex items-center gap-2 rounded-lg border border-violet/45 bg-violet/10 px-3 py-2.5 text-ui-sm" data-testid="result-banner" data-result="executing" role="status">
        <span className="h-2 w-2 animate-pulse rounded-full bg-violet" /> Executing{req.job_run_id ? ` (privileged job run ${req.job_run_id})` : ""} — refreshing every {POLL_MS / 1000} s…
      </div>
    );
  }
  return null;
}

export interface RequestDrawerProps {
  /** open when non-null */
  requestId: string | null;
  onClose: () => void;
  /** called after any successful write (approve / reject / cancel / execute / rollback) */
  onChanged?: (request: RemediationRequest | null) => void;
}

type Pending = "approve" | "break_glass" | "reject" | "cancel" | "rollback" | null;

/**
 * One remediation request: status, LIVE/DRY-RUN, the approval rule, approvals, plan, execution log and audit
 * entries, plus the workflow actions the server allows (`can`): approve, break-glass (justification ≥ 20 chars),
 * reject, cancel, execute (execute/preview → typed confirm → execute with the token) and rollback.
 */
export function RequestDrawer({ requestId, onClose, onChanged }: RequestDrawerProps) {
  const { me, can } = useMe();
  const [id, setId] = useState<string | null>(requestId);
  const [notice, setNotice] = useState<string | null>(null);
  useEffect(() => { setId(requestId); setNotice(null); }, [requestId]);
  const [executing, setExecuting] = useState(false);
  const res = useApi<RequestDetail>(id ? `/remediation/requests/${encodeURIComponent(id)}` : null, [], { pollMs: executing ? POLL_MS : undefined });
  const d = res.data && typeof res.data === "object" && "request" in res.data ? res.data : null;
  const req = d?.request ?? null;
  useEffect(() => { setExecuting(req?.status === "executing"); }, [req?.status]);

  const [pending, setPending] = useState<Pending>(null);
  const [preview, setPreview] = useState<ExecutePreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const kioskOrAnon = me?.kiosk ? "This deployment is read-only (kiosk mode)." : !me || me.anonymous ? "Sign in to act on requests." : null;
  const isRequester = !!me && !!req && me.email.toLowerCase() === String(req.requested_by ?? "").toLowerCase();
  const can2: RequestCan = useMemo(() => {
    if (d?.can) return d.can;
    const apr = !!req && !writeBlocker(me, can, approverRoles(req.action_type));
    return { approve: apr && !isRequester, reject: apr, cancel: isRequester || can("platform_admin"), execute: isRequester || apr, rollback: isRequester || apr };
  }, [d?.can, req, me, can, isRequester]);
  const rule = d?.approval_rule ?? null;
  const status = String(req?.status ?? "");
  const awaiting = status === "pending_approval";
  const showApprove = awaiting && can2.approve;
  const showBreakGlass = awaiting && !!rule?.allow_break_glass && (can2.approve || isRequester);
  const showReject = awaiting && can2.reject;
  const showCancel = ["draft", "pending_approval", "approved"].includes(status) && can2.cancel;
  const showExecute = status === "approved" && can2.execute;
  const showRollback = status === "executed" && can2.rollback && !req?.rolled_back_by && !!(req?.plan?.rollback?.length ?? 1);

  const done = (r: RemediationRequest | null, msg: string) => {
    setNotice(msg);
    setActionError(null);
    res.refresh();
    onChanged?.(r);
  };

  const act = async (kind: Exclude<Pending, null>, reason: string) => {
    if (!req) return;
    const base = `/remediation/requests/${encodeURIComponent(req.request_id)}`;
    if (kind === "approve" || kind === "break_glass") {
      const r = await post<RemediationRequest>(`${base}/approve`, { reason, break_glass: kind === "break_glass" });
      setPending(null);
      done(r, kind === "break_glass" ? "Break-glass approval recorded (flagged BREAK_GLASS; a post-hoc review item was opened)." : "Approval recorded.");
    } else if (kind === "reject") {
      const r = await post<RemediationRequest>(`${base}/reject`, { reason });
      setPending(null); done(r, "Request rejected — it stays on record as evidence.");
    } else if (kind === "cancel") {
      const r = await post<RemediationRequest>(`${base}/cancel`, { reason });
      setPending(null); done(r, "Request cancelled.");
    } else if (kind === "rollback") {
      const r = await post<RemediationRequest>(`${base}/rollback`, { reason });
      setPending(null);
      onChanged?.(r);
      if (r?.request_id) { setId(r.request_id); setNotice(`Rollback request ${r.request_id} created — it needs its own approval and execution.`); }
      else done(r, "Rollback request created.");
    }
  };

  const startExecute = async () => {
    if (!req) return;
    setPreviewBusy(true); setActionError(null);
    try {
      const p = await post<ExecutePreview>(`/remediation/requests/${encodeURIComponent(req.request_id)}/execute/preview`);
      setPreview(p);
    } catch (e) {
      setActionError(errorMessage(e));
    } finally {
      setPreviewBusy(false);
    }
  };

  const execute = async (token: string) => {
    if (!req) return;
    try {
      const r = await post<RemediationRequest>(`/remediation/requests/${encodeURIComponent(req.request_id)}/execute`, { token });
      setPreview(null);
      if (r?.status === "executing") setExecuting(true);
      done(r, r?.status === "executing" ? "Execution started." : r?.mode === "live" ? "Executed LIVE." : "Dry-run recorded — no change made.");
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setPreview(null);
        res.refresh();
        setActionError(`${e.detail || "Conflict"} — if the plan drifted the request is now marked stale; create a new request from the source.`);
        return;
      }
      throw e;
    }
  };

  const meta = actionMeta(req?.action_type);
  const origin = originRoute(req?.origin_type, req?.origin_id);
  const blockedTitle = kioskOrAnon ?? undefined;

  const footer = req ? (
    <>
      {showCancel && <Button onClick={() => setPending("cancel")} disabled={!!kioskOrAnon} title={blockedTitle} data-testid="req-cancel">Cancel request</Button>}
      {showReject && <Button icon={<ThumbsDown size={14} />} onClick={() => setPending("reject")} disabled={!!kioskOrAnon} title={blockedTitle} data-testid="req-reject">Reject</Button>}
      {showBreakGlass && <Button variant="danger" icon={<Flame size={14} />} onClick={() => setPending("break_glass")} disabled={!!kioskOrAnon} title={blockedTitle} data-testid="req-break-glass">Break-glass approve</Button>}
      {showApprove && <Button variant="primary" icon={<ThumbsUp size={14} />} onClick={() => setPending("approve")} disabled={!!kioskOrAnon} title={blockedTitle} data-testid="req-approve">Approve</Button>}
      {showExecute && <Button variant="cta" icon={<Play size={14} />} onClick={startExecute} disabled={!!kioskOrAnon || previewBusy} title={blockedTitle} data-testid="req-execute">{previewBusy ? "Preparing…" : req.mode === "live" ? "Execute…" : "Execute (dry-run)…"}</Button>}
      {showRollback && <Button icon={<RotateCcw size={14} />} onClick={() => setPending("rollback")} disabled={!!kioskOrAnon} title={blockedTitle} data-testid="req-rollback">Roll back…</Button>}
      {!showCancel && !showReject && !showApprove && !showBreakGlass && !showExecute && !showRollback && (
        <span className="mr-auto text-ui-2xs text-muted-foreground" data-testid="req-no-actions">
          {kioskOrAnon ?? (awaiting ? "Waiting for an approver — you cannot approve your own request at this risk level." : "No workflow action available to you on this request.")}
        </span>
      )}
    </>
  ) : undefined;

  return (
    <>
      <Drawer open={id !== null} onClose={onClose} width={700} testId="request-drawer" footer={footer}
        title={req ? meta.label : "Remediation request"}
        subtitle={req ? <span className="font-mono">{req.request_id}</span> : id ? <span className="font-mono">{id}</span> : null}>
        {res.loading && !d ? (
          <div className="space-y-3" role="status" aria-label="Loading request…"><Skeleton className="h-16 w-full" /><Skeleton className="h-28 w-full" /><Skeleton className="h-40 w-full" /></div>
        ) : res.error && !d ? (
          res.error.status === 404 ? (
            <EmptyState compact title="Request not available" message="This request does not exist, or this build's backend does not serve /api/remediation/requests yet." />
          ) : <ErrorState compact error={res.error} onRetry={res.refresh} />
        ) : !req ? (
          <EmptyState compact title="Request not available" message="The server returned no request." />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2" data-testid="request-head">
              <StatusChip status={status} />
              <StatusChip status={req.mode} label={req.mode === "live" ? "LIVE" : "DRY-RUN"} />
              <SeverityBadge severity={req.risk} />
              {req.stale && <StatusChip status="stale" tone="warning" label="STALE — plan drifted" />}
              <span className="font-mono text-ui-2xs text-muted-foreground">{req.action_type}</span>
            </div>
            {notice && <div role="status" className="rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-ui-xs" data-testid="request-notice">{notice}</div>}
            {actionError && <div role="alert" className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/8 px-3 py-2 text-ui-xs text-destructive" data-testid="request-action-error"><AlertTriangle size={14} className="mt-px shrink-0" />{actionError}</div>}
            <ResultBanner req={req} />
            {!["executed", "failed", "executing"].includes(status) && <ModeBanner mode={req.mode} scopeReason={req.scope_reason} />}

            <KeyValue columns={2} testId="request-summary" items={[
              { label: "Target", value: targetSummary(req.params), mono: true, wide: true },
              { label: "Requested by", value: req.requested_by, mono: true },
              { label: "Requested", value: req.requested_at ? <span title={dateTime(req.requested_at)}>{dateTime(req.requested_at)} · {ago(req.requested_at)}</span> : null },
              { label: "Origin", value: origin ? <Link className="inline-flex items-center gap-1 text-primary hover:underline" to={origin}>{req.origin_type} <ExternalLink size={11} /></Link> : req.origin_type },
              { label: "Executed", value: req.executed_at ? dateTime(req.executed_at) : null },
              { label: "Reason", value: req.reason, wide: true },
              ...(req.rollback_of ? [{ label: "Rolls back", value: <button type="button" className="font-mono text-primary hover:underline" onClick={() => setId(req.rollback_of!)}>{req.rollback_of}</button> }] : []),
              ...(req.rolled_back_by ? [{ label: "Rolled back by", value: <button type="button" className="font-mono text-primary hover:underline" onClick={() => setId(req.rolled_back_by!)}>{req.rolled_back_by}</button> }] : []),
            ]} />

            <Section title="Approval rule" icon={<ShieldCheck size={12} />} testId="approval-rule">
              {rule ? (
                <div className="rounded-lg border border-border p-2.5 text-ui-xs leading-relaxed">
                  <div className="flex flex-wrap items-center gap-2">
                    <span><span className="num font-semibold">{rule.approvals_required}</span> approval{rule.approvals_required === 1 ? "" : "s"} required</span>
                    <StatusChip status={rule.satisfied ? "satisfied" : "not satisfied"} tone={rule.satisfied ? "success" : "warning"} />
                  </div>
                  <div className="mt-1 text-muted-foreground">
                    {rule.allow_self ? "Self-approval allowed." : "Approver must differ from the requester."}{" "}
                    {rule.allow_break_glass ? `Break-glass self-approval allowed with a justification of at least ${BREAK_GLASS_MIN} characters (flagged BREAK_GLASS, opens a post-hoc review).` : "Break-glass is not allowed at this risk level."}
                  </div>
                </div>
              ) : <p className="text-ui-xs text-muted-foreground">No approval rule returned.</p>}
              {d!.approvals?.length ? (
                <ul className="space-y-1.5" data-testid="approvals">
                  {d!.approvals.map((a) => (
                    <li key={a.approval_id} className="flex flex-wrap items-center gap-2 rounded-lg border border-border px-2.5 py-1.5 text-ui-xs">
                      <StatusChip status={a.decision} tone={a.decision === "approve" ? "success" : "danger"} label={a.decision === "approve" ? "approved" : "rejected"} />
                      {a.break_glass && <StatusChip status="BREAK_GLASS" tone="danger" />}
                      <span className="font-mono">{a.approver}</span>
                      <span className="text-muted-foreground">{ago(a.at)}</span>
                      {a.reason && <span className="w-full text-muted-foreground">“{a.reason}”</span>}
                    </li>
                  ))}
                </ul>
              ) : <p className="text-ui-xs text-muted-foreground">No approvals yet.</p>}
            </Section>

            {req.plan && <Section title="Plan" testId="request-plan"><PlanView plan={req.plan} /></Section>}

            {req.result !== undefined && req.result !== null && (
              <Section title="Result"><JsonView value={req.result} open={2} maxHeight={220} testId="request-result" /></Section>
            )}

            <Section title="Execution log" testId="execution-log">
              {d!.execution_log?.length ? (
                <ol className="space-y-1.5">
                  {d!.execution_log.map((l) => (
                    <li key={l.log_id} className="rounded-lg border border-border p-2 text-ui-2xs" data-testid="execution-log-row">
                      <div className="flex flex-wrap items-center gap-2 font-mono">
                        <StatusChip status={l.executor} tone={l.executor === "dry_run" ? "violet" : "info"} />
                        {l.step && <span className="font-semibold">{l.step}</span>}
                        {l.method && <span className="text-info">{l.method}</span>}
                        {l.path && <span className="break-all">{l.path}</span>}
                        {l.status_code !== null && l.status_code !== undefined && <span className={l.status_code >= 400 ? "text-destructive" : "text-success"}>{l.status_code}</span>}
                        {l.latency_ms !== null && l.latency_ms !== undefined && <span className="text-muted-foreground">{l.latency_ms} ms</span>}
                        {l.job_run_id && <span className="text-muted-foreground">run {l.job_run_id}</span>}
                        <span className="ml-auto text-muted-foreground">{dateTime(l.at)}</span>
                      </div>
                      {l.response !== undefined && l.response !== null && <div className="mt-1.5"><JsonView value={l.response} open={0} maxHeight={160} /></div>}
                    </li>
                  ))}
                </ol>
              ) : <p className="text-ui-xs text-muted-foreground">Not executed yet.</p>}
            </Section>

            <Section title="Audit chain entries" icon={<Hash size={12} />} testId="request-audit">
              <Timeline empty="No audit entries returned." items={(d!.audit ?? []).map((a) => ({
                id: String(a.seq), at: a.at, actor: a.actor,
                tone: /BREAK_GLASS/i.test(a.action) ? "danger" : /reject|fail/i.test(a.action) ? "warning" : /execut/i.test(a.action) ? "violet" : "default",
                title: <span className="font-mono text-ui-xs">#{a.seq} {a.action}</span>,
                detail: a.hash ? <span className="font-mono">hash {a.hash.slice(0, 16)}… ← prev {a.prev_hash ? `${a.prev_hash.slice(0, 10)}…` : "genesis"}</span> : null,
              }))} />
              <Link to={`/audit?subject_id=${encodeURIComponent(req.request_id)}`} className="inline-flex items-center gap-1 text-ui-xs text-primary hover:underline">Open in the audit trail <ExternalLink size={11} /></Link>
            </Section>
          </div>
        )}
      </Drawer>

      <ConfirmModal open={pending === "approve"} onCancel={() => setPending(null)} onConfirm={(r) => act("approve", r)} title="Approve this request"
        message={<>You are the second pair of eyes for <span className="font-mono">{req?.action_type}</span> ({targetSummary(req?.params)}). Approval alone changes nothing; execution needs a signed token.</>}
        confirmLabel="Approve" reason={{ minLength: 5, label: "Approval note (recorded in the audit chain)" }} testId="approve-modal" />
      <ConfirmModal open={pending === "break_glass"} onCancel={() => setPending(null)} onConfirm={(r) => act("break_glass", r)} tone="danger"
        title="Break-glass self-approval"
        message={<>Break-glass bypasses the second approver. It is flagged <span className="font-mono font-bold text-destructive">BREAK_GLASS</span> in the audit chain and automatically opens a post-hoc review item. Use it only when waiting for an approver is not acceptable.</>}
        confirmLabel="Approve with break-glass" reason={{ minLength: BREAK_GLASS_MIN, label: `Justification (at least ${BREAK_GLASS_MIN} characters)`, placeholder: "Active exposure of PII to a contractor identity; approver unreachable…" }}
        testId="break-glass-modal" />
      <ConfirmModal open={pending === "reject"} onCancel={() => setPending(null)} onConfirm={(r) => act("reject", r)} tone="danger" title="Reject this request"
        confirmLabel="Reject" reason={{ minLength: 5 }} testId="reject-modal" />
      <ConfirmModal open={pending === "cancel"} onCancel={() => setPending(null)} onConfirm={(r) => act("cancel", r)} title="Cancel this request"
        confirmLabel="Cancel request" reason={{ minLength: 5 }} testId="cancel-modal" />
      <ConfirmModal open={pending === "rollback"} onCancel={() => setPending(null)} onConfirm={(r) => act("rollback", r)} title="Roll back this change"
        message={<>Creates a NEW governed request that runs the inverse calls{req?.plan?.rollback?.[0] ? <> (<span className="font-mono">{req.plan.rollback[0].method} {req.plan.rollback[0].path}</span>)</> : null}. It needs its own approval and execution.</>}
        confirmLabel="Create rollback request" reason={{ minLength: 5 }} testId="rollback-modal" />
      <ExecuteModal preview={preview} actionType={req?.action_type ?? ""} onCancel={() => setPreview(null)} onConfirm={execute} />
    </>
  );
}

/** Inline link that opens a request in the RequestDrawer (alert → request, finding → request, cert item → request). */
export function RequestLink({ requestId, label, onChanged, className = "" }: { requestId: string; label?: ReactNode; onChanged?: () => void; className?: string }) {
  const [open, setOpen] = useState(false);
  const [mounted, setMounted] = useState(false);
  return (
    <>
      <button type="button" onClick={(e) => { e.stopPropagation(); setMounted(true); setOpen(true); }} data-testid="request-link"
        className={`inline-flex items-center gap-1 font-mono text-ui-xs text-primary hover:underline ${className}`}>
        {label ?? requestId.slice(0, 12)} <ExternalLink size={11} />
      </button>
      {mounted && (
        <Floating>
          <RequestDrawer requestId={open ? requestId : null} onClose={() => setOpen(false)} onChanged={() => onChanged?.()} />
        </Floating>
      )}
    </>
  );
}
