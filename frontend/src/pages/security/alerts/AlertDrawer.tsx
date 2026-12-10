import { CheckCheck, Clock, MessageSquarePlus, UserPlus, XCircle } from "lucide-react";
import { ReactNode, useState } from "react";
import { Button, ConfirmModal, Drawer, EmptyState, ErrorState, JsonView, KeyValue, SeverityBadge, Skeleton, StatusChip, Timeline } from "../../../components";
import type { TimelineItem } from "../../../components";
import { RemediateButton, RequestLink } from "../../../components/remediation";
import { useMe } from "../../../context/Me";
import { useApi } from "../../../hooks/useApi";
import { errorMessage, post } from "../../../lib/api";
import { ago, dateTime, humanize } from "../../../lib/format";
import { isUnavailable, PrincipalLink, SandboxBadge, SecurableLink, useSecWrite } from "../shared";
import type { AlertDetail, AlertEvent } from "../types";

const PENDING = "pending audit correlation";

function Pending({ testId }: { testId?: string }) {
  return (
    <span className="inline-flex items-center gap-1 rounded-full border border-dashed border-warning/50 px-2 py-px text-ui-2xs italic text-warning" data-testid={testId}
      title="The fast-lane poller saw the change; the audit job fills actor / event time / event id from system.access.audit later.">
      <Clock size={10} /> {PENDING}
    </span>
  );
}

function eventTone(kind: string): TimelineItem["tone"] {
  return kind === "created" ? "danger" : kind === "enriched" ? "info" : kind === "status" ? "warning" : kind === "linked_request" ? "violet" : kind === "notified" ? "success" : "default";
}

function eventDetail(e: AlertEvent): ReactNode {
  const d = e.detail;
  if (!d) return null;
  if (typeof d === "string") return d;
  if (typeof d === "object") {
    const o = d as Record<string, unknown>;
    if (typeof o.text === "string") return `“${o.text}”`;
    if (typeof o.status === "string") return <>→ <span className="font-mono">{o.status}</span>{o.note ? <> · “{String(o.note)}”</> : null}</>;
    if (typeof o.request_id === "string") return <span className="font-mono">request {o.request_id}</span>;
    return <span className="font-mono">{JSON.stringify(o).slice(0, 220)}</span>;
  }
  return String(d);
}

type Triage = "acknowledged" | "dismissed" | "false_positive" | "open" | null;

/** One alert: identity, resource, exact privilege, actor, time, permission source, risk class, impact, evidence,
 * timeline, related events and the suggested remediation actions — plus triage (ack / dismiss / assign / comment). */
export function AlertDrawer({ alertId, onClose, onChanged }: { alertId: string | null; onClose: () => void; onChanged?: () => void }) {
  const res = useApi<AlertDetail>(alertId ? `/alerts/${encodeURIComponent(alertId)}` : null);
  const d = res.data && typeof res.data === "object" && "alert" in res.data ? res.data : null;
  const a = d?.alert ?? null;
  const { me } = useMe();
  const blocker = useSecWrite(a?.category === "cost" ? ["finops_admin"] : ["security_admin"]);
  const [triage, setTriage] = useState<Triage>(null);
  const [assignOpen, setAssignOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const changed = (text: string) => { setMsg({ ok: true, text }); res.refresh(); onChanged?.(); };
  const base = alertId ? `/alerts/${encodeURIComponent(alertId)}` : "";

  const setStatus = async (status: string, note: string) => {
    await post(`${base}/status`, { status, note });
    setTriage(null);
    changed(`Status set to ${status.replace(/_/g, " ")}.`);
  };
  const sendComment = async () => {
    if (!comment.trim()) return;
    setBusy(true); setMsg(null);
    try { await post(`${base}/comment`, { text: comment.trim() }); setComment(""); changed("Comment added."); }
    catch (e) { setMsg({ ok: false, text: errorMessage(e) }); } finally { setBusy(false); }
  };
  const assign = async () => {
    if (!/^[^@\s]+@[^@\s]+$/.test(email.trim())) { setMsg({ ok: false, text: "Enter a valid email address." }); return; }
    setBusy(true); setMsg(null);
    try { await post(`${base}/assign`, { email: email.trim() }); setAssignOpen(false); setEmail(""); changed("Assigned."); }
    catch (e) { setMsg({ ok: false, text: errorMessage(e) }); } finally { setBusy(false); }
  };

  const fastLane = a?.source === "fast_lane";
  const closed = a ? ["remediated", "dismissed", "false_positive"].includes(a.status) : false;
  const related = d?.related ?? {};
  const events = [...(d?.events ?? [])].sort((x, y) => String(y.at).localeCompare(String(x.at)));

  return (
    <>
      <Drawer open={alertId !== null} onClose={onClose} width={720} testId="alert-drawer"
        title={a ? a.title : "Alert"}
        subtitle={a ? <span className="flex flex-wrap items-center gap-2"><span className="font-mono">{a.alert_id}</span>{a.rule_id && <span className="font-mono">· {a.rule_id}</span>}</span> : null}
        footer={a ? (
          <>
            {blocker && <span className="mr-auto text-ui-2xs text-muted-foreground" data-testid="triage-blocker">{blocker}</span>}
            {a.status === "open" && <Button icon={<CheckCheck size={14} />} disabled={!!blocker} title={blocker ?? undefined} onClick={() => setTriage("acknowledged")} data-testid="alert-ack">Acknowledge</Button>}
            {!closed && <Button icon={<XCircle size={14} />} disabled={!!blocker} title={blocker ?? undefined} onClick={() => setTriage("dismissed")} data-testid="alert-dismiss">Dismiss</Button>}
            {!closed && <Button disabled={!!blocker} title={blocker ?? undefined} onClick={() => setTriage("false_positive")} data-testid="alert-fp">False positive</Button>}
            {closed && a.status !== "remediated" && <Button disabled={!!blocker} onClick={() => setTriage("open")} data-testid="alert-reopen">Reopen</Button>}
          </>
        ) : undefined}>
        {res.loading && !d ? (
          <div className="space-y-3" role="status" aria-label="Loading alert…"><Skeleton className="h-24 w-full" /><Skeleton className="h-40 w-full" /></div>
        ) : res.error && !d ? (
          isUnavailable(res.error) ? <EmptyState compact title="Alert not available" message="This alert does not exist, or this build's backend does not serve /api/alerts yet." />
            : <ErrorState compact error={res.error} onRetry={res.refresh} />
        ) : !a ? null : (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2" data-testid="alert-head">
              <SeverityBadge severity={a.severity} />
              <StatusChip status={a.status} />
              <StatusChip status={a.category} tone={a.category === "cost" ? "info" : "primary"} />
              <StatusChip status={a.source} tone="neutral" label={a.source.replace(/_/g, " ")} />
              <SandboxBadge on={a.is_sandbox} />
              {a.assignee && <span className="text-ui-2xs text-muted-foreground">assigned to <span className="font-mono text-foreground">{a.assignee}</span></span>}
            </div>
            {msg && <div role={msg.ok ? "status" : "alert"} className={`rounded-lg border px-3 py-2 text-ui-xs ${msg.ok ? "border-success/40 bg-success/10" : "border-destructive/40 bg-destructive/8 text-destructive"}`} data-testid="alert-msg">{msg.text}</div>}

            <KeyValue columns={2} testId="alert-facts" items={[
              { label: "Identity", value: a.identity ? <span data-testid="alert-identity"><PrincipalLink principalKey={a.identity.includes(":") ? a.identity : `${a.identity_type === "GROUP" ? "GROUP" : a.identity_type === "SERVICE_PRINCIPAL" ? "SP" : "USER"}:${a.identity}`} label={a.identity.replace(/^(USER|GROUP|SP|UNKNOWN):/, "")} /> {a.identity_type && <span className="text-ui-2xs text-muted-foreground">({humanize(a.identity_type)})</span>}</span> : null },
              { label: "Affected resource", value: a.resource ? <span data-testid="alert-resource"><span className="mr-1 text-ui-2xs text-muted-foreground">{a.resource_type}</span><SecurableLink type={a.resource_type} name={a.resource} /></span> : null },
              { label: "Exact privilege", value: a.privilege ? <span className="font-mono font-bold text-db-lava" data-testid="alert-privilege">{a.privilege}</span> : null },
              { label: "Granting actor", value: a.granting_actor ? <span className="font-mono" data-testid="alert-actor">{a.granting_actor}</span> : fastLane || !a.granting_actor ? <Pending testId="alert-actor" /> : null },
              { label: "Event time", value: a.event_time ? <span data-testid="alert-time">{dateTime(a.event_time)}</span> : <Pending testId="alert-time" /> },
              { label: "Detected", value: <span data-testid="alert-detected">{dateTime(a.detected_at)} · {ago(a.detected_at)}</span> },
              { label: "Permission source", value: a.permission_source ? <span data-testid="alert-perm-source">{a.permission_source}</span> : null },
              { label: "Risk class", value: a.risk_class ? <span data-testid="alert-risk-class">{humanize(a.risk_class)}</span> : null },
              { label: "Potential impact", value: a.impact ? <span data-testid="alert-impact">{a.impact}</span> : null, wide: true },
            ]} />

            <section className="space-y-2" data-testid="suggested-actions">
              <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Suggested actions</h3>
              {d!.request && (
                <div className="flex flex-wrap items-center gap-2 rounded-lg border border-violet/40 bg-violet/8 px-3 py-2 text-ui-xs" data-testid="alert-request">
                  Linked request <RequestLink requestId={d!.request.request_id} onChanged={res.refresh} /> <StatusChip status={d!.request.status} />
                  <StatusChip status={d!.request.mode} label={d!.request.mode === "live" ? "LIVE" : "DRY-RUN"} />
                </div>
              )}
              {!d!.request && a.request_id && (
                <div className="text-ui-xs">Linked request <RequestLink requestId={a.request_id} onChanged={res.refresh} /></div>
              )}
              <div className="flex flex-wrap gap-2">
                {(d!.suggested_actions ?? []).map((s, i) => (
                  <RemediateButton key={`${s.action_type}-${i}`} origin_type="alert" origin_id={a.alert_id} action_type={s.action_type} params={s.params}
                    label={s.label} mode={s.mode} variant={i === 0 && a.severity === "critical" ? "cta" : "secondary"} size="md" onChanged={() => { res.refresh(); onChanged?.(); }}
                    testId={`suggested-${s.action_type}`} />
                ))}
                <RemediateButton origin_type="alert" origin_id={a.alert_id} action_type="submit_for_review" params={{ subject_type: "alert", subject: a.alert_id }}
                  label="Submit for review" size="md" variant="ghost" onChanged={() => { res.refresh(); onChanged?.(); }} testId="suggested-review" />
              </div>
              {!(d!.suggested_actions ?? []).length && <p className="text-ui-xs text-muted-foreground">No direct remediation is suggested for this alert — triage it or submit it for review.</p>}
            </section>

            <section className="space-y-2">
              <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Evidence</h3>
              <JsonView value={a.evidence ?? {}} open={2} maxHeight={260} testId="alert-evidence" />
            </section>

            <section className="space-y-2" data-testid="related-events">
              <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Related events</h3>
              {(related.privilege_events ?? []).length || (related.perm_changes ?? []).length ? (
                <ul className="space-y-1.5">
                  {(related.privilege_events ?? []).map((e) => (
                    <li key={e.event_id} className="rounded-lg border border-border px-2.5 py-1.5 text-ui-xs" data-testid="related-privilege-event">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusChip status={e.change_kind} tone={e.is_sensitive ? "danger" : "neutral"} />
                        <span className="font-mono">{e.service_name}.{e.action_name}</span>
                        <span className="text-muted-foreground">{dateTime(e.event_time)}</span>
                        {e.status_code && e.status_code >= 400 && <StatusChip status={`HTTP ${e.status_code}`} tone="warning" label={`denied ${e.status_code}`} />}
                      </div>
                      <div className="mt-0.5 text-muted-foreground">actor <span className="font-mono text-foreground">{e.actor ?? "—"}</span> → <span className="font-mono text-foreground">{e.target_principal ?? "—"}</span> on <span className="font-mono">{e.securable ?? "—"}</span></div>
                    </li>
                  ))}
                  {(related.perm_changes ?? []).map((c) => (
                    <li key={c.change_id} className="rounded-lg border border-border px-2.5 py-1.5 text-ui-xs" data-testid="related-perm-change">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusChip status={c.change_type} tone={c.change_type === "ADDED" ? "warning" : "success"} />
                        <span className="font-mono">{c.domain}</span><span className="font-mono font-semibold">{c.privilege}</span>
                        <span className="text-muted-foreground">snapshot diff · {dateTime(c.detected_at)}</span>
                      </div>
                      <div className="mt-0.5 text-muted-foreground">{c.principal_name ?? c.principal_key} on <span className="font-mono">{c.securable}</span>{c.actor ? <> · actor <span className="font-mono">{c.actor}</span></> : null}</div>
                    </li>
                  ))}
                </ul>
              ) : <p className="text-ui-xs text-muted-foreground">No correlated audit events or snapshot diffs yet{fastLane ? " — the audit job correlates fast-lane alerts on its next run." : "."}</p>}
            </section>

            <section className="space-y-2">
              <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Timeline</h3>
              <Timeline testId="alert-timeline" items={events.map((e, i) => ({ id: `${e.at}-${i}`, at: e.at, actor: e.actor, tone: eventTone(e.kind), title: humanize(e.kind), detail: eventDetail(e) }))} />
            </section>

            <section className="space-y-2 rounded-lg border border-border p-3" data-testid="alert-collab">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Assign & comment</h3>
                <Button size="sm" icon={<UserPlus size={12} />} disabled={!!blocker} onClick={() => { setAssignOpen((o) => !o); setEmail(me?.email ?? ""); }} data-testid="alert-assign">Assign…</Button>
              </div>
              {assignOpen && (
                <form className="flex flex-wrap items-center gap-2" onSubmit={(e) => { e.preventDefault(); void assign(); }}>
                  <label className="flex min-w-[16rem] flex-1 items-center gap-2 text-ui-xs">
                    <span className="font-semibold">Assignee email</span>
                    <input type="email" name="assignee" value={email} onChange={(e) => setEmail(e.target.value)} aria-label="Assignee email" data-testid="assign-email"
                      className="h-8 flex-1 rounded-lg border border-border bg-card/60 px-2 text-ui-sm outline-none focus:border-ring" />
                  </label>
                  <Button size="sm" variant="primary" type="submit" disabled={busy}>Assign</Button>
                </form>
              )}
              <form className="flex items-start gap-2" onSubmit={(e) => { e.preventDefault(); void sendComment(); }}>
                <textarea name="comment" value={comment} onChange={(e) => setComment(e.target.value)} rows={2} placeholder="Add a comment for the timeline…" aria-label="Comment"
                  disabled={!me || me.anonymous || me.kiosk} data-testid="alert-comment"
                  className="min-w-0 flex-1 rounded-lg border border-border bg-card/60 px-2.5 py-1.5 text-ui-sm outline-none focus:border-ring disabled:opacity-60" />
                <Button size="sm" type="submit" icon={<MessageSquarePlus size={12} />} disabled={busy || !comment.trim()} data-testid="alert-comment-send">Comment</Button>
              </form>
            </section>
          </div>
        )}
      </Drawer>

      <ConfirmModal open={triage !== null} onCancel={() => setTriage(null)} onConfirm={(note) => setStatus(triage!, note)}
        title={triage === "acknowledged" ? "Acknowledge alert" : triage === "dismissed" ? "Dismiss alert" : triage === "false_positive" ? "Mark as false positive" : "Reopen alert"}
        message={triage === "acknowledged" ? "Marks the alert as seen and being handled. It stays open until remediated or dismissed."
          : triage === "open" ? "Reopens the alert." : "The alert leaves the open queue. The reason is recorded on the alert timeline and in the audit chain."}
        confirmLabel={triage === "acknowledged" ? "Acknowledge" : triage === "dismissed" ? "Dismiss" : triage === "false_positive" ? "Mark false positive" : "Reopen"}
        tone={triage === "dismissed" || triage === "false_positive" ? "danger" : "primary"}
        reason={triage === "acknowledged" || triage === "open" ? { minLength: 0, label: "Note (optional)" } : { minLength: 10, label: "Reason (required, recorded in the audit chain)" }}
        testId="triage-modal" />
    </>
  );
}
