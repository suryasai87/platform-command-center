import { BookCheck, CircleSlash, RotateCcw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { Button, ConfirmModal, Drawer, EmptyState, ErrorState, JsonView, KeyValue, PermissionPath, SeverityBadge, Skeleton, StatusChip } from "../../../components";
import { RemediateButton, RequestLink } from "../../../components/remediation";
import { useApi } from "../../../hooks/useApi";
import { post } from "../../../lib/api";
import { ago, dateTime, humanize, parseJson } from "../../../lib/format";
import { alertRoute, isUnavailable, PrincipalLink, SandboxBadge, SecurableLink, useSecWrite } from "../shared";
import type { Alert, Finding, FindingState } from "../types";
import type { RemediationRequest } from "../../../components/remediation";

interface FindingDetail {
  finding: Finding;
  state: FindingState | null;
  related: { principal?: unknown; securable_access_url?: string | null; alerts?: Alert[]; requests?: RemediationRequest[] };
}

type StateAction = "accepted_risk" | "false_positive" | "open" | null;

const in30d = () => new Date(Date.now() + 30 * 86400_000).toISOString().slice(0, 10);

export function FindingDrawer({ findingId, onClose, onChanged }: { findingId: string | null; onClose: () => void; onChanged?: () => void }) {
  const res = useApi<FindingDetail>(findingId ? `/security/findings/${encodeURIComponent(findingId)}` : null);
  const d = res.data && typeof res.data === "object" && "finding" in res.data ? res.data : null;
  const f = d?.finding ?? null;
  const st = d?.state ?? f?.state ?? null;
  const status = st?.status ?? "open";
  const blocker = useSecWrite();
  const [pending, setPending] = useState<StateAction>(null);
  const [expires, setExpires] = useState(in30d());
  const [msg, setMsg] = useState<string | null>(null);
  const params = f ? parseJson<Record<string, unknown> | null>(f.remediation_params, null) : null;

  const setState = async (s: Exclude<StateAction, null>, note: string) => {
    if (!f) return;
    const body: Record<string, unknown> = { status: s, note };
    if (s === "accepted_risk") body.expires_at = new Date(`${expires}T23:59:59Z`).toISOString();
    await post(`/security/findings/${encodeURIComponent(f.finding_id)}/state`, body);
    setPending(null);
    setMsg(s === "accepted_risk" ? `Risk accepted until ${expires}.` : s === "false_positive" ? "Marked as false positive." : "Finding reopened.");
    res.refresh();
    onChanged?.();
  };

  return (
    <>
      <Drawer open={findingId !== null} onClose={onClose} width={700} testId="finding-drawer"
        title={f ? f.title : "Finding"} subtitle={f ? <span className="font-mono">{f.rule_id} · {f.finding_id.slice(0, 16)}</span> : null}
        footer={f ? (
          <>
            {blocker && <span className="mr-auto text-ui-2xs text-muted-foreground" data-testid="finding-blocker">{blocker}</span>}
            {status === "open" || status === "in_review" ? (
              <>
                <Button icon={<CircleSlash size={14} />} disabled={!!blocker} title={blocker ?? undefined} onClick={() => setPending("false_positive")} data-testid="finding-fp">False positive</Button>
                <Button icon={<BookCheck size={14} />} disabled={!!blocker} title={blocker ?? undefined} onClick={() => setPending("accepted_risk")} data-testid="finding-accept">Accept risk…</Button>
                <RemediateButton origin_type="finding" origin_id={f.finding_id} action_type="submit_for_review" params={{ subject_type: "finding", subject: f.finding_id }}
                  label="Submit for review" size="md" onChanged={() => { res.refresh(); onChanged?.(); }} testId="finding-review" />
                {f.remediation_action && params && (
                  <RemediateButton origin_type="finding" origin_id={f.finding_id} action_type={f.remediation_action} params={params} size="md" variant="cta"
                    mode={f.is_sandbox ? "live" : "dry_run"} onChanged={() => { res.refresh(); onChanged?.(); }} testId="finding-remediate" />
                )}
              </>
            ) : (
              <Button icon={<RotateCcw size={14} />} disabled={!!blocker} onClick={() => setPending("open")} data-testid="finding-reopen">Reopen</Button>
            )}
          </>
        ) : undefined}>
        {res.loading && !d ? (
          <div className="space-y-3" role="status" aria-label="Loading finding…"><Skeleton className="h-20 w-full" /><Skeleton className="h-40 w-full" /></div>
        ) : res.error && !d ? (
          isUnavailable(res.error) ? <EmptyState compact title="Finding not available" message="This finding does not exist (any more), or this build's backend does not serve /api/security/findings yet." />
            : <ErrorState compact error={res.error} onRetry={res.refresh} />
        ) : !f ? null : (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center gap-2" data-testid="finding-head">
              <SeverityBadge severity={f.severity} /><StatusChip status={status} /><StatusChip status={f.category} tone="neutral" label={humanize(f.category)} /><SandboxBadge on={f.is_sandbox} />
            </div>
            {msg && <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-ui-xs" data-testid="finding-msg">{msg}</div>}
            {st && status !== "open" && (
              <div className="rounded-lg border border-border bg-muted/30 px-3 py-2 text-ui-xs" data-testid="finding-state">
                <span className="font-semibold">{humanize(status)}</span>{st.updated_by ? <> by <span className="font-mono">{st.updated_by}</span></> : null}{st.updated_at ? <> · {ago(st.updated_at)}</> : null}
                {st.expires_at && <> · expires {dateTime(st.expires_at)}</>}
                {st.note && <div className="mt-0.5 text-muted-foreground">“{st.note}”</div>}
                {st.request_id && <div className="mt-1">Request <RequestLink requestId={st.request_id} /></div>}
              </div>
            )}
            <KeyValue columns={2} items={[
              { label: "Principal", value: f.principal_key ? <PrincipalLink principalKey={f.principal_key} label={f.principal_name ?? undefined} /> : null, hint: f.principal_type ? humanize(f.principal_type) : undefined },
              { label: "Securable", value: f.securable ? <SecurableLink type={f.securable_type} name={f.securable} /> : null, hint: f.securable_type ?? undefined },
              { label: "Privilege", value: f.privilege ? <span className="font-mono font-semibold text-db-lava">{f.privilege}</span> : null },
              { label: "First / last seen", value: <>{f.first_seen_at ? dateTime(f.first_seen_at) : "—"} → {f.last_seen_at ? ago(f.last_seen_at) : "—"}</> },
            ]} />
            <section className="space-y-1.5"><h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Permission path</h3><PermissionPath path={f.permission_path} testId="finding-path" /></section>
            <section className="space-y-1.5 rounded-lg border border-info/35 bg-info/8 p-3" data-testid="finding-recommendation">
              <h3 className="flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-info"><ShieldCheck size={12} /> Recommendation</h3>
              <p className="text-ui-sm leading-relaxed">{f.recommendation ?? "—"}</p>
              {f.remediation_action ? <p className="text-ui-2xs text-muted-foreground">Governed action: <span className="font-mono">{f.remediation_action}</span> ({f.is_sandbox ? "sandbox object — can run LIVE" : "dry-run — no change will be made"})</p>
                : <p className="text-ui-2xs text-muted-foreground">Advisory only — no automated action; submit it for review or accept the risk.</p>}
            </section>
            {f.control_refs && <section className="space-y-1"><h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Control references</h3><div className="flex flex-wrap gap-1.5" data-testid="finding-controls">{f.control_refs.split("·").map((c) => <span key={c} className="rounded-md border border-border px-1.5 py-0.5 font-mono text-ui-2xs">{c.trim()}</span>)}</div></section>}
            <section className="space-y-1.5"><h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Evidence</h3><JsonView value={f.evidence ?? {}} open={2} maxHeight={240} testId="finding-evidence" /></section>
            {(d!.related?.alerts?.length || d!.related?.requests?.length) ? (
              <section className="space-y-1.5" data-testid="finding-related">
                <h3 className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Related</h3>
                <ul className="space-y-1 text-ui-xs">
                  {d!.related.alerts?.map((a) => <li key={a.alert_id} className="flex items-center gap-2"><SeverityBadge severity={a.severity} /><Link className="hover:text-primary hover:underline" to={alertRoute(a.alert_id)}>{a.title}</Link><StatusChip status={a.status} /></li>)}
                  {d!.related.requests?.map((r) => <li key={r.request_id} className="flex items-center gap-2"><StatusChip status={r.status} /><span className="font-mono">{r.action_type}</span><RequestLink requestId={r.request_id} onChanged={res.refresh} /></li>)}
                </ul>
              </section>
            ) : null}
          </div>
        )}
      </Drawer>

      <ConfirmModal open={pending === "accepted_risk"} onCancel={() => setPending(null)} onConfirm={(n) => setState("accepted_risk", n)}
        title="Accept the risk" confirmLabel="Accept risk" reason={{ minLength: 10, label: "Business justification (recorded in the audit chain)" }} testId="accept-modal"
        message="The finding is marked accepted risk until the expiry date below; the justification and expiry are recorded with it.">
        <label className="block space-y-1">
          <span className="text-ui-xs font-semibold">Expires on</span>
          <input type="date" name="expires" value={expires} min={new Date().toISOString().slice(0, 10)} onChange={(e) => setExpires(e.target.value)} data-testid="accept-expires"
            className="h-9 rounded-lg border border-border bg-card/60 px-2 text-ui-sm outline-none focus:border-ring" />
        </label>
      </ConfirmModal>
      <ConfirmModal open={pending === "false_positive"} onCancel={() => setPending(null)} onConfirm={(n) => setState("false_positive", n)} tone="danger"
        title="Mark as false positive" confirmLabel="Mark false positive" reason={{ minLength: 10, label: "Why this is not a real risk" }} testId="fp-modal" />
      <ConfirmModal open={pending === "open"} onCancel={() => setPending(null)} onConfirm={(n) => setState("open", n)}
        title="Reopen finding" confirmLabel="Reopen" reason={{ minLength: 5 }} testId="reopen-modal" />
    </>
  );
}
