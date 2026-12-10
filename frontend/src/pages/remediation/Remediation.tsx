import { ClipboardList, Inbox, ListChecks, UserCheck, Wrench } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Button, Card, ConfirmModal, DataTable, EmptyState, FilterChip, PageHeader, SeverityBadge, StatusChip, Tabs } from "../../components";
import type { Column } from "../../components";
import { actionMeta, originRoute, RequestDrawer, targetSummary } from "../../components/remediation";
import type { RemediationRequest, ReviewItem } from "../../components/remediation";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { post, withQuery } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { alertRoute, facetsOf, findingRoute, itemsOf, Loadable, SelectFilter } from "../security/shared";
import type { ListData } from "../security/types";

type Tab = "awaiting" | "mine" | "all" | "reviews";
const STATUSES = ["pending_approval", "approved", "executing", "executed", "failed", "rejected", "cancelled", "expired", "rolled_back", "in_review", "closed"];

function subjectRoute(type: string, id: string): string | null {
  if (type === "alert") return alertRoute(id);
  if (type === "finding") return findingRoute(id);
  if (type === "recommendation" || type === "rec") return `/cost/optimization?rec=${encodeURIComponent(id)}`;
  if (type === "request") return `/remediation/${encodeURIComponent(id)}`;
  return null;
}

function Reviews() {
  const [status, setStatus] = useState("open");
  const [queue, setQueue] = useState("");
  const res = useApi<ListData<ReviewItem>>(withQuery("/remediation/reviews", { status, queue }));
  const rows = itemsOf<ReviewItem>(res.data);
  const { can, me } = useMe();
  const [closing, setClosing] = useState<ReviewItem | null>(null);
  const [outcome, setOutcome] = useState("accepted");
  const canClose = (r: ReviewItem) => !me?.kiosk && (r.queue === "finops" ? can("finops_admin", "approver") : can("security_admin", "approver"));
  const cols: Column<ReviewItem>[] = [
    { key: "opened_at", header: "Opened", render: (r) => <span title={dateTime(r.opened_at)} className="text-ui-xs">{ago(r.opened_at)}</span> },
    { key: "subject", header: "Subject", render: (r) => { const to = subjectRoute(r.subject_type, r.subject_id); return <span className="text-ui-xs"><span className="text-muted-foreground">{r.subject_type} </span>{to ? <Link className="font-mono text-primary hover:underline" to={to}>{r.subject_id.slice(0, 24)}</Link> : <span className="font-mono">{r.subject_id}</span>}</span>; },
      csvValue: (r) => `${r.subject_type}:${r.subject_id}` },
    { key: "queue", header: "Queue", render: (r) => <StatusChip status={r.queue} tone={r.queue === "finops" ? "info" : "primary"} /> },
    { key: "note", header: "Note", render: (r) => <span className="line-clamp-2 max-w-[26rem] text-ui-xs">{r.note ?? "—"}</span> },
    { key: "opened_by", header: "Opened by", mono: true },
    { key: "status", header: "Status", render: (r) => <div><StatusChip status={r.status} />{r.outcome && <div className="text-ui-2xs text-muted-foreground">{r.outcome}{r.closed_by ? ` · ${r.closed_by}` : ""}</div>}</div> },
    { key: "act", header: "", sortable: false, csvValue: () => "", render: (r) => r.status === "open" ? (
      <Button size="sm" disabled={!canClose(r)} title={canClose(r) ? undefined : "Needs approver or the queue's admin role"} onClick={(e) => { e.stopPropagation(); setOutcome("accepted"); setClosing(r); }} data-testid="review-close">Close…</Button>
    ) : null },
  ];
  return (
    <Card testId="reviews-card" title="Review queue" subtitle="Submit-for-review items and break-glass post-hoc reviews (no platform change requested)">
      <div className="mb-3 flex flex-wrap gap-2.5">
        <SelectFilter label="Status" name="review-status" value={status} onChange={setStatus} options={[{ value: "open", label: "open" }, { value: "closed", label: "closed" }]} />
        <SelectFilter label="Queue" name="review-queue" value={queue} onChange={setQueue} options={[{ value: "security", label: "security" }, { value: "finops", label: "finops" }]} />
      </div>
      <Loadable res={res} what="Review queue" endpoint="GET /api/remediation/reviews">
        {() => <DataTable columns={cols} rows={rows} rowKey={(r) => r.review_id} exportName="reviews" dense testId="reviews-table"
          empty={<EmptyState compact title="No reviews" message="Nothing waiting for review." />} />}
      </Loadable>
      <ConfirmModal open={!!closing} onCancel={() => setClosing(null)} title="Close review" confirmLabel="Close review" reason={{ minLength: 5, label: "Outcome note (recorded in the audit chain)" }}
        onConfirm={async (note) => { if (!closing) return; await post(`/remediation/reviews/${encodeURIComponent(closing.review_id)}/close`, { outcome, note }); setClosing(null); res.refresh(); }} testId="review-close-modal">
        <SelectFilter label="Outcome" name="review-outcome" value={outcome} onChange={setOutcome} allLabel={null}
          options={[{ value: "accepted", label: "accepted — no change needed" }, { value: "action_required", label: "action required — remediation requested" }, { value: "escalated", label: "escalated" }]} />
      </ConfirmModal>
    </Card>
  );
}

export default function Remediation() {
  const params = useParams();
  const [sp, setSp] = useSearchParams();
  const navigate = useNavigate();
  const fromPath = (params["*"] ?? "").split("/")[0] || null;
  const requestId = fromPath ?? sp.get("request");
  const { can } = useMe();
  const approver = can("approver", "security_admin", "finops_admin");
  const tab = ((sp.get("tab") as Tab) || (approver ? "awaiting" : "mine")) as Tab;
  const status = sp.get("status") ?? "";
  const domain = sp.get("domain") ?? "";
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const [q, setQ] = useState(sp.get("q") ?? "");
  const dq = useDebounced(q, 300);
  useEffect(() => { if (dq !== (sp.get("q") ?? "")) set("q", dq); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps

  const path = tab === "reviews" ? null : withQuery("/remediation/requests", {
    status, domain, q: sp.get("q") ?? "", mine: tab === "mine" ? "true" : "", awaiting_me: tab === "awaiting" ? "true" : "", limit: 500,
  });
  const res = useApi<ListData<RemediationRequest>>(path);
  const rows = useMemo(() => itemsOf<RemediationRequest>(res.data), [res.data]);
  const facets = facetsOf(res.data);
  const openReq = (r: RemediationRequest) => navigate({ pathname: `/remediation/${encodeURIComponent(r.request_id)}`, search: (() => { const n = new URLSearchParams(sp); n.delete("request"); return n.toString(); })() });
  const close = () => { const n = new URLSearchParams(sp); n.delete("request"); navigate({ pathname: "/remediation", search: n.toString() }); };

  const cols: Column<RemediationRequest>[] = [
    { key: "requested_at", header: "Requested", render: (r) => <span title={dateTime(r.requested_at)} className="whitespace-nowrap text-ui-xs">{ago(r.requested_at)}</span> },
    { key: "action_type", header: "Action", required: true, render: (r) => <div><div className="font-semibold">{actionMeta(r.action_type).label}</div><div className="font-mono text-ui-2xs text-muted-foreground">{r.action_type}</div></div> },
    { key: "target", header: "Target", sortable: false, render: (r) => <span className="line-clamp-2 max-w-[22rem] break-all font-mono text-ui-2xs">{targetSummary(r.params)}</span>, csvValue: (r) => targetSummary(r.params) },
    { key: "risk", header: "Risk", render: (r) => <SeverityBadge severity={r.risk} />, sortValue: (r) => ({ critical: 0, high: 1, medium: 2, low: 3 }[r.risk] ?? 9) },
    { key: "mode", header: "Mode", render: (r) => <StatusChip status={r.mode} label={r.mode === "live" ? "LIVE" : "DRY-RUN"} /> },
    { key: "status", header: "Status", render: (r) => <span className="flex items-center gap-1"><StatusChip status={r.status} />{r.stale && <StatusChip status="stale" tone="warning" />}</span> },
    { key: "requested_by", header: "Requested by", mono: true },
    { key: "origin_type", header: "Origin", render: (r) => { const to = originRoute(r.origin_type, r.origin_id); return to ? <Link to={to} onClick={(e) => e.stopPropagation()} className="text-ui-xs text-primary hover:underline">{r.origin_type}</Link> : <span className="text-ui-xs">{r.origin_type}</span>; } },
    { key: "request_id", header: "ID", mono: true, hidden: true },
  ];

  return (
    <div data-testid="remediation-page">
      <PageHeader title="Remediation" icon={<Wrench size={18} />} eyebrow="Operations" meta={tab === "reviews" ? null : res}
        subtitle="Every platform change goes through one workflow: plan → request → approval (second approver or break-glass) → execute with a signed one-use token → audit. LIVE only on sandbox objects; everything else is a recorded dry-run." />
      <Tabs label="Remediation queue" value={tab} onChange={(t) => set("tab", t)} testId="remediation-tabs"
        tabs={[
          { id: "awaiting", label: "Awaiting my approval", icon: <UserCheck size={14} />, disabled: !approver },
          { id: "mine", label: "My requests", icon: <Inbox size={14} /> },
          { id: "all", label: "All requests", icon: <ListChecks size={14} /> },
          { id: "reviews", label: "Reviews", icon: <ClipboardList size={14} /> },
        ]}>
        {tab === "reviews" ? <Reviews /> : (
          <Card testId="requests-card">
            <div className="mb-3 flex flex-wrap items-center gap-1.5" data-testid="status-facets">
              {STATUSES.filter((s) => !facets.status || facets.status[s] !== undefined || s === status).map((s) => (
                <FilterChip key={s} active={!status || status === s} onClick={() => set("status", status === s ? "" : s)} count={facets.status?.[s]}>{s.replace(/_/g, " ")}</FilterChip>
              ))}
              <span className="mx-1 h-4 w-px bg-border" />
              <SelectFilter label="Domain" name="domain" value={domain} onChange={(v) => set("domain", v)} options={[{ value: "security", label: "security" }, { value: "cost", label: "cost" }]} />
              <label className="ml-auto flex items-center gap-1.5 text-ui-xs"><span className="font-semibold text-muted-foreground">Search</span>
                <input type="search" name="request-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="target, requester…" aria-label="Search requests" className="h-8 w-52 rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring" /></label>
            </div>
            <Loadable res={res} what="Remediation requests" endpoint="GET /api/remediation/requests">
              {() => <DataTable columns={cols} rows={rows} rowKey={(r) => r.request_id} onRowClick={openReq} selectedKey={requestId} exportName={`remediation-${tab}`} dense testId="requests-table"
                initialSort={{ key: "requested_at", dir: "desc" }}
                empty={<EmptyState title={tab === "awaiting" ? "Nothing awaits your approval" : tab === "mine" ? "You have no requests" : "No requests"} message="Requests are created from alerts, findings, certification revokes and cost recommendations (Remediate buttons)." />} />}
            </Loadable>
          </Card>
        )}
      </Tabs>
      <RequestDrawer requestId={requestId} onClose={close} onChanged={res.refresh} />
    </div>
  );
}
