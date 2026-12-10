import { ArrowLeft, BadgeCheck, Check, Lock, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { Button, Card, ConfirmModal, DataTable, EmptyState, KpiTile, PageHeader, PermissionPath, SkeletonCard, StatusChip } from "../../components";
import type { Column } from "../../components";
import { RequestLink } from "../../components/remediation";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { post } from "../../lib/api";
import { ago, date, dateTime } from "../../lib/format";
import { CreateCampaignModal } from "./certifications/CreateCampaignModal";
import { itemsOf, Loadable, PrincipalLink, Progress, SecurableLink, useSecWrite } from "./shared";
import type { Campaign, CampaignDetail, CertItem, ListData } from "./types";

type Decision = "keep" | "revoke" | "modify";

function scopeSummary(scope: Record<string, unknown> | null | undefined): string {
  if (!scope) return "—";
  const parts: string[] = [];
  if (scope.securable_prefix) parts.push(`under ${scope.securable_prefix}`);
  if (scope.privilege_tier) parts.push(`tier ${scope.privilege_tier}`);
  if (scope.principal_type) parts.push(String(scope.principal_type).toLowerCase().replace(/_/g, " "));
  if (scope.sensitive_only) parts.push("sensitive only");
  if (scope.privileged_only) parts.push("privileged only");
  if (Array.isArray(scope.principal_keys) && scope.principal_keys.length) parts.push(`${scope.principal_keys.length} principals`);
  return parts.join(" · ") || "—";
}

function CampaignList() {
  const res = useApi<ListData<Campaign>>("/certifications");
  const blocker = useSecWrite();
  const [create, setCreate] = useState(false);
  const navigate = useNavigate();
  const rows = itemsOf<Campaign>(res.data);
  const cols: Column<Campaign>[] = [
    { key: "name", header: "Campaign", required: true, render: (c) => <div><div className="font-semibold">{c.name}</div><div className="text-ui-2xs text-muted-foreground">{scopeSummary(c.scope)}</div></div> },
    { key: "status", header: "Status", render: (c) => <StatusChip status={c.status} /> },
    { key: "progress", header: "Progress", sortable: false, csvValue: (c) => `${c.progress?.decided ?? c.decided_count ?? 0}/${c.progress?.total ?? c.item_count ?? 0}`,
      render: (c) => <div className="w-48"><Progress value={c.progress?.decided ?? c.decided_count ?? 0} total={c.progress?.total ?? c.item_count ?? 0} testId="campaign-progress" /></div> },
    { key: "due_at", header: "Due", render: (c) => c.due_at ? <span className={new Date(c.due_at) < new Date() && c.status !== "closed" ? "font-semibold text-destructive" : ""}>{date(c.due_at)}</span> : "—" },
    { key: "created_by", header: "Created by", mono: true },
    { key: "created_at", header: "Created", format: "ago" },
  ];
  return (
    <>
      <PageHeader title="Access Certifications" icon={<BadgeCheck size={18} />} eyebrow="Security & Governance" meta={res}
        subtitle="Periodic access reviews: scope a campaign, let reviewers keep / revoke / modify each grant. Revoke decisions become governed remediation requests — evidence for SOC 2 CC6.2 / ISO 27001 A.5.18."
        actions={<Button variant="primary" icon={<Plus size={14} />} onClick={() => setCreate(true)} disabled={!!blocker} title={blocker ?? undefined} data-testid="new-campaign">New campaign</Button>} />
      <Card testId="campaigns-card">
        <Loadable res={res} what="Certification campaigns" endpoint="GET /api/certifications">
          {() => <DataTable columns={cols} rows={rows} rowKey={(c) => c.campaign_id} onRowClick={(c) => navigate(`/security/certifications/${encodeURIComponent(c.campaign_id)}`)}
            exportName="certification-campaigns" testId="campaigns-table"
            empty={<EmptyState title="No campaigns yet" message="Create one from a scope, or select identities on Privileged Access and “Start certification campaign”." />} />}
        </Loadable>
      </Card>
      <CreateCampaignModal open={create} onClose={() => setCreate(false)} onCreated={res.refresh} />
    </>
  );
}

function CampaignView({ id }: { id: string }) {
  const res = useApi<CampaignDetail>(`/certifications/${encodeURIComponent(id)}`);
  const d = res.data && typeof res.data === "object" && "campaign" in res.data ? res.data : null;
  const { me } = useMe();
  const secBlocker = useSecWrite();
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [decide, setDecide] = useState<{ decision: Decision; ids: string[]; bulk?: boolean } | null>(null);
  const [lifecycle, setLifecycle] = useState<"activate" | "close" | null>(null);
  const [notice, setNotice] = useState<{ text: string; requestIds: string[] } | null>(null);
  const items = useMemo(() => d?.items ?? [], [d]);
  const c = d?.campaign;
  const active = c?.status === "active";
  const canDecide = (it: CertItem) => active && (!secBlocker || (!!me && !!it.reviewer && it.reviewer.toLowerCase() === me.email.toLowerCase()));
  const pendingIds = items.filter((i) => i.decision === "pending" && canDecide(i)).map((i) => i.item_id);
  const toggle = (iid: string) => setSel((s) => { const n = new Set(s); if (n.has(iid)) n.delete(iid); else n.add(iid); return n; });

  const runDecide = async (comment: string) => {
    if (!decide || !c) return;
    const base = `/certifications/${encodeURIComponent(c.campaign_id)}`;
    let requestIds: string[] = [];
    if (!decide.bulk) {
      const r = await post<CertItem & { request?: { request_id: string } }>(`${base}/items/${encodeURIComponent(decide.ids[0])}/decide`, { decision: decide.decision, comment });
      const rid = r?.request_id ?? r?.request?.request_id;
      if (rid) requestIds = [rid];
    } else {
      const r = await post<{ items?: CertItem[]; request_ids?: string[] }>(`${base}/bulk-decide`, { item_ids: decide.ids, decision: decide.decision, comment });
      requestIds = r?.request_ids ?? (r?.items ?? []).map((x) => x.request_id).filter((x): x is string => !!x);
    }
    setDecide(null); setSel(new Set());
    setNotice({ text: `${decide.ids.length} item${decide.ids.length === 1 ? "" : "s"} marked ${decide.decision}.${decide.decision === "revoke" ? " Each revoke created a remediation request (pending approval) — nothing has changed on the platform yet." : ""}`, requestIds });
    res.refresh();
  };
  const runLifecycle = async (reason: string) => {
    if (!lifecycle || !c) return;
    await post(`/certifications/${encodeURIComponent(c.campaign_id)}/${lifecycle}`, reason ? { reason } : {});
    setLifecycle(null); res.refresh();
  };

  const cols: Column<CertItem>[] = [
    { key: "select", header: (
      <input type="checkbox" aria-label="Select all pending items" checked={pendingIds.length > 0 && pendingIds.every((x) => sel.has(x))}
        onChange={(e) => setSel(e.target.checked ? new Set(pendingIds) : new Set())} disabled={!pendingIds.length} data-testid="select-all" />
    ), label: "Select", sortable: false, required: true, csvValue: () => "", width: 36,
      render: (it) => <input type="checkbox" aria-label={`Select ${it.principal_name ?? it.principal_key}`} checked={sel.has(it.item_id)} disabled={!canDecide(it) || it.decision !== "pending"} onChange={() => toggle(it.item_id)} onClick={(e) => e.stopPropagation()} data-testid="select-item" /> },
    { key: "principal_name", header: "Principal", required: true, render: (it) => <PrincipalLink principalKey={it.principal_key} label={it.principal_name ?? undefined} /> },
    { key: "securable", header: "Securable", render: (it) => <SecurableLink type={it.securable_type} name={it.securable} /> },
    { key: "privilege", header: "Privilege", mono: true },
    { key: "path", header: "Path", sortable: false, render: (it) => <PermissionPath path={it.path} compact />, csvValue: (it) => (typeof it.path === "string" ? it.path : JSON.stringify(it.path ?? "")) },
    { key: "reviewer", header: "Reviewer", mono: true, hidden: true },
    { key: "decision", header: "Decision", render: (it) => (
      <div className="space-y-0.5"><StatusChip status={it.decision} tone={it.decision === "pending" ? "neutral" : undefined} />
        {it.decided_by && <div className="text-ui-2xs text-muted-foreground">{it.decided_by} · {ago(it.decided_at)}</div>}
        {it.comment && <div className="max-w-[16rem] truncate text-ui-2xs text-muted-foreground" title={it.comment}>“{it.comment}”</div>}
        {it.request_id && <RequestLink requestId={it.request_id} label="request" onChanged={res.refresh} />}
      </div>
    ) },
    { key: "act", header: "Decide", sortable: false, required: true, csvValue: () => "", render: (it) => it.decision !== "pending" ? null : canDecide(it) ? (
      <div className="flex gap-1" data-testid="item-decide">
        <Button size="sm" icon={<Check size={12} />} onClick={(e) => { e.stopPropagation(); setDecide({ decision: "keep", ids: [it.item_id] }); }} aria-label="Keep">Keep</Button>
        <Button size="sm" variant="danger" icon={<Trash2 size={12} />} onClick={(e) => { e.stopPropagation(); setDecide({ decision: "revoke", ids: [it.item_id] }); }} aria-label="Revoke" data-testid="decide-revoke">Revoke</Button>
        <Button size="sm" icon={<Pencil size={12} />} onClick={(e) => { e.stopPropagation(); setDecide({ decision: "modify", ids: [it.item_id] }); }} aria-label="Modify">Modify</Button>
      </div>
    ) : <span className="inline-flex items-center gap-1 text-ui-2xs text-muted-foreground"><Lock size={10} />{active ? "reviewer or security admin" : "campaign not active"}</span> },
  ];

  if (res.loading && !d) return <SkeletonCard lines={10} />;
  if (!d || !c) return <Loadable res={res} what="Campaign" endpoint="GET /api/certifications/{id}">{() => null}</Loadable>;
  const pg = d.progress ?? { total: items.length, decided: 0, keep: 0, revoke: 0, modify: 0, pending: items.length };

  return (
    <>
      <PageHeader title={c.name} icon={<BadgeCheck size={18} />} eyebrow="Access certification" meta={res}
        subtitle={<>{scopeSummary(c.scope)} · created by <span className="font-mono">{c.created_by}</span> {ago(c.created_at)}{c.due_at ? <> · due {dateTime(c.due_at)}</> : null}</>}
        actions={<>
          <Link to="/security/certifications" className="inline-flex items-center gap-1 rounded-lg border border-border px-2.5 py-1 text-ui-xs font-semibold hover:bg-accent"><ArrowLeft size={12} /> All campaigns</Link>
          <StatusChip status={c.status} />
          {c.status === "draft" && <Button variant="primary" size="sm" disabled={!!secBlocker} title={secBlocker ?? undefined} onClick={() => setLifecycle("activate")} data-testid="campaign-activate">Activate</Button>}
          {c.status === "active" && <Button size="sm" disabled={!!secBlocker} title={secBlocker ?? undefined} onClick={() => setLifecycle("close")} data-testid="campaign-close">Close campaign</Button>}
        </>} />
      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="glass rounded-xl p-3.5 sm:col-span-2 lg:col-span-1" data-testid="campaign-progress-card"><Progress value={pg.decided} total={pg.total} label="decided" testId="campaign-progress" /></div>
        <KpiTile label="Keep" value={pg.keep} tone="success" />
        <KpiTile label="Revoke" value={pg.revoke} tone={pg.revoke ? "danger" : "default"} hint="each one is a remediation request" />
        <KpiTile label="Modify" value={pg.modify} tone={pg.modify ? "warning" : "default"} />
        <KpiTile label="Pending" value={pg.pending} />
      </div>
      {notice && (
        <div role="status" className="mb-3 space-y-1 rounded-lg border border-info/40 bg-info/10 px-3 py-2 text-ui-xs" data-testid="decide-notice">
          <div>{notice.text}</div>
          {notice.requestIds.length > 0 && <div className="flex flex-wrap items-center gap-2">Requests: {notice.requestIds.map((r) => <RequestLink key={r} requestId={r} />)}</div>}
        </div>
      )}
      <Card testId="campaign-items" title="Items" subtitle={active ? "Decide per row or select several and decide in bulk." : c.status === "draft" ? "Draft — activate the campaign to start decisions." : "Closed — decisions are final evidence."}
        actions={sel.size > 0 ? (
          <div className="flex items-center gap-1.5" data-testid="bulk-bar">
            <span className="text-ui-xs font-semibold">{sel.size} selected</span>
            <Button size="sm" onClick={() => setDecide({ decision: "keep", ids: [...sel], bulk: true })} data-testid="bulk-keep">Keep all</Button>
            <Button size="sm" variant="danger" onClick={() => setDecide({ decision: "revoke", ids: [...sel], bulk: true })} data-testid="bulk-revoke">Revoke all</Button>
            <Button size="sm" onClick={() => setDecide({ decision: "modify", ids: [...sel], bulk: true })}>Modify all</Button>
          </div>
        ) : undefined}>
        <DataTable columns={cols} rows={items} rowKey={(it) => it.item_id} exportName={`certification-${c.campaign_id}`} dense testId="items-table"
          empty={<EmptyState compact title="No items" message="The scope matched no grants." />} />
      </Card>
      <ConfirmModal open={!!decide} onCancel={() => setDecide(null)} onConfirm={runDecide} tone={decide?.decision === "revoke" ? "danger" : "primary"}
        title={decide ? `${decide.decision === "keep" ? "Keep" : decide.decision === "revoke" ? "Revoke" : "Modify"} ${decide.ids.length} item${decide.ids.length === 1 ? "" : "s"}` : ""}
        message={decide?.decision === "revoke" ? "Each revoke creates a remediation request (origin certification) that still needs approval and execution — LIVE only on sandbox objects, otherwise a dry-run." : decide?.decision === "modify" ? "Describe the change needed (e.g. downgrade MANAGE to SELECT); it goes to the security queue." : "Confirms the access is still needed."}
        confirmLabel={decide?.decision === "revoke" ? "Revoke" : "Confirm"} reason={{ minLength: decide?.decision === "keep" ? 0 : 5, label: decide?.decision === "keep" ? "Comment (optional)" : "Comment (required)" }}
        testId="decide-modal" />
      <ConfirmModal open={!!lifecycle} onCancel={() => setLifecycle(null)} onConfirm={runLifecycle} title={lifecycle === "activate" ? "Activate campaign" : "Close campaign"}
        message={lifecycle === "activate" ? "Reviewers can start deciding." : "Pending items stay pending as evidence; no more decisions can be made."}
        confirmLabel={lifecycle === "activate" ? "Activate" : "Close"} reason={{ minLength: 0, label: "Note (optional)" }} testId="lifecycle-modal" />
    </>
  );
}

export default function Certifications() {
  const params = useParams();
  const id = (params["*"] ?? "").split("/")[0] || null;
  return <div data-testid="certifications-page">{id ? <CampaignView key={id} id={id} /> : <CampaignList />}</div>;
}
