import { ShieldAlert, Split } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Card, DataTable, EmptyState, FilterChip, PageHeader, SeverityBadge, StatusChip, Tabs } from "../../components";
import type { Column } from "../../components";
import { RemediateButton } from "../../components/remediation";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { withQuery } from "../../lib/api";
import { ago, dateTime, humanize } from "../../lib/format";
import { FindingDrawer } from "./findings/FindingDrawer";
import { facetOptions, facetsOf, itemsOf, Loadable, PrincipalLink, SandboxBadge, SecurableLink, SelectFilter, SeverityChips } from "./shared";
import type { Finding, ListData, SodRow } from "./types";

const CATEGORIES = ["ADMIN_SPRAWL", "PRIVILEGE_ESCALATION", "EXCESSIVE_ACCESS", "ORPHANED_IDENTITY", "DORMANT_PRIVILEGED", "SOD_VIOLATION", "LEAST_PRIVILEGE", "SENSITIVE_EXPOSURE", "CONFIG_RISK"];
const STATUSES = ["open", "in_review", "accepted_risk", "remediating", "remediated", "false_positive"];

function SodTable() {
  const res = useApi<ListData<SodRow>>("/security/sod");
  const rows = itemsOf<SodRow>(res.data);
  const cols: Column<SodRow>[] = [
    { key: "severity", header: "Severity", render: (r) => <SeverityBadge severity={r.severity} />, sortValue: (r) => ({ critical: 0, high: 1, medium: 2, low: 3 }[r.severity] ?? 9) },
    { key: "rule_name", header: "Rule", render: (r) => <div className="max-w-[22rem]"><div className="font-semibold">{r.rule_name}</div><div className="font-mono text-ui-2xs text-muted-foreground">{r.rule_id}</div>{r.description && <div className="text-ui-2xs text-muted-foreground">{r.description}</div>}</div> },
    { key: "principal_name", header: "Principal", render: (r) => <PrincipalLink principalKey={r.principal_key} label={r.principal_name} /> },
    { key: "capability_a", header: "Capability A", render: (r) => <div><div className="font-mono text-ui-xs font-semibold">{r.capability_a}</div><div className="text-ui-2xs text-muted-foreground">{r.source_a}</div></div> },
    { key: "capability_b", header: "Capability B", render: (r) => <div><div className="font-mono text-ui-xs font-semibold">{r.capability_b}</div><div className="text-ui-2xs text-muted-foreground">{r.source_b}</div></div> },
    { key: "action", header: "", sortable: false, csvValue: () => "", render: (r) => (
      <span className="flex items-center gap-1.5">
        {r.state?.status && r.state.status !== "open" && <StatusChip status={r.state.status} />}
        <RemediateButton origin_type="finding" origin_id={r.finding_id ?? `${r.rule_id}:${r.principal_key}`} action_type="submit_for_review"
          params={{ subject_type: "finding", subject: r.finding_id ?? `${r.rule_id}:${r.principal_key}` }} label="Submit for review" testId="sod-review" />
      </span>
    ) },
  ];
  return (
    <Card title="Separation of duties" icon={<Split size={15} />} subtitle="Computed by the app from principal capabilities × the admin-editable SoD rules (Admin → SoD rules)" testId="sod-card">
      <Loadable res={res} what="SoD violations" endpoint="GET /api/security/sod">
        {() => <DataTable columns={cols} rows={rows} rowKey={(r) => `${r.rule_id}:${r.principal_key}`} exportName="sod-violations" dense testId="sod-table"
          empty={<EmptyState compact title="No SoD violations" message="No principal holds a forbidden capability pair under the enabled rules." />} />}
      </Loadable>
    </Card>
  );
}

export default function Findings() {
  const params = useParams();
  const findingId = (params["*"] ?? "").split("/")[0] || null;
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "sod" ? "sod" : "findings";
  const f = { category: sp.get("category") ?? "", severity: sp.get("severity") ?? "", status: sp.get("status") ?? "", rule_id: sp.get("rule_id") ?? "", sandbox: sp.get("sandbox") ?? "", q: sp.get("q") ?? "" };
  const setF = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const [q, setQ] = useState(f.q);
  const dq = useDebounced(q, 300);
  useEffect(() => { if (dq !== f.q) setF("q", dq); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps

  const res = useApi<ListData<Finding>>(tab === "findings" ? withQuery("/security/findings", { ...f, limit: 1000, sort: "severity" }) : null);
  const rows = useMemo(() => itemsOf<Finding>(res.data), [res.data]);
  const facets = facetsOf(res.data);
  const open = (x: Finding) => navigate({ pathname: `/security/findings/${encodeURIComponent(x.finding_id)}`, search: sp.toString() });
  const close = () => navigate({ pathname: "/security/findings", search: sp.toString() });

  const cols: Column<Finding>[] = [
    { key: "severity", header: "Severity", width: 96, required: true, render: (x) => <SeverityBadge severity={x.severity} />, sortValue: (x) => ({ critical: 0, high: 1, medium: 2, low: 3 }[x.severity] ?? 9) },
    { key: "title", header: "Finding", required: true, render: (x) => (
      <div className="min-w-[16rem]"><div className="font-semibold leading-snug">{x.title}</div>
        <div className="mt-0.5 flex items-center gap-2 text-ui-2xs text-muted-foreground"><span className="font-mono">{x.rule_id}</span><SandboxBadge on={x.is_sandbox} />{x.remediation_action && <span className="font-mono text-primary">{x.remediation_action}</span>}</div></div>
    ) },
    { key: "category", header: "Category", render: (x) => <span className="text-ui-xs">{humanize(x.category)}</span> },
    { key: "principal_name", header: "Principal", render: (x) => <PrincipalLink principalKey={x.principal_key} label={x.principal_name ?? undefined} /> },
    { key: "securable", header: "Securable", render: (x) => <SecurableLink type={x.securable_type} name={x.securable} /> },
    { key: "privilege", header: "Privilege", mono: true },
    { key: "status", header: "Status", render: (x) => <StatusChip status={x.state?.status ?? "open"} />, sortValue: (x) => x.state?.status ?? "open", csvValue: (x) => x.state?.status ?? "open" },
    { key: "control_refs", header: "Controls", hidden: true },
    { key: "last_seen_at", header: "Last seen", render: (x) => <span title={dateTime(x.last_seen_at)} className="text-ui-xs">{ago(x.last_seen_at)}</span> },
  ];

  return (
    <div data-testid="findings-page">
      <PageHeader title="Risk Findings" icon={<ShieldAlert size={18} />} eyebrow="Security & Governance" meta={tab === "findings" ? res : null}
        subtitle="Rule-based findings from the collector (admin sprawl, escalation, excessive access, orphaned and dormant identities, sensitive exposure) plus separation-of-duties violations. Investigate, remediate, accept or dismiss — every decision is audited." />
      <Tabs label="Findings view" value={tab} onChange={(t) => setF("tab", t === "sod" ? "sod" : "")} testId="findings-tabs"
        tabs={[{ id: "findings", label: "Findings", icon: <ShieldAlert size={14} />, count: res.data ? (res.data.total ?? rows.length) : undefined }, { id: "sod", label: "Separation of duties", icon: <Split size={14} /> }]}>
        {tab === "sod" ? <SodTable /> : (
          <Card testId="findings-card">
            <div className="mb-3 flex flex-wrap items-center gap-2.5" data-testid="finding-filters">
              <SeverityChips value={f.severity} onChange={(v) => setF("severity", v)} counts={facets.severity} />
              <SelectFilter label="Category" name="category" value={f.category} onChange={(v) => setF("category", v)}
                options={facets.category ? facetOptions(facets.category, humanize) : CATEGORIES.map((c) => ({ value: c, label: humanize(c) }))} />
              <SelectFilter label="Status" name="status" value={f.status} onChange={(v) => setF("status", v)}
                options={facets.status ? facetOptions(facets.status, humanize) : STATUSES.map((c) => ({ value: c, label: humanize(c) }))} />
              <SelectFilter label="Rule" name="rule_id" value={f.rule_id} onChange={(v) => setF("rule_id", v)}
                options={facets.rule_id ? facetOptions(facets.rule_id) : Array.from(new Set(rows.map((r) => r.rule_id))).sort().map((r) => ({ value: r, label: r }))} />
              <FilterChip active={f.sandbox === "true"} onClick={() => setF("sandbox", f.sandbox === "true" ? "" : "true")} color="hsl(var(--db-teal))">sandbox only</FilterChip>
              <label className="ml-auto flex items-center gap-1.5 text-ui-xs">
                <span className="font-semibold text-muted-foreground">Search</span>
                <input type="search" name="finding-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="title, principal, securable…" aria-label="Search findings"
                  className="h-8 w-56 rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring" />
              </label>
            </div>
            <Loadable res={res} what="Findings" endpoint="GET /api/security/findings">
              {() => <DataTable columns={cols} rows={rows} rowKey={(x) => x.finding_id} onRowClick={open} selectedKey={findingId} exportName="risk-findings" dense testId="findings-table"
                initialSort={{ key: "severity", dir: "asc" }}
                empty={<EmptyState title="No findings match" message={Object.values(f).some(Boolean) ? "Clear a filter to see more." : "The collector found nothing for the enabled rules."} />} />}
            </Loadable>
          </Card>
        )}
      </Tabs>
      <FindingDrawer findingId={findingId} onClose={close} onChanged={res.refresh} />
    </div>
  );
}
