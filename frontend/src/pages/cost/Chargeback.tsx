// /cost/chargeback — showback / chargeback by business unit, department, team, project, cost center, workspace or
// identity for a month. Direct = billed cost attributed by tags / mapping; proportional allocation spreads the
// unattributed shared cost by each unit's share (allocated, labelled with the rule). Labour estimate tab: admin hours ×
// rate card (estimate); support effort is not available without an ITSM integration.
import { Download, Receipt, Users } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  BasisBadge, Button, Card, Column, DataTable, EmptyState, KpiTile, NotAvailable, PageHeader, Segmented, SkeletonCard, Tabs,
} from "../../components";
import type { SourceMeta } from "../../components";
import { useApi } from "../../hooks/useApi";
import { apiUrl, withQuery } from "../../lib/api";
import { downloadText, toCsv } from "../../lib/csv";
import { usd } from "../../lib/format";
import { ApiProblem, IdentityLink, MoneyHeader, ShareBar, useChartPalette } from "./lib/CostBits";
import { explorerHref, isNum, monthLabel, recentMonths } from "./lib/costLib";
import type { ChargebackData, ChargebackDimension, ChargebackRow, LaborData } from "./lib/costTypes";

const DIMS: { value: ChargebackDimension; label: string }[] = [
  { value: "business_unit", label: "Business unit" }, { value: "department", label: "Department" }, { value: "team", label: "Team" },
  { value: "project", label: "Project" }, { value: "cost_center", label: "Cost center" }, { value: "workspace", label: "Workspace" },
  { value: "identity", label: "Identity" },
];
const DIM_LABEL = Object.fromEntries(DIMS.map((d) => [d.value, d.label])) as Record<ChargebackDimension, string>;
type Allocation = "direct" | "proportional";

function StackedUnits({ rows, allocation, testId = "chargeback-bars" }: { rows: ChargebackRow[]; allocation: Allocation; testId?: string }) {
  const { colors } = useChartPalette();
  const top = Math.max(0, ...rows.map((r) => (r.total ?? 0)));
  if (!rows.length) return null;
  return (
    <div className="space-y-2" data-testid={testId}>
      <ol className="space-y-1.5">
        {rows.slice(0, 12).map((r) => {
          const direct = r.direct_billed ?? 0;
          const alloc = allocation === "proportional" ? (r.allocated_shared ?? 0) : 0;
          return (
            <li key={r.key} className="grid grid-cols-[minmax(7rem,12rem)_1fr_auto] items-center gap-3 text-ui-xs">
              <span className="truncate" title={r.label || r.key}>{r.label || r.key}</span>
              <span className="flex h-3 overflow-hidden rounded-full bg-muted" role="img"
                aria-label={`${r.label || r.key}: ${usd(direct)} direct billed${alloc ? ` + ${usd(alloc)} allocated` : ""}`}>
                <span style={{ width: top ? `${(direct / top) * 100}%` : 0, background: colors[0] }} />
                {alloc > 0 && <span style={{ width: top ? `${(alloc / top) * 100}%` : 0, background: "hsl(var(--basis-allocated))", marginLeft: 2 }} />}
              </span>
              <span className="w-20 text-right font-mono tabular-nums">{usd(r.total ?? direct + alloc)}</span>
            </li>
          );
        })}
      </ol>
      <ul className="flex flex-wrap gap-4 text-ui-2xs text-muted-foreground">
        <li className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: colors[0] }} />Direct (billed)</li>
        {allocation === "proportional" && <li className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: "hsl(var(--basis-allocated))" }} />Allocated shared</li>}
      </ul>
    </div>
  );
}

function ChargebackTab({ dimension, month, allocation, onMeta }: { dimension: ChargebackDimension; month: string; allocation: Allocation; onMeta: (m: SourceMeta) => void }) {
  const params = { dimension, month, allocation };
  const res = useApi<ChargebackData>(withQuery("/cost/chargeback", params));
  useEffect(() => { onMeta({ source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason }); }, [res.source, res.as_of, res.degraded_reason, onMeta]);
  const [exportNote, setExportNote] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const d = res.data;
  const rows = useMemo(() => (Array.isArray(d?.rows) ? d!.rows : []).slice().sort((a, b) => (b.total ?? 0) - (a.total ?? 0)), [d]);
  const direct = rows.reduce((s, r) => s + (r.direct_billed ?? 0), 0);
  const allocated = rows.reduce((s, r) => s + (r.allocated_shared ?? 0), 0);
  // proportional mode spreads the unattributed cost, so the backend reports it as 0 afterwards — show what was spread
  const unattributed = d?.unattributed_before_allocation ?? d?.unattributed_billed ?? null;
  const grand = direct + (allocation === "proportional" ? 0 : isNum(unattributed) ? unattributed : 0) + (allocation === "proportional" ? allocated : 0);
  const rule = d?.method ?? (allocation === "proportional" ? "unattributed shared cost spread in proportion to each unit's direct billed cost" : "direct attribution only — unattributed cost is reported separately");
  const hasLabour = rows.some((r) => isNum(r.labour_estimate));
  const filename = `chargeback-${dimension}-${month}-${allocation}.csv`;

  const columns: Column<ChargebackRow>[] = [
    {
      key: "label", header: DIM_LABEL[dimension], required: true, width: "32%", sortValue: (r) => r.label || r.key, csvValue: (r) => r.label || r.key,
      render: (r) => dimension === "identity" ? <IdentityLink identity={r.key} label={r.label || r.key} />
        : <Link onClick={(e) => e.stopPropagation()} className="hover:underline" to={explorerHref([{ dim: dimension, key: r.key, label: r.label }], "resource", { from: `${month}-01`, to: lastDay(month) })}>{r.label || r.key}</Link>,
    },
    { key: "direct_billed", header: <MoneyHeader label="Direct" basis="billed" />, label: "Direct (billed)", format: "usd" },
    ...(allocation === "proportional" ? [{
      key: "allocated_shared", header: <MoneyHeader label="Shared" basis="allocated" rule={rule} />, label: `Allocated shared (allocated; rule: ${rule})`, format: "usd" as const,
    }] : []),
    {
      key: "total", header: <MoneyHeader label="Total" basis={allocation === "proportional" ? "allocated" : "billed"} rule={allocation === "proportional" ? rule : null} />,
      label: allocation === "proportional" ? "Total (direct billed + allocated)" : "Total (billed)", format: "usd",
    },
    { key: "share_pct", header: "Share", width: 150, render: (r) => <ShareBar pct={r.share_pct} />, csvValue: (r) => r.share_pct },
    ...(hasLabour ? [{ key: "labour_estimate", header: <MoneyHeader label="Labour" basis="estimate" method="admin active hours × rate card" />, label: "Labour (estimate)", format: "usd" as const }] : []),
  ];

  const exportCsv = async () => {
    setBusy(true); setExportNote(null);
    try {
      const res2 = await fetch(apiUrl(withQuery("/cost/chargeback/export", { format: "csv", ...params })), { headers: { Accept: "text/csv" } });
      if (!res2.ok) throw new Error(`server export answered ${res2.status}`);
      downloadText(filename, await res2.text());
      setExportNote("Exported by the server and recorded in the export log.");
    } catch (e) {
      const header = columns.map((c) => c.label ?? (typeof c.header === "string" ? c.header : c.key));
      const body = rows.map((r) => columns.map((c) => (c.csvValue ? c.csvValue(r) : (r as unknown as Record<string, string | number | null>)[c.key] ?? "")));
      downloadText(filename, toCsv(header, body as (string | number | null)[][]));
      setExportNote(`The server export is unavailable (${e instanceof Error ? e.message : String(e)}), so the CSV was built in your browser — it is NOT recorded in the export log.`);
    } finally {
      setBusy(false);
    }
  };

  if (res.loading && !d) return <SkeletonCard lines={8} />;
  if (res.error && !d) return <ApiProblem error={res.error} endpoint="/api/cost/chargeback" onRetry={res.refresh} />;

  return (
    <div className={`space-y-4 ${res.loading ? "opacity-60" : ""}`} data-testid="chargeback-tab" data-allocation={allocation}>
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile label="Direct attributed" value={direct} format="usd" basis="billed" testId="kpi-direct" hint={grand ? `${((direct / grand) * 100).toFixed(1)}% of the month` : undefined} />
        <KpiTile label="Unattributed shared" value={unattributed} format="usd" basis="billed" testId="kpi-unattributed"
          tone={isNum(unattributed) && grand > 0 && unattributed / grand > 0.1 ? "warning" : "default"}
          hint={allocation === "proportional" ? "spread below by rule" : "not charged to anyone in direct mode"} />
        <KpiTile label="Allocated by rule" value={allocation === "proportional" ? allocated : null} format="usd" basis="allocated" method={rule} testId="kpi-allocated"
          hint={allocation === "direct" ? "switch to proportional to allocate" : undefined} />
        <KpiTile label={`${DIM_LABEL[dimension]}s charged`} value={rows.length} format="num" testId="kpi-units" />
      </div>

      <div className="flex flex-wrap items-start gap-2 rounded-lg border border-basis-allocated/35 bg-basis-allocated/5 px-3 py-2 text-ui-xs" data-testid="allocation-rule">
        <BasisBadge basis={allocation === "proportional" ? "allocated" : "billed"} rule={allocation === "proportional" ? rule : null} />
        <span><span className="font-semibold">{allocation === "proportional" ? "Proportional allocation" : "Direct only"}:</span> {rule.replace(/^(proportional|direct)\s*:\s*/i, "").replace(/\.$/, "")}.</span>
      </div>

      <div className="grid gap-4 xl:grid-cols-5">
        <Card className="xl:col-span-2" title={`${monthLabel(month)} by ${DIM_LABEL[dimension].toLowerCase()}`} subtitle="Top 12 by total.">
          {rows.length ? <StackedUnits rows={rows} allocation={allocation} /> : <EmptyState compact title="Nothing to charge" message="No billed cost carries this dimension for the month." />}
        </Card>
        <Card className="xl:col-span-3" title="Statement" subtitle="Click a unit to see its resources in the explorer."
          actions={<Button size="sm" icon={<Download size={13} />} onClick={() => void exportCsv()} disabled={busy || !rows.length} data-testid="chargeback-export">{busy ? "Exporting…" : "Export CSV"}</Button>}>
          <DataTable<ChargebackRow> testId="chargeback-table" columns={columns} rows={rows} rowKey={(r) => r.key} exportName={false} dense
            initialSort={{ key: "total", dir: "desc" }} empty={<EmptyState compact title="No rows" />} />
          {exportNote && <p className="mt-2 text-ui-2xs text-muted-foreground" data-testid="export-note">{exportNote}</p>}
        </Card>
      </div>
    </div>
  );
}

function lastDay(month: string): string {
  const d = new Date(`${month}-01T00:00:00Z`);
  d.setUTCMonth(d.getUTCMonth() + 1);
  d.setUTCDate(0);
  return d.toISOString().slice(0, 10);
}

function LabourTab({ month, onMeta }: { month: string; onMeta: (m: SourceMeta) => void }) {
  const res = useApi<LaborData>(withQuery("/cost/labor", { month }));
  useEffect(() => { onMeta({ source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason }); }, [res.source, res.as_of, res.degraded_reason, onMeta]);
  const d = res.data;
  const rows = Array.isArray(d?.rows) ? d!.rows : [];
  const method = d?.method ?? "distinct 15-minute buckets with admin/ops actions × 0.25 h × the role's rate card";
  const hours = d?.hours ?? rows.reduce((s, r) => s + (r.active_hours ?? 0), 0);
  const missing = d?.roles_without_rate ?? [...new Set(rows.filter((r) => !isNum(r.rate)).map((r) => r.role).filter(Boolean) as string[])];
  const priced = rows.filter((r) => isNum(r.estimate));
  const total = priced.length ? (d?.total ?? priced.reduce((s, r) => s + (r.estimate ?? 0), 0)) : null;
  type LRow = LaborData["rows"][number];
  const columns: Column<LRow>[] = [
    { key: "principal_name", header: "Person", required: true,
      render: (r) => (r.principal_key ? <IdentityLink identity={r.principal_key} label={r.principal_name} /> : r.principal_name) },
    { key: "role", header: "Role", render: (r) => (r.role ?? "—").replace(/_/g, " ") },
    { key: "active_hours", header: "Active hours", format: "num1", title: "Distinct 15-minute buckets with admin/ops actions × 0.25" },
    { key: "rate", header: <MoneyHeader label="Rate / h" basis="estimate" method="pcc.rate_card (FinOps-maintained)" />, label: "Rate per hour (estimate)", format: "usd",
      render: (r) => (isNum(r.rate) ? usd(r.rate) : <span className="text-warning">no rate</span>) },
    { key: "estimate", header: <MoneyHeader label="Labour" basis="estimate" method={method} />, label: "Labour (estimate)", format: "usd",
      render: (r) => (isNum(r.estimate) ? usd(r.estimate) : <span className="text-muted-foreground">—</span>) },
  ];
  if (res.loading && !d) return <SkeletonCard lines={6} />;
  if (res.error && !d) return <ApiProblem error={res.error} endpoint="/api/cost/labor" onRetry={res.refresh} />;
  return (
    <div className="space-y-4" data-testid="labour-tab">
      <div className="grid gap-3 sm:grid-cols-3">
        <KpiTile label="Admin labour estimate" value={total} format="usd" basis="estimate" method={method} testId="kpi-labour"
          hint={missing.length ? `no rate card for ${missing.map((m) => m.replace(/_/g, " ")).join(", ")}` : undefined} tone={missing.length ? "warning" : "default"} />
        <KpiTile label="Active admin hours" value={hours} format="num1" testId="kpi-hours" hint="from the audit log" />
        <KpiTile label="People" value={rows.length} format="num" icon={<Users size={13} />} testId="kpi-people" />
      </div>
      {missing.length > 0 && (
        <div role="status" data-testid="missing-rates" className="rounded-lg border border-warning/40 bg-warning/8 px-3 py-2 text-ui-xs">
          <span className="font-semibold">Labour cannot be priced for {missing.map((m) => m.replace(/_/g, " ")).join(", ")}</span> — the rate card has no hourly rate for {missing.length === 1 ? "that role" : "those roles"}. Hours are shown; no dollar figure is invented. A finops admin sets rates on <Link className="underline" to="/admin">Admin</Link>.
        </div>
      )}
      <Card title={`Platform operations effort — ${monthLabel(month)}`} subtitle={<>Method: {method}. An estimate of hands-on admin time, not a timesheet.</>}>
        <DataTable<LRow> testId="labour-table" columns={columns} rows={rows} rowKey={(r, i) => `${r.principal_name}-${i}`} exportName={`labour-estimate-${month}`} dense
          initialSort={{ key: "estimate", dir: "desc" }}
          empty={<EmptyState compact title="No admin activity" message="No permission, compute or SCIM management actions were recorded for the month." />} />
      </Card>
      <NotAvailable what="Support / ticket effort" integration={d?.support_effort?.integration_required || "ITSM (ServiceNow / Jira Service Management)"} />
      <p className="text-ui-2xs text-muted-foreground">Rates come from the rate card on <Link className="underline" to="/admin">Admin</Link> (finops admins maintain it). Change a rate and the estimate follows; billed cost never does.</p>
    </div>
  );
}

export default function Chargeback() {
  const months = useMemo(() => recentMonths(6), []);
  const [tab, setTab] = useState<"chargeback" | "labour">("chargeback");
  const [dimension, setDimension] = useState<ChargebackDimension>("business_unit");
  const [month, setMonth] = useState(months[0]);
  const [allocation, setAllocation] = useState<Allocation>("direct");
  const [meta, setMeta] = useState<SourceMeta | null>(null);

  return (
    <div className="space-y-4" data-testid="cost-chargeback">
      <PageHeader eyebrow="Cost Intelligence" title="Chargeback" icon={<Receipt size={18} />} meta={meta}
        subtitle="Showback and chargeback for a month. Direct cost is billed and attributed by tags and the workspace mapping; shared cost is allocated by an explicit rule; admin labour is an estimate." />

      <Card bodyClassName="flex flex-wrap items-end gap-3" testId="chargeback-controls">
        <label className="flex flex-col gap-1">
          <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Month</span>
          <select name="month" value={month} onChange={(e) => setMonth(e.target.value)} aria-label="Month" data-testid="month-select"
            className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-sm">
            {months.map((m, i) => <option key={m} value={m}>{monthLabel(m)}{i === 0 ? " (to date)" : ""}</option>)}
          </select>
        </label>
        {tab === "chargeback" && (
          <>
            <label className="flex flex-col gap-1">
              <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Charge to</span>
              <select name="dimension" value={dimension} onChange={(e) => setDimension(e.target.value as ChargebackDimension)} aria-label="Charge to" data-testid="dimension-select"
                className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-sm">
                {DIMS.map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
              </select>
            </label>
            <div className="flex flex-col gap-1">
              <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Shared cost</span>
              <Segmented<Allocation> label="Allocation" value={allocation} onChange={setAllocation}
                options={[{ value: "direct", label: "Direct only", title: "Charge only what is attributed; report the rest as unattributed" },
                  { value: "proportional", label: "Proportional", title: "Spread unattributed shared cost by each unit's direct share" }]} />
            </div>
          </>
        )}
        <p className="ml-auto max-w-md text-ui-2xs text-muted-foreground">The current month is month-to-date, so its totals still grow until the month closes.</p>
      </Card>

      <Tabs value={tab} onChange={setTab} label="Chargeback views" tabs={[{ id: "chargeback", label: "Showback / chargeback", icon: <Receipt size={14} /> }, { id: "labour", label: "Labour estimate", icon: <Users size={14} /> }]}>
        {tab === "chargeback" ? <ChargebackTab dimension={dimension} month={month} allocation={allocation} onMeta={setMeta} /> : <LabourTab month={month} onMeta={setMeta} />}
      </Tabs>
    </div>
  );
}
