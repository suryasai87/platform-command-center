// /cost/optimization — recommendations grouped by type with their estimated monthly savings (method on hover), the
// evidence behind each, accept / dismiss (with a note), and the governed fix (LIVE only on sandbox objects, else a
// dry-run). Plus the compute inventory (idle filter) and job cost (failed-run spend, all-purpose compute for jobs).
import { Check, Cpu, FileSearch, ListChecks, RotateCcw, Search, Server, TrendingDown, Workflow, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  BasisBadge, Button, Card, Column, ConfirmModal, DataTable, Drawer, EmptyState, FilterChip, JsonView, KeyValue, KpiTile, PageHeader,
  SeverityBadge, SkeletonCard, StatusChip, Tabs, Tooltip,
} from "../../components";
import type { SourceMeta } from "../../components";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { post, withQuery } from "../../lib/api";
import { ago, dateTime, duration, formatValue, num, usd } from "../../lib/format";
import type { Severity } from "../../lib/types";
import { ApiProblem, IdentityLink, MoneyHeader, StoreNotice } from "./lib/CostBits";
import { explorerHref, isNum, itemsOf, money, objectOf, recTypeLabel, resourceTypeLabel } from "./lib/costLib";
import type { InventoryRow, JobCostRow, ListData, MoneyLike, Rec } from "./lib/costTypes";
import { GovernedAction } from "./lib/GovernedAction";
import { ResourceDrawer, ResourceRefWithLabel } from "./lib/ResourceDrawer";

type Tab = "recs" | "inventory" | "jobs";
const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const STATUS_OPTIONS = [
  { value: "open", label: "Open" }, { value: "accepted", label: "Accepted" }, { value: "dismissed", label: "Dismissed" }, { value: "", label: "All" },
];

interface OptimizationData extends ListData<Rec> { total_est_monthly_savings?: number | null }

const recStatus = (r: Rec) => (r.state?.status || "open").toLowerCase();

function useWriteBlocker(storeDown = false): string | null {
  const { me, can } = useMe();
  if (!me) return "Signed-in user unavailable.";
  if (me.kiosk) return "Read-only deployment (kiosk mode).";
  if (!can("finops_admin")) return "Needs the finops admin role (or platform admin).";
  if (storeDown) return "The app store (Lakebase) is unreachable — decisions cannot be saved right now.";
  return null;
}

function RecStateButtons({ rec, onState, storeDown }: { rec: Rec; onState: (r: Rec, s: "accepted" | "dismissed" | "open") => void; storeDown?: boolean }) {
  const blocker = useWriteBlocker(storeDown);
  const st = recStatus(rec);
  return (
    <span className="inline-flex items-center gap-1">
      {st === "open" ? (
        <>
          <Button size="sm" variant="ghost" icon={<Check size={12} />} disabled={!!blocker} title={blocker ?? "Accept — the owner will act on it"} onClick={(e) => { e.stopPropagation(); onState(rec, "accepted"); }} data-testid="rec-accept">Accept</Button>
          <Button size="sm" variant="ghost" icon={<X size={12} />} disabled={!!blocker} title={blocker ?? "Dismiss with a note"} onClick={(e) => { e.stopPropagation(); onState(rec, "dismissed"); }} data-testid="rec-dismiss">Dismiss</Button>
        </>
      ) : (
        <Button size="sm" variant="ghost" icon={<RotateCcw size={12} />} disabled={!!blocker} title={blocker ?? "Reopen"} onClick={(e) => { e.stopPropagation(); onState(rec, "open"); }} data-testid="rec-reopen">Reopen</Button>
      )}
    </span>
  );
}

type MetaSink = (m: SourceMeta) => void;

function useReportMeta(res: SourceMeta, onMeta: MetaSink) {
  useEffect(() => { onMeta({ source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason }); }, [res.source, res.as_of, res.degraded_reason, onMeta]);
}

function RecsTab({ onResource, onMeta }: { onResource: (r: ResourceRefWithLabel) => void; onMeta: MetaSink }) {
  const [sp, setSp] = useSearchParams();
  const [status, setStatus] = useState("open");
  const [q, setQ] = useState(sp.get("q") ?? "");
  const dq = useDebounced(q, 300);
  const [sevOn, setSevOn] = useState<Set<string>>(new Set(SEVERITIES));
  const [pending, setPending] = useState<{ rec: Rec; status: "accepted" | "dismissed" | "open" } | null>(null);
  const res = useApi<OptimizationData>(withQuery("/cost/optimization", { status: status || null, q: dq || null, limit: 500 }));
  useReportMeta(res, onMeta);
  const storeDown = (res.data?.store as { ok?: boolean } | undefined)?.ok === false;
  const { me } = useMe();
  const liveMode = me?.execution_mode === "sandbox_live";
  const recs = useMemo(() => itemsOf<Rec>(res.data), [res.data]);
  const shown = recs.filter((r) => sevOn.has(String(r.severity).toLowerCase()));
  const groups = useMemo(() => {
    const m = new Map<string, Rec[]>();
    for (const r of shown) m.set(r.rec_type, [...(m.get(r.rec_type) ?? []), r]);
    return [...m.entries()].map(([type, items]) => ({
      type, items: items.sort((a, b) => (SEV_RANK[String(a.severity)] ?? 9) - (SEV_RANK[String(b.severity)] ?? 9) || (b.est_monthly_savings ?? 0) - (a.est_monthly_savings ?? 0)),
      savings: items.reduce((s, r) => s + (r.est_monthly_savings ?? 0), 0),
    })).sort((a, b) => b.savings - a.savings);
  }, [shown]);
  const total = isNum(res.data?.total_est_monthly_savings) ? res.data!.total_est_monthly_savings! : recs.reduce((s, r) => s + (r.est_monthly_savings ?? 0), 0);
  const fixable = recs.filter((r) => r.action_type).length;
  const sandbox = recs.filter((r) => r.action_type && r.is_sandbox).length;
  const openRec = recs.find((r) => r.rec_id === sp.get("rec")) ?? null;
  const setOpen = (r: Rec | null) => { const n = new URLSearchParams(sp); if (r) n.set("rec", r.rec_id); else n.delete("rec"); setSp(n, { replace: true }); };
  const sevCount = (s: string) => recs.filter((r) => String(r.severity).toLowerCase() === s).length;

  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile label="Est. monthly savings" value={res.data ? total : null} format="usd" basis="estimate" testId="kpi-total-savings" loading={res.loading && !res.data}
          method="sum of the listed recommendations' estimates — each carries its own method (hover a row's badge)" tone={total > 0 ? "success" : "default"} />
        <KpiTile label="Recommendations" value={res.data ? recs.length : null} format="num" loading={res.loading && !res.data} hint={`${groups.length} types`} testId="kpi-recs" />
        <KpiTile label="With a governed fix" value={res.data ? fixable : null} format="num" loading={res.loading && !res.data} hint="the rest are advisory" testId="kpi-fixable" />
        <KpiTile label="Live-capable (sandbox)" value={res.data ? sandbox : null} format="num" loading={res.loading && !res.data} testId="kpi-sandbox"
          definition="Only sandbox ledger objects are changed for real. Every other fix runs as a recorded dry-run — no change made." />
      </div>

      <StoreNotice store={res.data?.store} what="Accept / dismiss state" />
      <div className="flex flex-wrap items-center gap-2" data-testid="rec-filters">
        <label className="relative flex min-w-[14rem] items-center">
          <Search size={13} className="pointer-events-none absolute left-2.5 text-muted-foreground" />
          <input type="search" name="q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Resource, owner or title…" aria-label="Search recommendations"
            className="h-8 w-full rounded-lg border border-border bg-card/60 pl-8 pr-2 text-ui-sm outline-none focus:border-ring" />
        </label>
        <select name="status" aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)} data-testid="rec-status-filter"
          className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-sm">
          {STATUS_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        {SEVERITIES.map((s) => (
          <FilterChip key={s} active={sevOn.has(s)} count={sevCount(s)} color={`hsl(var(--sev-${s}))`}
            onClick={() => setSevOn((cur) => { const n = new Set(cur); if (n.has(s)) n.delete(s); else n.add(s); return n; })}>{s}</FilterChip>
        ))}
      </div>

      {res.loading && !res.data ? <SkeletonCard lines={8} />
        : res.error && !res.data ? <ApiProblem error={res.error} endpoint="/api/cost/optimization" onRetry={res.refresh} />
          : !groups.length ? (
            <EmptyState icon={<ListChecks size={22} />} title={recs.length ? "Nothing at the selected severities" : status === "open" ? "No open recommendations" : "No recommendations match"}
              message={recs.length ? "Turn a severity chip back on." : "Idle, oversized and mis-configured compute rules found nothing for this filter."} />
          ) : (
            <div className={`space-y-4 ${res.loading ? "opacity-60" : ""}`} data-testid="rec-groups">
              {groups.map((g, gi) => (
                <Card key={g.type} delay={gi} testId="rec-group"
                  title={<span className="flex items-center gap-2">{recTypeLabel(g.type)} <span className="rounded-full bg-muted px-1.5 font-mono text-ui-2xs text-muted-foreground">{g.items.length}</span></span>}
                  actions={<span className="inline-flex items-center gap-1.5 text-ui-sm"><span className="font-mono font-semibold" data-testid="group-savings">{usd(g.savings)}/mo</span><BasisBadge basis="estimate" method={g.items[0]?.savings_basis} /></span>}>
                  <ul className="divide-y divide-border/60">
                    {g.items.map((r) => {
                      const params = objectOf(r.action_params);
                      return (
                        <li key={r.rec_id} className="flex flex-wrap items-center gap-x-3 gap-y-2 py-2.5" data-testid="rec-row" data-rec={r.rec_id}>
                          <div className="min-w-0 flex-1 basis-[22rem]">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <SeverityBadge severity={r.severity} />
                              {recStatus(r) !== "open" && <StatusChip status={recStatus(r)} tone={recStatus(r) === "accepted" ? "info" : "neutral"} />}
                              {r.is_sandbox && <StatusChip status="sandbox" tone="violet" />}
                              <button type="button" className="truncate text-left text-ui-sm font-semibold hover:underline" onClick={() => setOpen(r)}>{r.title}</button>
                            </div>
                            <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-ui-2xs text-muted-foreground">
                              {r.resource_id && r.resource_type !== "OTHER" ? (
                                <button type="button" className="font-mono text-info hover:underline" onClick={() => onResource({ type: r.resource_type!, id: r.resource_id!, label: r.resource_name })}>
                                  {resourceTypeLabel(r.resource_type)} · {r.resource_name || r.resource_id}
                                </button>
                              ) : <span>{r.resource_name ?? "estate-wide"}</span>}
                              {r.owner && <span className="inline-flex items-center gap-1">owner <IdentityLink identity={r.owner} /></span>}
                              {r.first_seen_at && <span>first seen {ago(r.first_seen_at)}</span>}
                            </div>
                          </div>
                          <span className="inline-flex items-center gap-1.5 text-ui-sm" data-testid="rec-savings">
                            {r.est_monthly_savings === 0 ? <span className="text-ui-xs text-muted-foreground">no direct saving</span> : <span className="font-mono">{usd(r.est_monthly_savings)}/mo</span>}
                            <BasisBadge basis="estimate" method={r.savings_basis} />
                          </span>
                          <span className="inline-flex flex-wrap items-center gap-1">
                            <Button size="sm" variant="ghost" icon={<FileSearch size={12} />} onClick={() => setOpen(r)} data-testid="rec-evidence">Evidence</Button>
                            <RecStateButtons rec={r} storeDown={storeDown} onState={(rec, s) => setPending({ rec, status: s })} />
                            {r.action_type
                              ? <GovernedAction originType="recommendation" originId={r.rec_id} actionType={r.action_type} params={params} isSandbox={!!r.is_sandbox} onChanged={res.refresh} />
                              : <Tooltip content="No safe automated fix — the owner acts on it (or submit it for FinOps review from the evidence drawer)." width={260}><span tabIndex={0} className="rounded border border-dashed border-border px-1.5 py-0.5 text-ui-2xs text-muted-foreground">advisory</span></Tooltip>}
                          </span>
                        </li>
                      );
                    })}
                  </ul>
                </Card>
              ))}
            </div>
          )}

      <Drawer open={!!openRec} onClose={() => setOpen(null)} width={620} testId="rec-drawer"
        title={openRec?.title ?? ""} subtitle={openRec ? <span className="font-mono">{openRec.rec_type} · {openRec.rec_id}</span> : null}
        footer={openRec ? (
          <>
            <RecStateButtons rec={openRec} storeDown={storeDown} onState={(rec, s) => setPending({ rec, status: s })} />
            {openRec.action_type
              ? <GovernedAction originType="recommendation" originId={openRec.rec_id} actionType={openRec.action_type} params={objectOf(openRec.action_params)} isSandbox={!!openRec.is_sandbox} size="md" variant="primary" onChanged={res.refresh} />
              : <GovernedAction originType="recommendation" originId={openRec.rec_id} actionType="submit_for_review" label="Submit for review"
                params={{ subject: openRec.rec_id, note: openRec.title }} size="md" onChanged={res.refresh} />}
          </>
        ) : null}>
        {openRec && (
          <div className="space-y-4" data-testid="rec-detail">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={openRec.severity} />
              <StatusChip status={recStatus(openRec)} tone={recStatus(openRec) === "accepted" ? "info" : recStatus(openRec) === "open" ? "warning" : "neutral"} />
              {openRec.action_type ? (
                <StatusChip status={openRec.is_sandbox && liveMode ? "LIVE" : "DRY_RUN"} label={openRec.is_sandbox && liveMode ? "Fix runs live (sandbox object)" : "Fix is a dry-run — no change made"} />
              ) : <StatusChip status="advisory" />}
            </div>
            <div className="rounded-lg border border-border/80 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="num text-ui-2xl">{usd(openRec.est_monthly_savings)}</span><span className="text-ui-xs text-muted-foreground">per month</span>
                <BasisBadge basis="estimate" method={openRec.savings_basis} />
              </div>
              <p className="mt-1 text-ui-xs text-muted-foreground" data-testid="rec-method">{openRec.savings_basis ?? "No method recorded."}</p>
            </div>
            <KeyValue items={[
              { label: "Resource", value: openRec.resource_id && openRec.resource_type !== "OTHER"
                ? <button type="button" className="text-info hover:underline" onClick={() => onResource({ type: openRec.resource_type!, id: openRec.resource_id!, label: openRec.resource_name })}>{openRec.resource_name || openRec.resource_id}</button>
                : openRec.resource_name },
              { label: "Type", value: resourceTypeLabel(openRec.resource_type) },
              { label: "Owner", value: openRec.owner ? <IdentityLink identity={openRec.owner} /> : null },
              { label: "Workspace", value: openRec.workspace_id, mono: true },
              { label: "First seen", value: openRec.first_seen_at ? dateTime(openRec.first_seen_at) : null },
              { label: "Fix", value: openRec.action_type ? <span className="font-mono">{openRec.action_type}</span> : "advisory only" },
              ...(openRec.state?.updated_by ? [{ label: "Last decision", wide: true, value: <>{openRec.state.status} by {openRec.state.updated_by} {ago(openRec.state.updated_at ?? null)}{openRec.state.note ? <> — “{openRec.state.note}”</> : null}</> }] : []),
            ]} />
            <div>
              <h3 className="mb-1.5 text-ui-sm font-bold">Evidence</h3>
              <KeyValue columns={2} testId="rec-evidence-kv" items={Object.entries(objectOf(openRec.evidence)).map(([k, v]) => ({
                label: k.replace(/_/g, " "), value: Array.isArray(v) ? v.join(", ") : typeof v === "boolean" ? (v ? "yes" : "no") : typeof v === "number" ? num(v, v % 1 ? 1 : 0) : formatValue(v),
                mono: typeof v === "number",
              }))} />
            </div>
            {openRec.action_type && (
              <div>
                <h3 className="mb-1.5 text-ui-sm font-bold">Proposed change</h3>
                <JsonView value={objectOf(openRec.action_params)} open={2} />
                <p className="mt-1.5 text-ui-2xs text-muted-foreground">The governed fix previews the exact API call, its rollback and blast radius before anything is requested; it needs approval and a signed one-use confirm token to run.</p>
              </div>
            )}
            {openRec.resource_id && openRec.resource_type !== "OTHER" && (
              <Link to={explorerHref([{ dim: "resource", key: openRec.resource_id, label: openRec.resource_name }], "identity")} className="inline-flex items-center gap-1.5 text-ui-xs font-semibold text-primary hover:underline">
                <Search size={12} /> Who spends on this resource (explorer)
              </Link>
            )}
          </div>
        )}
      </Drawer>

      <ConfirmModal open={!!pending} onCancel={() => setPending(null)} testId="rec-state-modal"
        title={pending ? `${pending.status === "accepted" ? "Accept" : pending.status === "dismissed" ? "Dismiss" : "Reopen"} — ${pending.rec.title}` : ""}
        tone={pending?.status === "dismissed" ? "danger" : "primary"}
        confirmLabel={pending?.status === "accepted" ? "Accept" : pending?.status === "dismissed" ? "Dismiss" : "Reopen"}
        message={pending?.status === "dismissed" ? "Dismissed recommendations stay on record with your note; the rule will not re-raise them as open." : pending?.status === "accepted" ? "Accepting records that the owner will act on it. It does not change the platform — use the fix for that." : "Back to open."}
        reason={pending?.status === "dismissed" ? { label: "Why dismiss it? (recorded in the audit trail)", minLength: 5 } : { label: "Note (optional, recorded in the audit trail)", minLength: 0 }}
        onConfirm={async (note) => {
          await post(`/cost/optimization/${encodeURIComponent(pending!.rec.rec_id)}/state`, { status: pending!.status, note: note || null });
          setPending(null);
          res.refresh();
        }} />
    </div>
  );
}

function InventoryTab({ onResource, onMeta }: { onResource: (r: ResourceRefWithLabel) => void; onMeta: MetaSink }) {
  const [idle, setIdle] = useState(false);
  const [type, setType] = useState("");
  const res = useApi<ListData<InventoryRow>>(withQuery("/cost/inventory", { idle: idle ? "true" : null, resource_type: type || null, limit: 1000 }));
  useReportMeta(res, onMeta);
  const rows = itemsOf<InventoryRow>(res.data);
  const idleRule = res.data?.idle_rule as string | undefined;
  const invNote = res.data?.note as string | undefined;
  const idleH = rows.reduce((s, r) => s + (r.idle_running_hours ?? 0), 0);
  const spend = rows.reduce((s, r) => s + (r.billed_cost_30d ?? 0), 0);
  const types = [...new Set(rows.map((r) => r.resource_type))].sort();
  const columns: Column<InventoryRow>[] = [
    {
      key: "resource_name", header: "Resource", required: true, filterValue: (r) => `${r.resource_name ?? ""} ${r.resource_id}`,
      render: (r) => <div className="min-w-0"><div className="flex items-center gap-1.5 truncate font-medium">{r.is_gpu && <Cpu size={12} className="text-warning" aria-label="GPU" />}{r.resource_name || r.resource_id}{r.is_sandbox && <StatusChip status="sandbox" tone="violet" />}</div><div className="truncate font-mono text-ui-2xs text-muted-foreground">{resourceTypeLabel(r.resource_type)} · {r.resource_id}</div></div>,
    },
    { key: "owner", header: "Owner", render: (r) => <IdentityLink identity={r.owner} />, filterValue: (r) => r.owner ?? "" },
    { key: "state", header: "State", render: (r) => <StatusChip status={r.state} /> },
    { key: "size", header: "Size", sortable: false, csvValue: (r) => r.warehouse_size ?? r.node_type ?? "",
      render: (r) => <span className="font-mono text-ui-xs">{r.warehouse_size ?? r.node_type ?? "—"}{isNum(r.max_workers) ? ` · ${r.min_workers ?? 0}–${r.max_workers}w` : ""}</span> },
    { key: "autostop", header: "Auto-stop", sortValue: (r) => r.autotermination_minutes ?? r.auto_stop_mins, csvValue: (r) => r.autotermination_minutes ?? r.auto_stop_mins ?? "",
      render: (r) => { const v = r.autotermination_minutes ?? r.auto_stop_mins; return v === 0 ? <span className="font-semibold text-destructive">off</span> : isNum(v) ? <span className={v > 60 ? "text-warning" : ""}>{duration(v)}</span> : "—"; } },
    { key: "running_hours", header: "Running h (7 d)", format: "num1" },
    { key: "idle_running_hours", header: "Idle h (7 d)", format: "num1",
      render: (r) => isNum(r.idle_running_hours) ? <span className={isNum(r.running_hours) && r.running_hours > 0 && r.idle_running_hours / r.running_hours > 0.5 ? "text-warning" : ""}>{num(r.idle_running_hours, 1)}{isNum(r.running_hours) && r.running_hours > 0 ? <span className="text-muted-foreground"> ({((r.idle_running_hours / r.running_hours) * 100).toFixed(0)}%)</span> : null}</span> : "—" },
    { key: "avg_cpu_pct", header: "Avg CPU", format: "pct_raw" },
    { key: "billed_cost_30d", header: <MoneyHeader label="30 d" basis="billed" />, label: "Billed cost 30 d (billed)", format: "usd" },
  ];
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <KpiTile label="Resources" value={res.data ? rows.length : null} format="num" loading={res.loading && !res.data} icon={<Server size={13} />} testId="kpi-inventory" />
        <KpiTile label="Idle running hours (7 d)" value={res.data ? idleH : null} format="num1" loading={res.loading && !res.data} tone={idleH > 0 ? "warning" : "default"}
          definition="Hours a cluster ran with negligible CPU, a warehouse was up with no query in the hour, or an endpoint was provisioned without requests." testId="kpi-idle" />
        <KpiTile label="Spend of listed resources (30 d)" value={res.data ? spend : null} format="usd" basis="billed" loading={res.loading && !res.data} testId="kpi-inventory-spend" />
      </div>
      {res.error && !res.data ? <ApiProblem error={res.error} endpoint="/api/cost/inventory" onRetry={res.refresh} /> : (
        <DataTable<InventoryRow> testId="inventory-table" columns={columns} rows={rows} rowKey={(r) => r.resource_key} loading={res.loading} exportName="compute-inventory"
          onRowClick={(r) => onResource({ type: r.resource_type, id: r.resource_id, label: r.resource_name })} initialSort={{ key: "billed_cost_30d", dir: "desc" }}
          toolbar={<>
            <label className="inline-flex items-center gap-1.5 text-ui-xs font-semibold"><input type="checkbox" name="idle" checked={idle} onChange={(e) => setIdle(e.target.checked)} data-testid="idle-toggle" /> Idle only</label>
            <select name="resource_type" aria-label="Resource type" value={type} onChange={(e) => setType(e.target.value)} className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-xs">
              <option value="">All types</option>
              {(types.length ? types : ["CLUSTER", "SQL_WAREHOUSE", "SERVING_ENDPOINT", "INSTANCE_POOL", "APP", "LAKEBASE_PROJECT"]).map((t) => <option key={t} value={t}>{resourceTypeLabel(t)}</option>)}
            </select>
          </>}
          empty={<EmptyState compact title={idle ? "No idle compute" : "No inventory"} message={idle ? "Nothing ran idle in the last 7 days." : "The collector has not loaded compute_inventory yet."} />} />
      )}
      {(idleRule || invNote) && <p className="text-ui-2xs text-muted-foreground" data-testid="inventory-note">{[idleRule && `Idle rule: ${idleRule}.`, invNote].filter(Boolean).join(" ")}</p>}
    </div>
  );
}

function JobsTab({ onResource, onMeta }: { onResource: (r: ResourceRefWithLabel) => void; onMeta: MetaSink }) {
  const [failedOnly, setFailedOnly] = useState(false);
  const [kind, setKind] = useState("");
  const res = useApi<ListData<JobCostRow>>(withQuery("/cost/jobs", { failed_only: failedOnly ? "true" : null, compute_kind: kind || null, limit: 1000 }));
  useReportMeta(res, onMeta);
  const rows = itemsOf<JobCostRow>(res.data);
  const totals = (res.data?.totals ?? null) as { failed_run_cost?: MoneyLike } | null;
  const failedMoney = totals?.failed_run_cost ? money(totals.failed_run_cost, "estimate") : null;
  const failedCost = failedMoney?.amount ?? rows.reduce((s, r) => s + (r.failed_run_cost ?? 0), 0);
  const apCost = rows.filter((r) => r.compute_kind === "all_purpose").reduce((s, r) => s + (r.billed_cost ?? 0), 0);
  const apJobs = rows.filter((r) => r.compute_kind === "all_purpose").length;
  const columns: Column<JobCostRow>[] = [
    { key: "job_name", header: "Job", required: true, filterValue: (r) => `${r.job_name ?? ""} ${r.job_id}`,
      render: (r) => <div className="min-w-0"><div className="truncate font-medium">{r.job_name || r.job_id}{r.is_sandbox && <> <StatusChip status="sandbox" tone="violet" /></>}</div><div className="font-mono text-ui-2xs text-muted-foreground">{r.job_id}</div></div> },
    { key: "run_as", header: "Runs as", render: (r) => <IdentityLink identity={r.run_as} />, filterValue: (r) => r.run_as ?? "" },
    { key: "compute_kind", header: "Compute", render: (r) => <StatusChip status={r.compute_kind} tone={r.compute_kind === "all_purpose" ? "warning" : r.compute_kind === "serverless" ? "info" : "neutral"} label={(r.compute_kind ?? "").replace(/_/g, "-")} /> },
    { key: "runs", header: "Runs", format: "num" },
    { key: "failed_runs", header: "Failed", format: "num", render: (r) => <span className={(r.failed_runs ?? 0) > 0 ? "text-destructive" : ""}>{num(r.failed_runs)}</span> },
    { key: "billed_cost", header: <MoneyHeader label="30 d" basis="billed" />, label: "Billed cost 30 d (billed)", format: "usd" },
    { key: "failed_run_cost", header: <MoneyHeader label="Failed-run spend" basis="estimate" method="cost of runs whose result_state ≠ SUCCEEDED" />, label: "Failed-run spend (estimate)", format: "usd" },
    { key: "avg_duration_min", header: "Avg duration", format: "duration" },
    { key: "last_run_at", header: "Last run", format: "ago" },
  ];
  return (
    <div className="space-y-4">
      <div className="grid gap-3 sm:grid-cols-3">
        <KpiTile label="Failed-run spend (30 d)" value={res.data ? failedCost : null} format="usd" basis="estimate" method={failedMoney?.method ?? "cost of runs whose result_state ≠ SUCCEEDED"} loading={res.loading && !res.data}
          tone={failedCost > 0 ? "warning" : "default"} testId="kpi-failed-spend" />
        <KpiTile label="Jobs on all-purpose compute" value={res.data ? apJobs : null} format="num" loading={res.loading && !res.data} tone={apJobs ? "warning" : "default"}
          hint="job compute is cheaper per DBU" testId="kpi-ap-jobs" />
        <KpiTile label="All-purpose job spend (30 d)" value={res.data ? apCost : null} format="usd" basis="billed" loading={res.loading && !res.data} testId="kpi-ap-spend" />
      </div>
      {res.error && !res.data ? <ApiProblem error={res.error} endpoint="/api/cost/jobs" onRetry={res.refresh} /> : (
        <DataTable<JobCostRow> testId="jobs-table" columns={columns} rows={rows} rowKey={(r) => r.job_id} loading={res.loading} exportName="job-cost"
          onRowClick={(r) => onResource({ type: "JOB", id: r.job_id, label: r.job_name })} initialSort={{ key: "billed_cost", dir: "desc" }}
          toolbar={<>
            <label className="inline-flex items-center gap-1.5 text-ui-xs font-semibold"><input type="checkbox" name="failed_only" checked={failedOnly} onChange={(e) => setFailedOnly(e.target.checked)} data-testid="failed-toggle" /> With failures only</label>
            <select name="compute_kind" aria-label="Compute kind" value={kind} onChange={(e) => setKind(e.target.value)} className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-xs">
              <option value="">All compute</option><option value="serverless">Serverless</option><option value="job_cluster">Job cluster</option><option value="all_purpose">All-purpose</option>
            </select>
          </>}
          empty={<EmptyState compact title="No job cost" message="No job runs with cost in the last 30 days for this filter." />} />
      )}
    </div>
  );
}

export default function Optimization() {
  const [sp, setSp] = useSearchParams();
  const tab = (["recs", "inventory", "jobs"].includes(sp.get("tab") ?? "") ? sp.get("tab") : "recs") as Tab;
  const [drawer, setDrawer] = useState<ResourceRefWithLabel | null>(null);
  const [meta, setMeta] = useState<SourceMeta | null>(null);
  const setTab = (t: Tab) => { const n = new URLSearchParams(sp); if (t === "recs") n.delete("tab"); else n.set("tab", t); n.delete("rec"); setSp(n, { replace: true }); };

  return (
    <div className="space-y-4" data-testid="cost-optimization">
      <PageHeader eyebrow="Cost Intelligence" title="Optimization" icon={<TrendingDown size={18} />} meta={meta}
        subtitle="Idle, oversized and mis-configured compute with an estimated monthly saving (and the method behind it), the evidence, and a governed fix — live only on sandbox objects, a recorded dry-run everywhere else." />
      <Tabs<Tab> value={tab} onChange={setTab} label="Optimization views" tabs={[
        { id: "recs", label: "Recommendations", icon: <ListChecks size={14} /> },
        { id: "inventory", label: "Inventory", icon: <Server size={14} /> },
        { id: "jobs", label: "Jobs", icon: <Workflow size={14} /> },
      ]}>
        {tab === "recs" ? <RecsTab onResource={setDrawer} onMeta={setMeta} /> : tab === "inventory" ? <InventoryTab onResource={setDrawer} onMeta={setMeta} /> : <JobsTab onResource={setDrawer} onMeta={setMeta} />}
      </Tabs>
      <ResourceDrawer target={drawer} onClose={() => setDrawer(null)} />
    </div>
  );
}
