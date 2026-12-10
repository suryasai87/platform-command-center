// /cost/anomalies — spend anomalies (robust z-score on billed cost) with their drivers and a mini chart each, the
// near-real-time hourly spend (last 72 h) and unusual provisioning events (estimate per hour). Every item deep-links into
// the explorer and can be submitted for FinOps review through the governed workflow.
import { Activity, Cpu, Gauge, LineChart, Search, Server } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  BasisBadge, Card, Column, DataTable, EmptyState, FilterChip, KpiTile, PageHeader, Segmented, SeverityBadge, SkeletonCard, StatusChip,
} from "../../components";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../lib/api";
import { ago, date, dateTime, num, parseJson, pctRaw, usd } from "../../lib/format";
import type { Severity } from "../../lib/types";
import { ApiProblem, IdentityLink, MoneyHeader } from "./lib/CostBits";
import { AnomalyMiniChart, StackedCostChart } from "./lib/charts";
import { addDays, DIM_LABEL, Dimension, explorerHref, isNum, itemsOf, resourceTypeLabel, scopeDimension } from "./lib/costLib";
import type { Anomaly, ExploreData, HourlyRow, ListData, ProvisioningEvent } from "./lib/costTypes";
import { GovernedAction } from "./lib/GovernedAction";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const SEV_COLOR: Record<string, string> = {
  critical: "hsl(var(--sev-critical))", high: "hsl(var(--sev-high))", medium: "hsl(var(--sev-medium))", low: "hsl(var(--sev-low))",
};
/** Drivers of an anomaly are keys one level below its scope. */
const DRIVER_DIM: Record<string, Dimension> = { resource: "sku", workspace: "resource", product: "workspace", identity: "resource", sku: "resource" };
const SCOPES = ["workspace", "product", "sku", "resource", "identity"];

function drivers(a: Anomaly): { key: string; delta_usd: number | null; label?: string }[] {
  const v = parseJson<unknown>(a.top_drivers, []);
  return Array.isArray(v) ? (v as { key: string; delta_usd: number | null; label?: string }[]).filter((x) => x && x.key) : [];
}

function AnomalyCard({ a }: { a: Anomaly }) {
  const dim = scopeDimension(a.scope_type);
  const from = addDays(a.usage_date, -20);
  const to = addDays(a.usage_date, 3);
  const needSeries = !Array.isArray(a.trend) || a.trend.length < 2;
  const path = needSeries ? withQuery("/cost/explore", { group_by: dim ?? "product", ...(dim ? { [dim]: a.scope_key } : {}), from, to, grain: "day", basis: "billed", limit: 20 }) : null;
  const ex = useApi<ExploreData>(path);
  const points = useMemo(() => {
    if (!needSeries) return a.trend!.map((p) => ({ date: p.date, value: p.billed_cost }));
    const series = Array.isArray(ex.data?.series) ? ex.data!.series : [];
    const byDate = new Map<string, number>();
    for (const p of series) {
      if (dim && p.key !== a.scope_key && series.some((s) => s.key === a.scope_key)) continue;
      byDate.set(p.date, (byDate.get(p.date) ?? 0) + (p.billed_cost ?? p.cost ?? 0));
    }
    return [...byDate.entries()].sort(([x], [y]) => x.localeCompare(y)).map(([d, value]) => ({ date: d, value }));
  }, [a, ex.data, dim, needSeries]);
  const excess = isNum(a.actual_cost) && isNum(a.expected_cost) ? a.actual_cost - a.expected_cost : null;
  const sev = String(a.severity).toLowerCase();
  const investigate = explorerHref(dim ? [{ dim, key: a.scope_key, label: a.scope_label || a.scope_key }] : [], dim ? DRIVER_DIM[dim] : "product", { from, to });
  const ds = drivers(a);
  const dDim = dim ? DRIVER_DIM[dim] : null;

  return (
    <Card testId="anomaly-card" className={sev === "critical" ? "border-sev-critical/45" : sev === "high" ? "border-sev-high/40" : ""} bodyClassName="space-y-3">
      <div className="space-y-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={a.severity} />
          <span className="rounded border border-border px-1.5 py-px text-ui-2xs font-semibold uppercase tracking-wide text-muted-foreground">{dim ? DIM_LABEL[dim] : a.scope_type}</span>
          <span className="text-ui-2xs text-muted-foreground">{date(a.usage_date)}{a.detected_at ? ` · detected ${ago(a.detected_at)}` : ""}</span>
        </div>
        <h3 className="truncate text-ui-md font-bold" title={a.scope_key}>{a.scope_label || a.scope_key}</h3>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className="inline-flex items-center gap-1.5"><span className="num text-ui-xl font-medium">{usd(a.actual_cost)}</span><BasisBadge basis="billed" /></span>
          <span className="inline-flex items-center gap-1 text-ui-2xs text-muted-foreground">vs expected <span className="font-mono text-foreground">{usd(a.expected_cost)}</span> <BasisBadge basis="estimate" method="trailing 28-day median of daily billed cost" /></span>
          <span className="font-mono text-ui-xs text-destructive">{isNum(a.deviation_pct) ? `+${pctRaw(a.deviation_pct, 0)}` : "—"}</span>
        </div>
      </div>

      {points.length > 1 ? (
        <div>
          <AnomalyMiniChart points={points} day={a.usage_date} expected={a.expected_cost} mad={a.mad} color={SEV_COLOR[sev] ?? SEV_COLOR.medium} />
          <div className="mt-1 flex flex-wrap gap-x-3 text-ui-2xs text-muted-foreground">
            <span>daily billed, {date(points[0].date)} → {date(points[points.length - 1].date)}</span>
            <span>dashed = expected (trailing 28-day median)</span>
            {isNum(a.mad) && <span>band = normal range (|robust z| &lt; 3.5)</span>}
          </div>
        </div>
      ) : (
        <div className="space-y-1" data-testid="anomaly-meter">
          {[{ l: "Actual", v: a.actual_cost, c: SEV_COLOR[sev] ?? SEV_COLOR.medium }, { l: "Expected", v: a.expected_cost, c: "hsl(var(--muted-foreground) / 0.5)" }].map((r) => (
            <div key={r.l} className="flex items-center gap-2 text-ui-2xs">
              <span className="w-14 text-muted-foreground">{r.l}</span>
              <span className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
                <span className="block h-full rounded-full" style={{ background: r.c, width: `${isNum(r.v) && isNum(a.actual_cost) && a.actual_cost > 0 ? Math.min(100, (r.v / a.actual_cost) * 100) : 0}%` }} />
              </span>
              <span className="w-16 text-right font-mono">{usd(r.v)}</span>
            </div>
          ))}
          {ex.error && <div className="text-ui-2xs text-muted-foreground">Daily series unavailable ({ex.error.status === 404 ? "explorer API not mounted" : ex.error.message}).</div>}
        </div>
      )}

      <div className="grid grid-cols-3 gap-2 text-center">
        <div className="rounded-lg bg-muted/40 px-2 py-1.5"><div className="font-mono text-ui-sm">{usd(excess)}</div><div className="text-ui-2xs text-muted-foreground">excess (estimate)</div></div>
        <div className="rounded-lg bg-muted/40 px-2 py-1.5"><div className="font-mono text-ui-sm">{isNum(a.z_score) ? a.z_score.toFixed(1) : "—"}</div><div className="text-ui-2xs text-muted-foreground">robust z</div></div>
        <div className="rounded-lg bg-muted/40 px-2 py-1.5"><div className="font-mono text-ui-sm">{usd(a.mad)}</div><div className="text-ui-2xs text-muted-foreground">MAD</div></div>
      </div>

      {ds.length > 0 && (
        <div>
          <div className="mb-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Top drivers{dDim ? ` (${DIM_LABEL[dDim].toLowerCase()})` : ""}</div>
          <ul className="space-y-0.5" data-testid="anomaly-drivers">
            {ds.slice(0, 5).map((x) => (
              <li key={x.key} className="flex items-center justify-between gap-2 text-ui-xs">
                {dDim && dim ? (
                  <Link className="truncate font-mono text-info hover:underline" to={explorerHref([{ dim, key: a.scope_key, label: a.scope_label }, { dim: dDim, key: x.key, label: x.label }], undefined, { from, to })}>{x.label || x.key}</Link>
                ) : <span className="truncate font-mono">{x.label || x.key}</span>}
                <span className="shrink-0 font-mono text-destructive">{isNum(x.delta_usd) ? `+${usd(x.delta_usd)}` : "—"}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="flex flex-wrap items-center gap-2 border-t border-border/60 pt-3">
        <Link to={investigate} data-testid="investigate-link"
          className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-2.5 py-1 text-ui-xs font-semibold text-primary-foreground hover:bg-primary/90">
          <Search size={12} /> Investigate in explorer
        </Link>
        {a.scope_type === "identity" && <IdentityLink identity={a.scope_key} label="Identity's access" className="text-ui-xs font-semibold" />}
        <span className="ml-auto">
          <GovernedAction originType="manual" originId={a.anomaly_id} actionType="submit_for_review" label="Submit for review"
            params={{ subject: `cost_anomaly:${a.anomaly_id}`, note: `${String(a.severity)} spend anomaly on ${a.scope_label || a.scope_key} (${a.usage_date}): ${usd(a.actual_cost)} billed vs ${usd(a.expected_cost)} expected` }} />
        </span>
      </div>
    </Card>
  );
}

export default function Anomalies() {
  const [sp, setSp] = useSearchParams();
  const [since, setSince] = useState<"7" | "30" | "90">("30");
  const scope = sp.get("scope_type") ?? "";
  const [sevOn, setSevOn] = useState<Set<string>>(new Set(SEVERITIES));
  const [unusualOnly, setUnusualOnly] = useState(true);
  const { can } = useMe();

  const sinceDay = addDays(new Date().toISOString().slice(0, 10), -Number(since));
  const anomaliesPath = withQuery("/cost/anomalies", { scope_type: scope || null, since: sinceDay });
  const res = useApi<ListData<Anomaly> | Anomaly[]>(anomaliesPath);
  const method = !Array.isArray(res.data) ? (res.data?.method as string | undefined) : undefined;
  const hourly = useApi<ListData<HourlyRow> | HourlyRow[]>("/cost/hourly");
  const prov = useApi<ListData<ProvisioningEvent> | ProvisioningEvent[]>(withQuery("/cost/provisioning", { unusual: unusualOnly ? "true" : null }));

  const all = useMemo(() => itemsOf<Anomaly>(res.data as ListData<Anomaly>), [res.data]);
  const shown = all.filter((a) => sevOn.has(String(a.severity).toLowerCase()))
    .sort((x, y) => SEVERITIES.indexOf(String(x.severity).toLowerCase() as Severity) - SEVERITIES.indexOf(String(y.severity).toLowerCase() as Severity)
      || (y.usage_date ?? "").localeCompare(x.usage_date ?? ""));
  const counts = SEVERITIES.reduce<Record<string, number>>((acc, s) => ({ ...acc, [s]: all.filter((a) => String(a.severity).toLowerCase() === s).length }), {});
  const excess = all.reduce((s, a) => s + (isNum(a.actual_cost) && isNum(a.expected_cost) ? Math.max(0, a.actual_cost - a.expected_cost) : 0), 0);

  const hourlyRows = itemsOf<HourlyRow>(hourly.data as ListData<HourlyRow>);
  const hourlyNote = !Array.isArray(hourly.data) ? (hourly.data?.note as string | undefined) : undefined;
  const unusualRule = !Array.isArray(prov.data) ? (prov.data?.unusual_rule as string | undefined) : undefined;
  const hourlyPoints = hourlyRows.map((r) => ({ x: r.usage_hour, key: r.billing_origin_product || "Other", value: r.billed_cost }));
  const productRank = useMemo(() => {
    const t = new Map<string, number>();
    for (const r of hourlyRows) t.set(r.billing_origin_product || "Other", (t.get(r.billing_origin_product || "Other") ?? 0) + (r.billed_cost ?? 0));
    return [...t.entries()].sort((a, b) => b[1] - a[1]).map(([k]) => ({ key: k, label: k }));
  }, [hourlyRows]);
  const hours = [...new Set(hourlyRows.map((r) => r.usage_hour))].sort();
  const sumHours = (hs: string[]) => hourlyRows.filter((r) => hs.includes(r.usage_hour)).reduce((s, r) => s + (r.billed_cost ?? 0), 0);
  const last24 = hours.length >= 24 ? sumHours(hours.slice(-24)) : null;
  const prev24 = hours.length >= 48 ? sumHours(hours.slice(-48, -24)) : null;

  const events = itemsOf<ProvisioningEvent>(prov.data as ListData<ProvisioningEvent>).slice().sort((a, b) => (b.event_time ?? "").localeCompare(a.event_time ?? ""));
  const provColumns: Column<ProvisioningEvent>[] = [
    { key: "event_time", header: "When", format: "datetime", render: (e) => <span title={dateTime(e.event_time)}>{ago(e.event_time)}</span>, width: 90 },
    { key: "actor", header: "Actor · action", filterValue: (e) => `${e.actor ?? ""} ${e.action_name ?? ""}`, csvValue: (e) => e.actor ?? "",
      render: (e) => <div className="min-w-0"><IdentityLink identity={e.actor} /><div className="truncate font-mono text-ui-2xs text-muted-foreground">{e.action_name}</div></div> },
    { key: "action_name", header: "Action", mono: true, hidden: true },
    {
      key: "resource_name", header: "Resource", filterValue: (e) => `${e.resource_name ?? ""} ${e.resource_id ?? ""}`,
      render: (e) => <div className="min-w-0"><div className="truncate font-medium">{e.resource_name || e.resource_id}</div><div className="truncate font-mono text-ui-2xs text-muted-foreground">{resourceTypeLabel(e.resource_type)} · {e.resource_id}</div></div>,
    },
    { key: "size_label", header: "Size", render: (e) => <span className="inline-flex items-center gap-1.5">{e.is_gpu && <Cpu size={12} className="text-warning" aria-label="GPU" />}{e.size_label ?? "—"}</span> },
    {
      key: "est_hourly_cost", header: <MoneyHeader label="Est. $/h" basis="estimate" method="size × list price (system.billing.list_prices); null when the SKU is unknown" />,
      label: "Estimated hourly cost (estimate)", format: "usd",
    },
    { key: "is_unusual", header: "Flag", render: (e) => (e.is_unusual ? <StatusChip status="unusual" tone="warning" /> : <span className="text-muted-foreground">—</span>), csvValue: (e) => (e.is_unusual ? "unusual" : "") },
    {
      key: "actions", header: "", sortable: false, csvValue: () => "", align: "right",
      render: (e) => (
        <span className="inline-flex items-center gap-1.5">
          {e.resource_id && (
            <Link onClick={(ev) => ev.stopPropagation()} to={explorerHref([{ dim: "resource", key: e.resource_id, label: e.resource_name }], "identity")} title="Investigate in explorer"
              aria-label={`Investigate ${e.resource_name ?? e.resource_id} in the explorer`}
              className="inline-flex items-center rounded-md border border-border p-1 hover:bg-accent"><Search size={12} /></Link>
          )}
          <GovernedAction originType="manual" originId={e.event_id} actionType="submit_for_review" label="Review"
            params={{ subject: `provisioning_event:${e.event_id}`, note: `${e.actor ?? "unknown actor"} ran ${e.action_name ?? "a provisioning action"} on ${e.resource_name ?? e.resource_id} (${e.size_label ?? "size unknown"})` }} />
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-4" data-testid="cost-anomalies">
      <PageHeader eyebrow="Cost Intelligence" title="Anomalies" icon={<Activity size={18} />} meta={res}
        subtitle="Spend that broke its own pattern (robust z-score on billed cost against a trailing 28-day median), the last 72 hours hour by hour, and compute provisioned outside the norm."
        actions={<Segmented label="Look-back" size="sm" value={since} onChange={setSince} options={[{ value: "7", label: "7 d" }, { value: "30", label: "30 d" }, { value: "90", label: "90 d" }]} />} />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <KpiTile label="Anomalies in window" value={res.data ? all.length : null} format="num" loading={res.loading && !res.data} testId="kpi-anomalies"
          tone={counts.critical ? "danger" : counts.high ? "warning" : "default"} hint={`${counts.critical ?? 0} critical · ${counts.high ?? 0} high`} />
        <KpiTile label="Excess spend" value={res.data ? excess : null} format="usd" basis="estimate" method="Σ (actual billed − expected), expected = trailing 28-day median" loading={res.loading && !res.data} testId="kpi-excess"
          definition="Σ (actual − expected) over the anomalies in the window. Scopes overlap (a resource spike also lifts its workspace and product), so this over-counts across scope types." />
        <KpiTile label="Last 24 h" value={last24} format="usd" basis="billed" loading={hourly.loading && !hourly.data} testId="kpi-last24"
          delta={isNum(last24) && isNum(prev24) && prev24 > 0 ? ((last24 - prev24) / prev24) * 100 : null} deltaFormat="pct_raw" goodWhen="down" deltaLabel="vs prior 24 h" />
        <KpiTile label="Unusual provisioning" value={prov.data ? events.filter((e) => e.is_unusual).length : null} format="num" icon={<Server size={13} />} testId="kpi-provisioning"
          loading={prov.loading && !prov.data} hint="flagged by the unusual-provisioning rule"
          definition={unusualRule ?? "GPU, > 8 workers, warehouse ≥ Large, or an actor who never provisioned before"} />
      </div>

      <Card title="Spend anomalies" subtitle={method ? <>Method: {method}</> : "Each card: what spiked, by how much against its own baseline, which children drove it."}
        actions={<div className="flex flex-wrap items-center gap-1.5">
          {SEVERITIES.map((s) => (
            <FilterChip key={s} active={sevOn.has(s)} count={counts[s] ?? 0} color={SEV_COLOR[s]}
              onClick={() => setSevOn((cur) => { const n = new Set(cur); if (n.has(s)) n.delete(s); else n.add(s); return n; })}>{s}</FilterChip>
          ))}
          <select name="scope_type" aria-label="Scope type" value={scope} data-testid="scope-filter"
            onChange={(e) => { const n = new URLSearchParams(sp); if (e.target.value) n.set("scope_type", e.target.value); else n.delete("scope_type"); setSp(n); }}
            className="h-7 rounded-lg border border-border bg-card/60 px-2 text-ui-xs">
            <option value="">All scopes</option>
            {SCOPES.map((s) => <option key={s} value={s}>{DIM_LABEL[s as Dimension]}</option>)}
          </select>
        </div>}>
        {res.loading && !res.data ? (
          <div className="grid gap-4 lg:grid-cols-2"><SkeletonCard lines={6} /><SkeletonCard lines={6} /></div>
        ) : res.error && !res.data ? (
          <ApiProblem error={res.error} endpoint="/api/cost/anomalies" onRetry={res.refresh} />
        ) : !shown.length ? (
          <EmptyState icon={<Gauge size={22} />} title={all.length ? "No anomalies at the selected severities" : "No spend anomalies in the window"}
            message={all.length ? "Turn a severity chip back on to see the rest." : "Billed cost stayed within its normal range (|robust z| < 3.5) for every workspace, product, SKU, resource and identity."} />
        ) : (
          <div className="grid gap-4 lg:grid-cols-2" data-testid="anomaly-list">
            {shown.map((a) => <AnomalyCard key={a.anomaly_id} a={a} />)}
          </div>
        )}
      </Card>

      <Card title="Hourly spend — last 72 hours" subtitle={`Billed cost per hour by product (UTC)${hourly.as_of ? ` · collected ${ago(hourly.as_of)}` : ""}. ${hourlyNote ?? "The latest hours are incomplete until billing catches up."}`}
        actions={<BasisBadge basis="billed" />} testId="hourly-card">
        {hourly.loading && !hourly.data ? <SkeletonCard lines={5} />
          : hourly.error && !hourly.data ? <ApiProblem compact error={hourly.error} endpoint="/api/cost/hourly" onRetry={hourly.refresh} />
            : hourlyPoints.length ? (
              <StackedCostChart points={hourlyPoints} keys={productRank} height={240} bars testId="hourly-chart"
                xFormat={(v) => { const d = new Date(v); return Number.isNaN(d.getTime()) ? v : `${d.toLocaleDateString("en-GB", { day: "numeric", month: "short", timeZone: "UTC" })} ${String(d.getUTCHours()).padStart(2, "0")}h`; }} />
            ) : <EmptyState compact title="No hourly cost yet" message="The audit job loads cost_hourly every run; nothing has landed for the last 72 hours." />}
      </Card>

      <Card title="Provisioning events" subtitle="Clusters, warehouses, serving endpoints, apps and Lakebase projects created, resized or started (audit log, 30 days)."
        actions={<label className="inline-flex items-center gap-1.5 text-ui-xs font-semibold"><input type="checkbox" name="unusual" checked={unusualOnly} onChange={(e) => setUnusualOnly(e.target.checked)} data-testid="unusual-toggle" /> Unusual only</label>}>
        {prov.error && !prov.data ? <ApiProblem compact error={prov.error} endpoint="/api/cost/provisioning" onRetry={prov.refresh} /> : (
          <>
            <DataTable<ProvisioningEvent> testId="provisioning-table" columns={provColumns} rows={events} rowKey={(e) => e.event_id} loading={prov.loading}
              exportName="provisioning-events" dense
              empty={<EmptyState compact title={unusualOnly ? "No unusual provisioning" : "No provisioning events"} message={unusualOnly ? "Untick “Unusual only” to see every event." : "Nothing was provisioned in the window."} />} />
            {!can("finops_admin") && events.length > 0 && <p className="mt-2 text-ui-2xs text-muted-foreground">Submitting for review needs the finops admin role; you can still open the plan.</p>}
            <p className="mt-1 text-ui-2xs text-muted-foreground">{num(events.length)} events · est. $/h is an estimate from list prices × size, not a bill.</p>
          </>
        )}
      </Card>

      <p className="flex items-center gap-1.5 text-ui-2xs text-muted-foreground"><LineChart size={12} /><span>High and critical cost anomalies also raise in-app alerts — see <Link className="underline" to="/security/alerts?category=cost">Alerts</Link>.</span></p>
    </div>
  );
}
