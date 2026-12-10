// /cost/explorer — drill from the account down to a SKU, resource or identity. Every click on a row adds a filter
// chip (breadcrumb) and regroups by the next dimension; resource rows open the resource drawer. State lives in the URL
// so any view is a shareable deep link (anomalies, budgets and the Command Center link straight into it).
import { ChevronRight, Filter, Layers, LineChart, Search, ShieldCheck, Tag, X } from "lucide-react";
import { useMemo } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BasisBadge, Card, Column, DataTable, EmptyState, KpiTile, PageHeader, Segmented, SkeletonCard } from "../../components";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../lib/api";
import { num, pctDelta, shortDate, usd } from "../../lib/format";
import { ApiProblem, IdentityLink, MoneyHeader, ShareBar } from "./lib/CostBits";
import { StackedCostChart } from "./lib/charts";
import {
  Crumb, DIM_LABEL, DIMENSIONS, Dimension, ExplorerState, exploreQuery, isNum, nextDimension, RANGES, rangeDates, readExplorerState,
  resourceRef, resourceTypeLabel, writeExplorerState,
} from "./lib/costLib";
import type { ExploreData, ExploreRow } from "./lib/costTypes";
import { ResourceDrawer } from "./lib/ResourceDrawer";

const GROUPS = [...new Set(DIMENSIONS.map((d) => d.group))];
const TAG_DIMS = new Set<Dimension>(["business_unit", "department", "team", "environment", "project", "cost_center"]);

function monthTick(v: string): string {
  const d = new Date(`${v.slice(0, 7)}-01T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? v : d.toLocaleDateString("en-GB", { month: "short", year: "2-digit", timeZone: "UTC" });
}

export default function CostExplorer() {
  const [sp, setSp] = useSearchParams();
  const state = useMemo(() => readExplorerState(sp), [sp]);
  const update = (patch: Partial<ExplorerState>) => setSp(writeExplorerState({ ...state, ...patch }), { replace: false });

  const query = exploreQuery(state);
  const path = withQuery("/cost/explore", query);
  const res = useApi<ExploreData>(path);
  const d = res.data;
  const rows = useMemo(() => (Array.isArray(d?.rows) ? d!.rows : []), [d]);
  const basis = state.basis;
  const costOf = (r: { billed_cost?: number | null; list_cost?: number | null; cost?: number | null }) =>
    basis === "list" ? (r.list_cost ?? r.cost ?? null) : (r.billed_cost ?? r.cost ?? null);

  const sortedRows = useMemo(() => rows.slice().sort((a, b) => (costOf(b) ?? 0) - (costOf(a) ?? 0)), [rows, basis]); // eslint-disable-line react-hooks/exhaustive-deps
  const keys = useMemo(() => {
    const ks = sortedRows.map((r) => ({ key: r.key, label: r.label || r.key }));
    for (const sk of d?.series_keys ?? []) if (!ks.some((k) => k.key === sk.key) && !sk.key.startsWith("__")) ks.push(sk);
    return ks;
  }, [sortedRows, d]);
  const points = useMemo(() => (Array.isArray(d?.series) ? d!.series : []).map((p) => ({ x: p.date, key: p.key, value: costOf(p) })), [d, basis]); // eslint-disable-line react-hooks/exhaustive-deps
  const total = basis === "list" ? d?.total?.list_cost : d?.total?.billed_cost;
  const otherTotal = basis === "list" ? d?.total?.billed_cost : d?.total?.list_cost;
  const unattributed = d?.unattributed ?? null;
  const filteredDims = state.crumbs.map((c) => c.dim);

  const drill = (row: ExploreRow) => {
    const crumb: Crumb = { dim: state.group_by, key: row.key, label: row.label || row.key };
    const crumbs = [...state.crumbs.filter((c) => c.dim !== crumb.dim), crumb];
    update({ crumbs, group_by: nextDimension(state.group_by, crumbs.map((c) => c.dim)), open: null });
  };
  const onRow = (row: ExploreRow) => {
    const ref = resourceRef(state.group_by, row);
    if (ref) update({ open: `${ref.type}:${ref.id}` });
    else drill(row);
  };
  const removeCrumb = (dim: Dimension) => update({ crumbs: state.crumbs.filter((c) => c.dim !== dim) });
  const truncateTo = (i: number) => update({ crumbs: state.crumbs.slice(0, i + 1), group_by: nextDimension(state.crumbs[i].dim, state.crumbs.slice(0, i + 1).map((c) => c.dim)) });

  const openRef = useMemo(() => {
    if (!state.open) return null;
    const m = /^([A-Z_]+):(.+)$/.exec(state.open);
    if (!m) return null;
    const row = rows.find((r) => r.key === m[2] || r.key === state.open);
    return { type: m[1], id: m[2], label: row?.label ?? null };
  }, [state.open, rows]);

  const isResourceDim = ["resource", "job", "warehouse", "cluster", "endpoint"].includes(state.group_by);
  const xFormat = state.grain === "month" ? monthTick : (v: string) => shortDate(v);

  const columns: Column<ExploreRow>[] = [
    {
      key: "label", header: DIM_LABEL[state.group_by], required: true, sortValue: (r) => r.label || r.key, filterValue: (r) => `${r.label ?? ""} ${r.key}`,
      csvValue: (r) => r.label || r.key,
      render: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 truncate font-medium">
            {resourceRef(state.group_by, r) && <Layers size={12} className="shrink-0 text-muted-foreground" aria-label="resource" />}
            <span className="truncate">{r.label || r.key}</span>
          </div>
          {r.label && r.label !== r.key && <div className="truncate font-mono text-ui-2xs text-muted-foreground">{r.resource_type ? `${resourceTypeLabel(r.resource_type)} · ` : ""}{r.key}</div>}
        </div>
      ),
    },
    {
      key: "cost", header: <MoneyHeader label={basis === "list" ? "List cost" : "Billed cost"} basis={basis} />, label: basis === "list" ? "List cost (list)" : "Billed cost (billed)",
      format: "usd", sortValue: (r) => costOf(r), csvValue: (r) => costOf(r), render: (r) => usd(costOf(r)), required: true,
    },
    {
      key: basis === "list" ? "billed_cost" : "list_cost", header: <MoneyHeader label={basis === "list" ? "Billed" : "List"} basis={basis === "list" ? "billed" : "list"} />,
      label: basis === "list" ? "Billed cost (billed)" : "List cost (list)", format: "usd",
    },
    {
      key: "share_pct", header: "Share", label: "Share %", width: 150, sortValue: (r) => r.share_pct, csvValue: (r) => r.share_pct,
      render: (r) => <ShareBar pct={r.share_pct} />,
    },
    {
      key: "delta_pct_vs_prev", header: "Δ vs prev.", label: "Change vs previous period %", align: "right", mono: true,
      title: "Change against the previous period of the same length",
      render: (r) => (isNum(r.delta_pct_vs_prev)
        ? <span className={r.delta_pct_vs_prev > 0.05 ? "text-destructive" : r.delta_pct_vs_prev < -0.05 ? "text-success" : ""}>{pctDelta(r.delta_pct_vs_prev)}</span>
        : <span className="text-muted-foreground" title="No spend in the previous period">new</span>),
    },
    { key: "usage_quantity", header: "Usage", label: "Usage quantity", format: "compact", hidden: false },
  ];
  if (state.group_by === "identity") {
    columns.push({
      key: "access", header: "Access", label: "Access link", sortable: false, csvValue: () => "",
      render: (r) => <IdentityLink identity={r.key} type={r.identity_type} label={<span className="inline-flex items-center gap-1"><ShieldCheck size={12} /> Access</span>} />,
    });
  }
  columns.push({
    key: "drill", header: "", label: "Drill", sortable: false, csvValue: () => "", align: "right",
    render: (r) => (
      <button type="button" onClick={(e) => { e.stopPropagation(); drill(r); }} data-testid="row-drill"
        title={`Filter to this ${DIM_LABEL[state.group_by].toLowerCase()} and group by ${DIM_LABEL[nextDimension(state.group_by, filteredDims)].toLowerCase()}`}
        className="inline-flex items-center gap-1 rounded-md border border-border px-1.5 py-0.5 text-ui-2xs font-semibold text-muted-foreground hover:bg-accent hover:text-foreground">
        <Filter size={11} /> {DIM_LABEL[nextDimension(state.group_by, filteredDims)]}
      </button>
    ),
  });

  return (
    <div className="space-y-4" data-testid="cost-explorer">
      <PageHeader eyebrow="Cost Intelligence" title="Cost Explorer" icon={<LineChart size={18} />} meta={res}
        subtitle="Pick a dimension, click a row to drill in. Filters stack up as a breadcrumb; resources open their trend, owner, tags, utilisation and fixes."
        actions={<Segmented label="Cost basis" value={basis} onChange={(b) => update({ basis: b })}
          options={[{ value: "billed", label: "Billed", title: "Effective cost after negotiated discounts" }, { value: "list", label: "List", title: "List price before discounts" }]} />} />

      {/* one control row scopes everything below */}
      <Card bodyClassName="space-y-3" testId="explorer-controls">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1">
            <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Group by</span>
            <select name="group_by" value={state.group_by} onChange={(e) => update({ group_by: e.target.value as Dimension, open: null })}
              data-testid="group-by" aria-label="Group by dimension"
              className="h-8 min-w-[12rem] rounded-lg border border-border bg-card/60 px-2 text-ui-sm outline-none focus:border-ring">
              {GROUPS.map((g) => (
                <optgroup key={g} label={g}>
                  {DIMENSIONS.filter((x) => x.group === g).map((x) => (
                    <option key={x.id} value={x.id} disabled={filteredDims.includes(x.id)}>{x.label}{filteredDims.includes(x.id) ? " (filtered)" : ""}</option>
                  ))}
                </optgroup>
              ))}
            </select>
          </label>
          <div className="flex flex-col gap-1">
            <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Time range</span>
            <Segmented label="Time range" size="sm" value={state.range as (typeof RANGES)[number]["value"]}
              onChange={(r) => update(r === "custom" ? { range: r, from: state.from, to: state.to } : { range: r, ...rangeDates(r) })}
              options={RANGES.map((r) => ({ value: r.value, label: r.label }))} />
          </div>
          {state.range === "custom" && (
            <div className="flex items-end gap-2">
              <label className="flex flex-col gap-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">From
                <input type="date" name="from" value={state.from} max={state.to} onChange={(e) => e.target.value && update({ from: e.target.value })}
                  className="h-8 rounded-lg border border-border bg-card/60 px-2 font-mono text-ui-xs font-normal normal-case text-foreground" />
              </label>
              <label className="flex flex-col gap-1 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">To
                <input type="date" name="to" value={state.to} min={state.from} onChange={(e) => e.target.value && update({ to: e.target.value })}
                  className="h-8 rounded-lg border border-border bg-card/60 px-2 font-mono text-ui-xs font-normal normal-case text-foreground" />
              </label>
            </div>
          )}
          <div className="flex flex-col gap-1">
            <span className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Grain</span>
            <Segmented label="Grain" size="sm" value={state.grain} onChange={(g) => update({ grain: g })}
              options={[{ value: "day", label: "Day" }, { value: "week", label: "Week" }, { value: "month", label: "Month" }]} />
          </div>
          <div className="ml-auto self-center font-mono text-ui-2xs text-muted-foreground" data-testid="explorer-window">{state.from} → {state.to}</div>
        </div>

        <nav aria-label="Drill-down filters" className="flex flex-wrap items-center gap-1.5" data-testid="breadcrumb">
          <button type="button" onClick={() => update({ crumbs: [], open: null })}
            className={`rounded-full px-2.5 py-1 text-ui-xs font-semibold ${state.crumbs.length ? "text-muted-foreground hover:bg-accent hover:text-foreground" : "bg-accent text-foreground"}`}>
            All spend
          </button>
          {state.crumbs.map((c, i) => (
            <span key={c.dim} className="inline-flex items-center gap-1.5">
              <ChevronRight size={13} className="text-muted-foreground" aria-hidden="true" />
              <span className="inline-flex items-center rounded-full border border-primary/40 bg-primary/10 text-ui-xs" data-testid="filter-chip" data-dim={c.dim}>
                <button type="button" onClick={() => truncateTo(i)} className="rounded-l-full py-1 pl-2.5 pr-1 font-semibold hover:underline" title="Go back to this level">
                  <span className="text-muted-foreground">{DIM_LABEL[c.dim]}:</span> {c.label}
                </button>
                <button type="button" onClick={() => removeCrumb(c.dim)} aria-label={`Remove filter ${DIM_LABEL[c.dim]}: ${c.label}`}
                  className="rounded-r-full py-1 pl-0.5 pr-2 text-muted-foreground hover:text-foreground"><X size={12} /></button>
              </span>
            </span>
          ))}
          <ChevronRight size={13} className="text-muted-foreground" aria-hidden="true" />
          <span className="text-ui-xs text-muted-foreground">by <span className="font-semibold text-foreground">{DIM_LABEL[state.group_by]}</span></span>
        </nav>
      </Card>

      {res.error && !d ? (
        <ApiProblem error={res.error} endpoint="/api/cost/explore" onRetry={res.refresh} />
      ) : res.loading && !d ? (
        <div className="grid gap-4"><SkeletonCard lines={3} /><SkeletonCard lines={8} /></div>
      ) : (
        <div className={`space-y-4 transition-opacity ${res.loading ? "opacity-60" : ""}`} aria-busy={res.loading}>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiTile label={`Total in scope (${basis})`} value={total ?? null} format="usd" basis={basis} testId="kpi-total"
              definition="Sum over every row in scope (all keys, not just the top series)." />
            <KpiTile label={basis === "list" ? "Billed equivalent" : "List equivalent"} value={otherTotal ?? null} format="usd" basis={basis === "list" ? "billed" : "list"} testId="kpi-other-basis"
              hint={isNum(total) && isNum(otherTotal) && otherTotal > 0 && basis === "billed" ? `discount ${(((otherTotal - total) / otherTotal) * 100).toFixed(1)}%` : undefined} />
            <KpiTile label={`${DIM_LABEL[state.group_by]}s with spend`} value={rows.length} format="num" testId="kpi-keys" />
            <KpiTile label="Unattributed" value={isNum(unattributed?.share_pct) ? `${unattributed!.share_pct!.toFixed(1)}%` : null} basis="billed" testId="kpi-unattributed"
              tone={isNum(unattributed?.share_pct) && unattributed!.share_pct! >= 5 ? "warning" : "default"}
              hint={isNum(unattributed?.billed_cost) ? `${usd(unattributed!.billed_cost)} with no ${DIM_LABEL[state.group_by].toLowerCase()}` : undefined}
              definition="Billed spend in scope that cannot be attributed to any key of this dimension (missing tag, no mapping, or unmatched usage metadata)." />
          </div>

          {isNum(unattributed?.share_pct) && unattributed!.share_pct! > 0 && (TAG_DIMS.has(state.group_by) || unattributed!.share_pct! >= 5) && (
            <div className="flex flex-wrap items-start gap-2 rounded-lg border border-warning/40 bg-warning/8 px-3 py-2.5 text-ui-xs" data-testid="unattributed-callout">
              <Tag size={14} className="mt-px shrink-0 text-warning" />
              <span className="flex-1">
                <span className="font-semibold">{unattributed!.share_pct!.toFixed(1)}% of billed spend in scope ({usd(unattributed!.billed_cost)}) has no {DIM_LABEL[state.group_by].toLowerCase()}.</span>{" "}
                Chargeback can only allocate it by rule. Fix it at the source with tags (cluster/warehouse/job <span className="font-mono">custom_tags</span>) or a workspace → business-unit mapping.
              </span>
              <Link to="/cost/chargeback" className="font-semibold text-primary hover:underline">Chargeback rules →</Link>
            </div>
          )}

          <Card title={`${basis === "list" ? "List" : "Billed"} cost over time by ${DIM_LABEL[state.group_by].toLowerCase()}`}
            subtitle={`Top ${Math.min(keys.length, 6)} keys${keys.length > 6 ? " + Other" : ""}, per ${state.grain}. Click a row below to drill in.`}
            actions={<BasisBadge basis={basis} />}>
            {points.length ? <StackedCostChart points={points} keys={keys} xFormat={xFormat} height={290} testId="explorer-chart"
              legendExtra={d?.method ? <p className="text-ui-2xs text-muted-foreground" data-testid="explorer-method">Method: {d.method}</p> : null} />
              : <EmptyState compact icon={<Search size={18} />} title="No spend in this scope" message="Nothing billed matches these filters in the window. Widen the time range or remove a filter." />}
          </Card>

          <Card title={`Breakdown by ${DIM_LABEL[state.group_by].toLowerCase()}`}
            subtitle={isResourceDim ? "Click a resource for its detail drawer; the filter button drills one level down." : `Click a row to filter to it and group by ${DIM_LABEL[nextDimension(state.group_by, filteredDims)].toLowerCase()}.`}>
            <DataTable<ExploreRow> testId="explorer-table" columns={columns} rows={sortedRows} rowKey={(r) => r.key} onRowClick={onRow}
              initialSort={{ key: "cost", dir: "desc" }} exportName={`cost-${state.group_by}-${state.from}-${state.to}`} dense
              caption={`Cost by ${DIM_LABEL[state.group_by]}`}
              empty={<EmptyState compact title="No rows" message="No billed usage in this scope." />} />
            {rows.length > 0 && (
              <p className="mt-2 text-ui-2xs text-muted-foreground">
                {num(rows.length)} keys · share is of the scope total · Δ compares with the previous {state.range === "mtd" ? "month-to-date" : "period of equal length"}.
              </p>
            )}
          </Card>
        </div>
      )}

      <ResourceDrawer target={openRef} onClose={() => update({ open: null })}
        onDrill={(t) => {
          const crumb: Crumb = { dim: state.group_by === "resource" || !isResourceDim ? "resource" : state.group_by, key: t.id, label: t.label || t.id };
          const crumbs = [...state.crumbs.filter((c) => c.dim !== crumb.dim), crumb];
          update({ crumbs, group_by: nextDimension(crumb.dim, crumbs.map((c) => c.dim)), open: null });
        }} />
    </div>
  );
}
