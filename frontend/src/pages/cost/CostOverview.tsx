// /cost — Cost overview: month-to-date billed (with list + discount), previous period, projected month end (estimate),
// spend by product, 30-day billed-vs-list trend, top workspaces / resources / identities, anomalies, savings potential,
// budget state and the honest "not available" for cloud infrastructure cost.
import { Activity, ArrowRight, Coins, LineChart, PiggyBank, Receipt, ShieldCheck, TrendingDown } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { BasisBadge, Card, EmptyState, KpiTile, PageHeader, Segmented, SeverityBadge, SkeletonCard, SkeletonTiles } from "../../components";
import { useApi } from "../../hooks/useApi";
import { withQuery } from "../../lib/api";
import { pctDelta, usd } from "../../lib/format";
import { ApiProblem, CloudInfraNotice, IdentityLink } from "./lib/CostBits";
import { BilledListChart } from "./lib/charts";
import { changePct, explorerHref, isNum, money, resourceTypeLabel } from "./lib/costLib";
import type { CostOverviewData } from "./lib/costTypes";
import { RankList } from "./lib/RankList";
import { ResourceDrawer, ResourceRefWithLabel } from "./lib/ResourceDrawer";

const str = (v: unknown): string | null => (v === null || v === undefined || v === "" ? null : String(v));

export default function CostOverview() {
  const [days, setDays] = useState<"7" | "30" | "90">("30");
  const path = withQuery("/cost/overview", { days });
  const res = useApi<CostOverviewData>(path);
  const navigate = useNavigate();
  const [drawer, setDrawer] = useState<ResourceRefWithLabel | null>(null);
  const d = res.data;

  const mtd = money(d?.mtd, "billed");
  const mtdList = money(d?.mtd_list, "list");
  const discount = money(d?.discount, "billed");
  const prev = money(d?.prev_period, "billed");
  const projected = money(d?.projected_month_end, "estimate");
  const savings = money(d?.savings_potential, "estimate");
  const delta = isNum((d as { mtd_change_pct?: number } | null)?.mtd_change_pct) ? (d as { mtd_change_pct: number }).mtd_change_pct : changePct(mtd.amount, prev.amount);
  const discountPct = isNum(discount.amount) && isNum(mtdList.amount) && mtdList.amount > 0 ? (discount.amount / mtdList.amount) * 100 : null;

  const trend = Array.isArray(d?.trend_30d) ? d!.trend_30d : [];
  const byProduct = (Array.isArray(d?.by_product) ? d!.by_product : []).slice().sort((a, b) => (b.billed_cost ?? 0) - (a.billed_cost ?? 0));
  const productTotal = byProduct.reduce((s, p) => s + (p.billed_cost ?? 0), 0);
  const byWorkspace = Array.isArray(d?.by_workspace) ? d!.by_workspace : [];
  const topResources = Array.isArray(d?.top_resources) ? d!.top_resources : [];
  const topIdentities = Array.isArray(d?.top_identities) ? d!.top_identities : [];
  const recs = Array.isArray(d?.top_recs) ? d!.top_recs : [];
  const budgets = d?.budgets ?? null;

  const header = (
    <PageHeader eyebrow="Cost Intelligence" title="Cost Overview" icon={<Coins size={18} />} meta={res}
      subtitle="Every dollar on the platform, labelled with its basis — billed (after discounts), list, estimate or allocated — and one click from the resource, owner and fix behind it."
      actions={<>
        <Segmented label="Window for top lists" size="sm" value={days} onChange={setDays}
          options={[{ value: "7", label: "7 d" }, { value: "30", label: "30 d" }, { value: "90", label: "90 d" }]} />
        <Link to="/cost/explorer" className="inline-flex items-center gap-1.5 rounded-lg bg-primary px-3 py-1.5 text-ui-xs font-semibold text-primary-foreground hover:bg-primary/90">
          <LineChart size={13} /> Open explorer
        </Link>
      </>} />
  );

  if (res.loading && !d) {
    return <div>{header}<SkeletonTiles count={6} /><div className="mt-4 grid gap-4 xl:grid-cols-3"><SkeletonCard lines={8} className="xl:col-span-2" /><SkeletonCard lines={8} /></div></div>;
  }
  if (res.error && !d) {
    return <div>{header}<ApiProblem error={res.error} endpoint="/api/cost/overview" onRetry={res.refresh} /><div className="mt-4"><CloudInfraNotice /></div></div>;
  }

  return (
    <div className="space-y-4" data-testid="cost-overview">
      {header}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6" data-testid="cost-kpis">
        <KpiTile label="Month to date" value={mtd.amount} format="usd" basis={mtd.basis} method={mtd.method ?? undefined} testId="kpi-mtd"
          delta={delta} deltaFormat="pct_raw" goodWhen="down" deltaLabel="vs previous period"
          definition="Sum of system.billing.cost effective cost since the 1st of the month (UTC) across monitored workspaces." to="/cost/explorer?range=mtd" />
        <KpiTile label="Previous period" value={prev.amount} format="usd" basis={prev.basis} method={prev.method ?? undefined} testId="kpi-prev"
          definition="The same number of days of the previous month, billed — the comparison base for the month-to-date change." />
        <KpiTile label="List price MTD" value={mtdList.amount} format="usd" basis={mtdList.basis} method={mtdList.method ?? undefined} testId="kpi-list"
          hint={discountPct !== null ? `discount ${usd(discount.amount)} (${discountPct.toFixed(1)}%)` : undefined}
          definition="system.billing.cost list cost — what the same usage costs before negotiated discounts." />
        <KpiTile label="Projected month end" value={projected.amount} format="usd" basis="estimate" method={projected.method ?? "forecast"} testId="kpi-projected"
          definition={<>An estimate, not a bill: month-to-date billed plus the forecast for the remaining days.{projected.method ? <> Method: {projected.method}.</> : null}</>} to="/cost/budgets" />
        <KpiTile label="Savings potential" value={savings.amount} format="usd" basis="estimate" method={savings.method ?? "sum of open recommendations' est. monthly savings"} testId="kpi-savings"
          hint="per month, open recommendations" tone={isNum(savings.amount) && savings.amount > 0 ? "success" : "default"} to="/cost/optimization" />
        <KpiTile label="Open anomalies" value={d?.anomalies_open ?? null} format="num" icon={<Activity size={13} />} testId="kpi-anomalies"
          tone={(d?.anomalies_open ?? 0) > 0 ? "warning" : "default"} hint="robust z-score on billed cost" to="/cost/anomalies" />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title="Daily cost — billed vs list" subtitle="Last 30 days. The gap between the lines is the negotiated discount."
          actions={<><BasisBadge basis="billed" /><BasisBadge basis="list" /></>}>
          {trend.length > 1 ? <BilledListChart data={trend} height={340} />
            : <EmptyState compact title="No daily cost yet" message="The collector has not loaded cost_daily for this window." />}
        </Card>
        <Card title="By product" subtitle={productTotal ? `${usd(productTotal)} billed in the window — click to drill in` : "Billed cost by billing_origin_product"}
          actions={<BasisBadge basis="billed" />}>
          <RankList testId="by-product" items={byProduct.slice(0, 7).map((p) => ({
            key: p.product, label: p.product, value: p.billed_cost,
            sub: productTotal && isNum(p.billed_cost) ? `${((p.billed_cost / productTotal) * 100).toFixed(1)}% of billed` : undefined,
            to: explorerHref([{ dim: "product", key: p.product, label: p.product }]),
          }))} empty={<EmptyState compact title="No product split" />} />
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Top workspaces" actions={<BasisBadge basis="billed" />} subtitle="Monitored workspaces only — the account estate is shown as counts.">
          <RankList testId="top-workspaces" items={byWorkspace.slice(0, 8).map((w, i) => {
            const key = str(w.workspace_id ?? w.key) ?? `ws-${i}`;
            const label = str(w.workspace_name ?? w.label) ?? key;
            return { key, label, value: w.billed_cost as number, sub: <span className="font-mono">{key}</span>, to: explorerHref([{ dim: "workspace", key, label }]) };
          })} empty={<EmptyState compact title="No workspace split" />} />
        </Card>
        <Card title="Top resources" actions={<BasisBadge basis="billed" />} subtitle="Click for trend, utilisation, owner, tags and fixes.">
          <RankList testId="top-resources" items={topResources.slice(0, 8).map((r) => ({
            key: `${r.resource_type}:${r.resource_id}`, label: r.resource_name || r.resource_id, value: r.billed_cost,
            sub: `${resourceTypeLabel(r.resource_type)} · ${r.resource_id}`,
            onClick: () => setDrawer({ type: r.resource_type, id: r.resource_id, label: r.resource_name }),
          }))} empty={<EmptyState compact title="No resource split" />} />
        </Card>
        <Card title="Top identities" actions={<BasisBadge basis="billed" />} subtitle="run_as → owner → creator. The shield opens their access.">
          <RankList testId="top-identities" items={topIdentities.slice(0, 8).map((r, i) => {
            const id = str(r.identity ?? r.key) ?? `id-${i}`;
            const type = str(r.identity_type);
            const label = str(r.label ?? r.display_name) ?? id;
            return {
              key: id, label, value: r.billed_cost as number, sub: type ? type.replace(/_/g, " ").toLowerCase() : undefined,
              to: explorerHref([{ dim: "identity", key: id, label }]),
              aside: <IdentityLink identity={id} type={type} label={<ShieldCheck size={13} aria-label={`Access of ${label}`} />} />,
            };
          })} empty={<EmptyState compact title="No identity split" />} />
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Budgets" icon={<PiggyBank size={15} />} subtitle="Month-to-date billed against each active budget."
          actions={<Link to="/cost/budgets" className="inline-flex items-center gap-1 text-ui-xs font-semibold text-primary hover:underline">Manage <ArrowRight size={12} /></Link>}>
          {budgets && isNum(budgets.count) ? (
            <div className="grid grid-cols-3 gap-2 text-center" data-testid="budget-state">
              {[
                { label: "Active", value: budgets.count, cls: "" },
                { label: "At risk", value: budgets.at_risk ?? 0, cls: (budgets.at_risk ?? 0) > 0 ? "text-warning" : "" },
                { label: "Breached", value: budgets.breached ?? 0, cls: (budgets.breached ?? 0) > 0 ? "text-destructive" : "" },
              ].map((b) => (
                <Link key={b.label} to="/cost/budgets" className="rounded-lg border border-border/80 px-2 py-3 hover:bg-accent/60">
                  <div className={`num text-ui-2xl font-medium ${b.cls}`}>{b.value}</div>
                  <div className="text-ui-2xs font-semibold uppercase tracking-wide text-muted-foreground">{b.label}</div>
                </Link>
              ))}
            </div>
          ) : budgets && budgets.count === null ? (
            <div data-testid="budget-state-unavailable" className="rounded-lg border border-dashed border-border px-3 py-2.5 text-ui-xs text-muted-foreground">
              <span className="font-semibold text-foreground">Budget status</span>: not available — the app store (Lakebase) that holds budgets is unreachable right now.
            </div>
          ) : <EmptyState compact title="No budgets yet" message={<>Create one on <Link className="underline" to="/cost/budgets">Budgets &amp; Forecast</Link> to get threshold and projected-breach alerts.</>} />}
          {isNum(projected.amount) && (
            <p className="mt-3 flex flex-wrap items-center gap-1.5 text-ui-xs text-muted-foreground">
              Projected month end <span className="font-mono text-foreground">{usd(projected.amount)}</span><BasisBadge basis="estimate" method={projected.method} />
              {delta !== null && <span>· MTD {pctDelta(delta)} vs previous period</span>}
            </p>
          )}
        </Card>

        <Card className="lg:col-span-2" title="Top savings opportunities" icon={<TrendingDown size={15} />}
          subtitle="Estimated monthly savings — each with the method behind it and a governed fix."
          actions={<Link to="/cost/optimization" className="inline-flex items-center gap-1 text-ui-xs font-semibold text-primary hover:underline">All recommendations <ArrowRight size={12} /></Link>}>
          {recs.length ? (
            <ul className="divide-y divide-border/60" data-testid="top-recs">
              {recs.slice(0, 5).map((r) => (
                <li key={r.rec_id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <Link to={`/cost/optimization?rec=${encodeURIComponent(r.rec_id)}`} className="flex min-w-0 flex-1 items-center gap-2 hover:underline">
                    <SeverityBadge severity={r.severity} />
                    <span className="truncate text-ui-sm">{r.title}</span>
                  </Link>
                  <span className="inline-flex items-center gap-1.5 text-ui-xs">
                    <span className="font-mono">{usd(r.est_monthly_savings)}/mo</span>
                    <BasisBadge basis="estimate" method={r.savings_basis} />
                  </span>
                </li>
              ))}
            </ul>
          ) : <EmptyState compact title="No open recommendations" message="Nothing idle, oversized or mis-configured was found in the last collection." />}
        </Card>
      </div>

      <Card title="What these numbers cover" icon={<Receipt size={15} />} subtitle="Databricks usage is billed from system tables; cloud provider charges are a separate bill this app cannot see yet.">
        <div className="grid items-start gap-3 lg:grid-cols-2">
          <CloudInfraNotice cloud={d?.cloud_infra} />
          <ul className="space-y-1.5 text-ui-xs text-muted-foreground" data-testid="basis-legend">
            {(d?.basis_legend?.length ? d.basis_legend : (["billed", "list", "estimate", "allocated"] as const).map((b) => ({ basis: b, meaning: "" }))).map((b) => (
              <li key={b.basis} className="flex items-start gap-2"><BasisBadge basis={b.basis} /><span>{b.meaning || {
                billed: "system.billing.cost effective cost, after negotiated discounts — the authoritative number.",
                list: "system.billing.cost list cost, before discounts; per-query attributed cost is list-priced.",
                estimate: "computed by this app (forecast, savings, labour, idle cost) — always shown with its method.",
                allocated: "shared cost spread by a chargeback rule — always shown with the rule.",
              }[b.basis]}</span></li>
            ))}
          </ul>
        </div>
      </Card>

      <ResourceDrawer target={drawer} onClose={() => setDrawer(null)}
        onDrill={(t) => { setDrawer(null); navigate(explorerHref([{ dim: "resource", key: t.id, label: t.label || t.id }], "identity")); }} />
    </div>
  );
}
