// /cost/budgets — budgets with state chips and progress (MTD billed vs amount, projected estimate marker, thresholds),
// the month-end forecast with its p10–p90 range, and governed create / edit / deactivate ([fin], optimistic versioning).
import { CalendarClock, Pencil, PiggyBank, Plus, Power } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { BasisBadge, Button, Card, ConfirmModal, EmptyState, KpiTile, PageHeader, Segmented, SkeletonCard, SkeletonTiles, StatusChip, Tooltip } from "../../components";
import { useMe } from "../../context/Me";
import { useApi } from "../../hooks/useApi";
import { ApiError, del, withQuery } from "../../lib/api";
import { date, usd } from "../../lib/format";
import { ApiProblem, StoreNotice } from "./lib/CostBits";
import { ForecastChart } from "./lib/charts";
import { explorerHref, isNum, itemsOf } from "./lib/costLib";
import type { Budget, BudgetScope, BudgetStatus, CostOverviewData, ExploreData, ForecastData, ListData } from "./lib/costTypes";
import { BudgetForm, SCOPE_TYPES } from "./lib/BudgetForm";

const STATE_TONE = { ok: "success", at_risk: "warning", breached: "danger" } as const;
const STATE_LABEL: Record<string, string> = { ok: "On track", at_risk: "At risk", breached: "Breached" };

function statusOf(b: Budget): BudgetStatus {
  return b.status && typeof b.status === "object" ? { ...b, ...b.status } : b;
}

/** Forecast scope for a budget (the collector forecasts total, per workspace and per product). */
function forecastScope(b: Budget | null): { scope_type: string; scope_key: string } | null {
  if (!b) return { scope_type: "total", scope_key: "total" };
  if (b.scope_type === "account") return { scope_type: "total", scope_key: "total" };
  if ((b.scope_type === "workspace" || b.scope_type === "product") && b.scope_value) return { scope_type: b.scope_type, scope_key: b.scope_value };
  return null;
}

function BudgetProgress({ b }: { b: Budget }) {
  const s = statusOf(b);
  const spent = s.spent_mtd ?? null;
  const projected = s.projected_month_end ?? null;
  const top = Math.max(b.amount_usd, spent ?? 0, projected ?? 0) * 1.06 || 1;
  const x = (v: number) => `${Math.min(100, (v / top) * 100)}%`;
  const state = s.state ?? "ok";
  const fill = state === "breached" ? "hsl(var(--destructive))" : state === "at_risk" ? "hsl(var(--warning))" : "hsl(var(--basis-billed))";
  return (
    <div className="space-y-1.5" data-testid="budget-progress">
      <div className="relative h-3 rounded-full bg-muted" role="img"
        aria-label={`${usd(spent)} billed of ${usd(b.amount_usd)}; projected ${usd(projected)} (estimate)`}>
        {isNum(spent) && <div className="absolute inset-y-0 left-0 rounded-full" style={{ width: x(spent), background: fill }} />}
        {(b.thresholds ?? []).map((t) => (
          <span key={t} className="absolute -top-0.5 h-4 w-px bg-foreground/35" style={{ left: x((b.amount_usd * t) / 100) }} title={`${t}% threshold`} />
        ))}
        <span className="absolute -top-1 h-5 w-0.5 rounded bg-foreground" style={{ left: x(b.amount_usd) }} title="Budget amount" />
        {isNum(projected) && (
          <span className="absolute -top-1.5 h-6 w-0 border-l-2 border-dashed" style={{ left: x(projected), borderColor: "hsl(var(--basis-estimate))" }}
            data-testid="projected-marker" title={`Projected month end ${usd(projected)} (estimate)`} />
        )}
      </div>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1 text-ui-2xs text-muted-foreground">
        <span className="inline-flex items-center gap-1"><span className="font-mono text-foreground">{usd(spent)}</span> spent <BasisBadge basis="billed" />
          {isNum(s.pct_spent) && <span>({s.pct_spent.toFixed(0)}%)</span>}</span>
        <span className="inline-flex items-center gap-1">projected <span className="font-mono text-foreground">{usd(projected)}</span> <BasisBadge basis="estimate" method={s.method ?? "collector forecast: month-to-date billed + forecast for the remaining days"} />
          {isNum(s.pct_projected) && <span>({s.pct_projected.toFixed(0)}%)</span>}</span>
        <span>of <span className="font-mono text-foreground">{usd(b.amount_usd)}</span></span>
      </div>
    </div>
  );
}

export default function Budgets() {
  const { can, me } = useMe();
  const fin = can("finops_admin");
  const [sp, setSp] = useSearchParams();
  const list = useApi<ListData<Budget> | Budget[]>("/cost/budgets");
  const storeDown = !!list.data && !Array.isArray(list.data) && (list.data.store as { ok?: boolean } | undefined)?.ok === false;
  const blocker = !me ? "Signed-in user unavailable." : me.kiosk ? "Read-only deployment (kiosk mode)." : !fin ? "Needs the finops admin role (or platform admin)."
    : storeDown ? "The app store (Lakebase) is unreachable — budgets cannot be saved right now." : null;
  const overview = useApi<CostOverviewData>("/cost/overview?days=30");
  const budgets = useMemo(() => itemsOf<Budget>(list.data as ListData<Budget>).filter((b) => b.active !== false), [list.data]);
  const selectedId = sp.get("budget");
  const selected = budgets.find((b) => b.budget_id === selectedId) ?? null;
  const scope = forecastScope(selected);
  const fc = useApi<ForecastData>(scope ? withQuery("/cost/forecast", scope) : null);
  const [mode, setMode] = useState<"cumulative" | "daily">("cumulative");
  const [editing, setEditing] = useState<Budget | null | undefined>(undefined); // undefined = closed, null = create
  const [deactivate, setDeactivate] = useState<Budget | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // scope pickers: workspaces + products from the overview, org units from the explorer
  const bu = useApi<ExploreData>(editing !== undefined ? "/cost/explore?group_by=business_unit&limit=200" : null);
  const team = useApi<ExploreData>(editing !== undefined ? "/cost/explore?group_by=team&limit=200" : null);
  const suggestions: Partial<Record<BudgetScope, string[]>> = {
    workspace: (overview.data?.by_workspace ?? []).map((w) => String(w.workspace_id ?? w.key ?? "")).filter(Boolean),
    product: (overview.data?.by_product ?? []).map((p) => p.product),
    business_unit: (bu.data?.rows ?? []).map((r) => r.key),
    team: (team.data?.rows ?? []).map((r) => r.key),
  };

  const series = Array.isArray(fc.data?.series) ? fc.data!.series : [];
  const today = series.filter((p) => isNum(p.actual_cost)).map((p) => p.date).sort().pop() ?? new Date().toISOString().slice(0, 10);
  const counts = { breached: 0, at_risk: 0, ok: 0 } as Record<string, number>;
  budgets.forEach((b) => { const st = statusOf(b).state ?? "ok"; counts[st] = (counts[st] ?? 0) + 1; });
  const totalBudget = budgets.filter((b) => b.scope_type === "account").reduce((s, b) => s + b.amount_usd, 0);
  const projected = fc.data?.projected_month_end ?? null;

  const select = (b: Budget | null) => {
    const n = new URLSearchParams(sp);
    if (b) n.set("budget", b.budget_id); else n.delete("budget");
    setSp(n, { replace: true });
  };

  const header = (
    <PageHeader eyebrow="Cost Intelligence" title="Budgets & Forecast" icon={<PiggyBank size={18} />} meta={list}
      subtitle="Monthly budgets on billed cost with alert thresholds, and where the month is heading — the forecast is an estimate, shown with its method and range."
      actions={<Tooltip content={blocker ?? "Create a monthly budget"} width={240}>
        <Button variant="primary" icon={<Plus size={14} />} disabled={!!blocker} onClick={() => setEditing(null)} data-testid="budget-new">New budget</Button>
      </Tooltip>} />
  );

  if (list.loading && !list.data) return <div>{header}<SkeletonTiles count={4} /><div className="mt-4"><SkeletonCard lines={8} /></div></div>;

  return (
    <div className="space-y-4" data-testid="cost-budgets">
      {header}
      {notice && <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-ui-xs" data-testid="budget-notice">{notice}</div>}
      {list.data && !Array.isArray(list.data) && <StoreNotice store={list.data.store} what="Budgets" />}

      {list.error && !list.data ? <ApiProblem error={list.error} endpoint="/api/cost/budgets" onRetry={list.refresh} /> : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <KpiTile label="Active budgets" value={budgets.length} format="num" testId="kpi-budgets" />
            <KpiTile label="At risk" value={counts.at_risk ?? 0} format="num" tone={counts.at_risk ? "warning" : "default"} testId="kpi-at-risk" hint="projected to cross the amount" />
            <KpiTile label="Breached" value={counts.breached ?? 0} format="num" tone={counts.breached ? "danger" : "default"} testId="kpi-breached" hint="month-to-date billed ≥ amount" />
            <KpiTile label="Estate budget" value={totalBudget || null} format="usd" basis="billed" testId="kpi-estate-budget"
              hint={totalBudget ? undefined : "no whole-estate budget yet"} definition="Sum of active budgets scoped to the whole estate (monthly, against billed cost)." />
          </div>

          <div className="grid gap-4 xl:grid-cols-5">
            <Card className="xl:col-span-3" title="Budgets" subtitle="Bar = month-to-date billed · ticks = thresholds · solid line = amount · dashed = projected month end (estimate). Click one to see its forecast.">
              {!budgets.length && storeDown ? (
                <EmptyState icon={<PiggyBank size={22} />} title="Budgets cannot be read right now"
                  message="Budgets live in the app's Lakebase store, which is unreachable. Nothing is shown in their place; the forecast on the right still comes from the collector." />
              ) : !budgets.length ? (
                <EmptyState icon={<PiggyBank size={22} />} title="No budgets yet"
                  message="Budgets turn spend into alerts: threshold crossings and projected breaches appear in Alerts and on the Command Center."
                  action={!blocker ? <Button variant="primary" size="sm" icon={<Plus size={13} />} onClick={() => setEditing(null)}>Create the first budget</Button> : <span className="text-ui-2xs text-muted-foreground">{blocker}</span>} />
              ) : (
                <ul className="space-y-2.5" data-testid="budget-list">
                  {budgets.map((b) => {
                    const s = statusOf(b);
                    const st = s.state ?? "ok";
                    const on = selected?.budget_id === b.budget_id;
                    return (
                      <li key={b.budget_id} data-testid="budget-row" data-state={st}
                        className={`rounded-xl border p-3 transition ${on ? "border-primary/60 bg-primary/5" : "border-border/80 hover:border-border"}`}>
                        <div className="mb-2 flex items-start justify-between gap-2">
                          <button type="button" onClick={() => select(on ? null : b)} className="min-w-0 flex-1 text-left" aria-pressed={on}>
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="text-ui-md font-bold">{b.name}</span>
                              <StatusChip status={st} tone={STATE_TONE[st as keyof typeof STATE_TONE] ?? "neutral"} label={STATE_LABEL[st] ?? st} />
                            </div>
                            <div className="mt-0.5 text-ui-2xs text-muted-foreground">
                              {SCOPE_TYPES.find((x) => x.value === b.scope_type)?.label ?? b.scope_type}{b.scope_value ? <> · <span className="font-mono">{b.scope_value}</span></> : null}
                              {b.owner_email ? ` · owner ${b.owner_email}` : ""}
                              {s.projected_breach_date ? <span className="text-warning"> · projected breach {date(s.projected_breach_date)}</span> : null}
                              {s.thresholds_crossed?.length ? ` · crossed ${s.thresholds_crossed.map((t) => `${t}%`).join(", ")}` : ""}
                            </div>
                          </button>
                          <div className="flex shrink-0 items-center gap-1">
                            <Button size="sm" variant="ghost" icon={<Pencil size={12} />} disabled={!!blocker} title={blocker ?? "Edit"} onClick={() => setEditing(b)} data-testid="budget-edit">Edit</Button>
                            <Button size="sm" variant="ghost" icon={<Power size={12} />} disabled={!!blocker} title={blocker ?? "Deactivate"} onClick={() => setDeactivate(b)} data-testid="budget-deactivate">Deactivate</Button>
                          </div>
                        </div>
                        <BudgetProgress b={b} />
                      </li>
                    );
                  })}
                </ul>
              )}
            </Card>

            <Card className="xl:col-span-2" testId="forecast-card"
              title={selected ? `Forecast — ${selected.name}` : "Forecast — whole estate"}
              subtitle={fc.data?.method ? <>Method: {fc.data.method}</> : "Daily billed cost and the collector's forecast to month end."}
              actions={<Segmented label="Forecast view" size="sm" value={mode} onChange={setMode}
                options={[{ value: "cumulative", label: "vs budget" }, { value: "daily", label: "Daily" }]} />}>
              {!scope ? (
                <EmptyState compact icon={<CalendarClock size={18} />} title="No forecast for this scope"
                  message={<>The collector forecasts the whole estate, each workspace and each product. Budget scope “{selected?.scope_type}” is tracked against month-to-date billed only — see it in the <Link className="underline" to={explorerHref([])}>explorer</Link>.</>} />
              ) : fc.loading && !fc.data ? <SkeletonCard lines={6} />
                : fc.error && !fc.data ? <ApiProblem compact error={fc.error} endpoint="/api/cost/forecast" onRetry={fc.refresh} />
                  : series.length < 2 ? <EmptyState compact title="Not enough history to forecast" message="The forecast needs at least a few weeks of daily billed cost." />
                    : (
                      <div className="space-y-3">
                        <ForecastChart series={series} today={today} mode={mode} height={250}
                          budgetLine={selected ? selected.amount_usd : totalBudget || null} thresholds={selected?.thresholds ?? []} />
                        <div className="grid grid-cols-2 gap-2">
                          <div className="rounded-lg bg-muted/40 px-3 py-2">
                            <div className="flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Month to date <BasisBadge basis="billed" /></div>
                            <div className="num text-ui-lg">{usd(fc.data?.month_to_date)}</div>
                          </div>
                          <div className="rounded-lg bg-muted/40 px-3 py-2">
                            <div className="flex items-center gap-1.5 text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Projected month end <BasisBadge basis="estimate" method={fc.data?.method} /></div>
                            <div className="num text-ui-lg" data-testid="forecast-projected">{usd(projected)}</div>
                          </div>
                        </div>
                        {mode === "cumulative" && <p className="text-ui-2xs text-muted-foreground">The p10–p90 range is shown on the daily view; daily quantiles do not add up to a month-end range.</p>}
                      </div>
                    )}
            </Card>
          </div>
        </>
      )}

      <BudgetForm open={editing !== undefined} budget={editing ?? null} onClose={() => setEditing(undefined)} suggestions={suggestions}
        onReload={() => list.refresh()}
        onSaved={(b) => { setEditing(undefined); setNotice(`Budget “${b?.name ?? "budget"}” saved.`); list.refresh(); }} />

      <ConfirmModal open={!!deactivate} onCancel={() => setDeactivate(null)} title={`Deactivate “${deactivate?.name}”?`} tone="danger" confirmLabel="Deactivate"
        message="The budget stops tracking and alerting. It is kept (soft delete) so its history stays in the audit trail."
        reason={{ minLength: 5, placeholder: "Why is this budget no longer needed?" }} testId="budget-deactivate-modal"
        onConfirm={async (reason) => {
          try {
            await del(`/cost/budgets/${encodeURIComponent(deactivate!.budget_id)}`, { reason });
          } catch (e) {
            if (e instanceof ApiError && e.status === 409) { list.refresh(); throw new ApiError(409, "This budget changed in the meantime — the list was reloaded; check it and try again.", "conflict"); }
            throw e;
          }
          setNotice(`Budget “${deactivate!.name}” deactivated.`);
          setDeactivate(null);
          if (selected?.budget_id === deactivate!.budget_id) select(null);
          list.refresh();
        }} />
    </div>
  );
}
