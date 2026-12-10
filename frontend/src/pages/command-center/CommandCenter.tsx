// / — Command Center: the executive landing across both domains. Security posture, open critical alerts, month-to-date
// billed vs budget, projected month end and savings (estimates), pending approvals; one ranked "needs your attention"
// list with one-click governed actions; mini trends; freshness + coverage; the implementation-priority rail.
// Either overview may be missing — each half degrades on its own, the page never goes blank.
import { ArrowRight, BellRing, Clock, Coins, Gauge, LayoutDashboard, PiggyBank, PlugZap, ShieldCheck, TrendingDown, UserCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { BasisBadge, Button, Card, EmptyState, KpiTile, PageHeader, SeverityBadge, Skeleton, Sparkline, StatusChip } from "../../components";
import type { SourceMeta } from "../../components";
import { useApi } from "../../hooks/useApi";
import { ago, dateTime, usd } from "../../lib/format";
import type { Health } from "../../lib/types";
import { ApiProblem } from "../cost/lib/CostBits";
import { BilledListChart } from "../cost/lib/charts";
import { isNum, itemsOf, money } from "../cost/lib/costLib";
import type { Alert, Budget, CostOverviewData, ListData, SecurityOverviewData } from "../cost/lib/costTypes";
import { GovernedAction } from "../cost/lib/GovernedAction";
import { AttentionItem, buildAttention } from "./attention";
import { PriorityRail, Stage } from "./PriorityRail";

const RANK = { synthetic: 3, warehouse: 2, lakebase: 1 } as const;
const GRADE_TONE: Record<string, "success" | "warning" | "danger" | "default"> = { A: "success", B: "success", C: "warning", D: "danger", F: "danger" };
const KIND_LABEL: Record<AttentionItem["kind"], string> = { alert: "Alert", finding: "Finding", budget: "Budget", anomaly: "Anomaly", recommendation: "Savings" };

/** The most degraded tier of the reads on screen (one pill for a page that mixes sources). */
function combinedMeta(...metas: SourceMeta[]): SourceMeta | null {
  const withSource = metas.filter((m) => m.source);
  if (!withSource.length) return null;
  const worst = withSource.reduce((a, b) => (RANK[b.source as keyof typeof RANK] > RANK[a.source as keyof typeof RANK] ? b : a));
  const reasons = [...new Set(withSource.map((m) => m.degraded_reason).filter(Boolean))].join(" · ");
  const asOf = withSource.map((m) => m.as_of).filter(Boolean).sort()[0] ?? null;
  return { source: worst.source, as_of: asOf, degraded_reason: reasons || null };
}

function mounted(h: Health | null, name: string): boolean | null {
  if (!h?.modules) return null;
  const m = h.modules[name] ?? h.modules[`backend.${name}`];
  return m ? !!m.mounted : false;
}

export default function CommandCenter() {
  const sec = useApi<SecurityOverviewData>("/overview/security");
  const cost = useApi<CostOverviewData>("/overview/cost");
  const budgetsRes = useApi<ListData<Budget> | Budget[]>("/cost/budgets");
  const alertsRes = useApi<ListData<Alert> | Alert[]>("/alerts?severity=critical&status=open&limit=5");
  const secTrend = useApi<SecurityOverviewData>("/security/overview");
  const coverage = useApi<{ items?: unknown[]; summary?: { live?: number; partial?: number; not_available?: number } }>("/coverage");
  const health = useApi<Health>("/health");
  const [showAll, setShowAll] = useState(false);

  const s = sec.data;
  const c = cost.data;
  const budgets = useMemo(() => itemsOf<Budget>(budgetsRes.data as ListData<Budget>).filter((b) => b.active !== false), [budgetsRes.data]);
  const alerts = useMemo(() => itemsOf<Alert>(alertsRes.data as ListData<Alert>), [alertsRes.data]);
  const estateBudget = budgets.filter((b) => b.scope_type === "account").reduce((sum, b) => sum + b.amount_usd, 0) || null;
  const budgetStoreDown = !!budgetsRes.data && !Array.isArray(budgetsRes.data) && (budgetsRes.data.store as { ok?: boolean } | undefined)?.ok === false;
  const budgetsUnavailable = !!budgetsRes.error || budgetStoreDown;

  const mtd = money(c?.mtd, "billed");
  const projected = money(c?.projected_month_end, "estimate");
  const savings = money(c?.savings_potential, "estimate");
  const pctOfBudget = isNum(mtd.amount) && estateBudget ? (mtd.amount / estateBudget) * 100 : null;
  const critical = s?.open_alerts?.critical ?? null;

  const attention = useMemo(() => buildAttention({
    findings: Array.isArray(s?.top_findings) ? s!.top_findings : [],
    alerts, budgets, recs: Array.isArray(c?.top_recs) ? c!.top_recs : [], anomaliesOpen: c?.anomalies_open,
  }), [s, c, alerts, budgets]);
  const shownAttention = showAll ? attention : attention.slice(0, 8);

  const findingsTrend = (secTrend.data?.findings_trend ?? []).slice().sort((a, b) => a.collected_at.localeCompare(b.collected_at));
  // unknown ≠ 0: when a snapshot did not record the severity split, trend the total instead of inventing zeros
  const sevSplit = findingsTrend.some((p) => isNum(p.critical) || isNum(p.high));
  const trendValues = findingsTrend.map((p) => (sevSplit ? (isNum(p.critical) || isNum(p.high) ? (p.critical ?? 0) + (p.high ?? 0) : null) : (p.total ?? null)));
  const trendNow = [...trendValues].reverse().find((v) => isNum(v)) ?? null;
  const costTrend = Array.isArray(c?.trend_30d) ? c!.trend_30d : [];
  const cov = coverage.data?.summary ?? null;

  const stages: Stage[] = [
    { id: "visibility", label: "Security visibility", to: "/security",
      state: s?.last_snapshot?.collected_at ? "live" : s ? "partial" : "off",
      evidence: s?.last_snapshot?.collected_at ? `Permission snapshot ${s.last_snapshot.snapshot_id ?? ""} collected ${ago(s.last_snapshot.collected_at)}.` : s ? "Security overview answers but no snapshot has been collected yet." : "The security overview is not answering." },
    { id: "privilege", label: "Privilege monitoring", to: "/security/privileged",
      state: isNum(s?.privileged_identities) && s?.last_event_at ? "live" : isNum(s?.privileged_identities) ? "partial" : "off",
      evidence: isNum(s?.privileged_identities) ? `${s!.privileged_identities} privileged identities tracked${s?.last_event_at ? `; last privilege event ${ago(s.last_event_at)}` : "; no audit privilege events loaded yet"}.` : "No privileged-identity data." },
    { id: "alerts", label: "Automated alerts", to: "/security/alerts",
      state: alertsRes.data ? "live" : mounted(health.data, "alerts") ? "partial" : "off",
      evidence: alertsRes.data ? "The alert store answers; the fast-lane poller raises alerts within minutes." : "The alerts API is not answering." },
    { id: "remediation", label: "Access remediation", to: "/remediation",
      state: mounted(health.data, "remediation") ? "live" : isNum(s?.pending_approvals) ? "partial" : "off",
      evidence: mounted(health.data, "remediation") ? `Governed remediation workflow mounted (execution mode ${health.data?.execution_mode ?? "unknown"}).` : "The remediation module is not mounted." },
    { id: "transparency", label: "Cost transparency", to: "/cost",
      state: isNum(mtd.amount) ? "live" : c ? "partial" : "off",
      evidence: isNum(mtd.amount) ? `Month-to-date billed ${usd(mtd.amount)} from system.billing.cost.` : "The cost overview is not answering." },
    { id: "optimisation", label: "Cost optimisation", to: "/cost/optimization",
      state: Array.isArray(c?.top_recs) && isNum(savings.amount) ? "live" : c ? "partial" : "off",
      evidence: isNum(savings.amount) ? `${usd(savings.amount)}/mo estimated savings across open recommendations.` : "No optimisation recommendations yet." },
    { id: "predictive", label: "Predictive intelligence", to: "/cost/budgets",
      state: isNum(projected.amount) ? "live" : c ? "partial" : "off",
      evidence: isNum(projected.amount) ? `Month-end forecast ${usd(projected.amount)} (estimate${projected.method ? `: ${projected.method}` : ""}).` : "No forecast yet." },
  ];

  const meta = combinedMeta(sec, cost);

  return (
    <div className="space-y-4" data-testid="command-center">
      <PageHeader eyebrow="Platform Command Center" title="Command Center" icon={<LayoutDashboard size={18} />} meta={meta}
        subtitle="Security posture and spend on one screen — what needs you now, with the governed action one click away. Security first, then cost, as the brief orders it." />

      <PriorityRail stages={stages} />

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6" data-testid="headline-strip">
        {sec.error && !s ? (
          <div className="sm:col-span-2 lg:col-span-3 2xl:col-span-3"><ApiProblem compact error={sec.error} endpoint="/api/overview/security" onRetry={sec.refresh} title="Security overview not available" /></div>
        ) : (
          <>
            <KpiTile label="Security posture" loading={sec.loading && !s} testId="kpi-posture" icon={<ShieldCheck size={13} />} to="/security"
              value={isNum(s?.posture_score) ? `${Math.round(s!.posture_score!)}${s?.posture_grade ? ` · ${s.posture_grade}` : ""}` : null}
              tone={GRADE_TONE[(s?.posture_grade ?? "").toUpperCase()] ?? "default"}
              hint={s?.findings ? `${s.findings.critical ?? 0} critical · ${s.findings.high ?? 0} high findings` : undefined}
              definition="0–100 posture score from open findings, weighted by severity (the security overview's own calculation)." />
            <KpiTile label="Open critical alerts" value={critical} format="num" loading={sec.loading && !s} testId="kpi-critical" icon={<BellRing size={13} />}
              tone={(critical ?? 0) > 0 ? "danger" : "default"} to="/security/alerts?severity=critical"
              hint={s?.open_alerts ? `${s.open_alerts.high ?? 0} high · ${s.open_alerts.medium ?? 0} medium` : undefined} />
            <KpiTile label="Pending approvals" value={s?.pending_approvals ?? null} format="num" loading={sec.loading && !s} testId="kpi-approvals" icon={<UserCheck size={13} />}
              tone={(s?.pending_approvals ?? 0) > 0 ? "warning" : "default"} to="/remediation?status=pending_approval" hint="remediation requests waiting" />
          </>
        )}
        {cost.error && !c ? (
          <div className="sm:col-span-2 lg:col-span-3 2xl:col-span-3"><ApiProblem compact error={cost.error} endpoint="/api/overview/cost" onRetry={cost.refresh} title="Cost overview not available" /></div>
        ) : (
          <>
            <KpiTile label="MTD billed vs budget" value={mtd.amount} format="usd" basis="billed" loading={cost.loading && !c} testId="kpi-mtd-budget" icon={<Coins size={13} />} to="/cost/budgets"
              tone={pctOfBudget !== null && pctOfBudget >= 100 ? "danger" : isNum(projected.amount) && estateBudget && projected.amount > estateBudget ? "warning" : "default"}
              hint={estateBudget ? `${pctOfBudget!.toFixed(0)}% of ${usd(estateBudget, { compact: true })} budget` : budgetsUnavailable ? "budgets not available (app store)" : "no whole-estate budget set"} />
            <KpiTile label="Projected month end" value={projected.amount} format="usd" basis="estimate" method={projected.method ?? "collector forecast"} loading={cost.loading && !c}
              testId="kpi-projected" icon={<Gauge size={13} />} to="/cost/budgets"
              hint={estateBudget && isNum(projected.amount) ? (projected.amount > estateBudget ? `${usd(projected.amount - estateBudget, { compact: true })} over budget` : "within budget") : undefined} />
            <KpiTile label="Potential savings" value={savings.amount} format="usd" basis="estimate" method={savings.method ?? "sum of open recommendations"} loading={cost.loading && !c}
              testId="kpi-savings" icon={<TrendingDown size={13} />} to="/cost/optimization" hint="per month" tone={isNum(savings.amount) && savings.amount > 0 ? "success" : "default"} />
          </>
        )}
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2" title="Needs your attention now" icon={<BellRing size={15} />}
          subtitle="Findings, critical alerts, budget breaches, anomalies and savings — ranked by severity, security first, then dollar impact."
          actions={attention.length > 8 ? <Button size="sm" variant="ghost" onClick={() => setShowAll((v) => !v)} data-testid="attention-toggle">{showAll ? "Show top 8" : `Show all ${attention.length}`}</Button> : null}>
          {(sec.loading && !s) || (cost.loading && !c) ? (
            <div className="space-y-2" role="status" aria-label="Loading">{Array.from({ length: 5 }).map((_, i) => <Skeleton key={i} className="h-12 w-full" />)}</div>
          ) : !attention.length ? (
            <EmptyState icon={<ShieldCheck size={22} />} title={!s && !c ? "Nothing to rank yet" : "Nothing urgent"}
              message={!s && !c ? "Neither overview is answering, so there is nothing to rank. The pages fill in once the backend modules are up." : "No open critical findings or alerts, no budget at risk and no open savings recommendations."} />
          ) : (
            <ul className="divide-y divide-border/60" data-testid="attention-list">
              {shownAttention.map((it) => (
                <li key={it.id} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2.5" data-testid="attention-item" data-kind={it.kind}>
                  <div className="flex w-[6.5rem] shrink-0 flex-col items-start gap-1">
                    <SeverityBadge severity={it.severity} />
                    <span className={`text-ui-2xs font-bold uppercase tracking-wide ${it.domain === "security" ? "text-info" : "text-basis-billed"}`}>{KIND_LABEL[it.kind]}</span>
                  </div>
                  <Link to={it.to} className="min-w-0 flex-1 basis-[16rem] hover:underline">
                    <div className="truncate text-ui-sm font-semibold">{it.title}</div>
                    {it.detail && <div className="truncate text-ui-2xs text-muted-foreground">{it.detail}</div>}
                  </Link>
                  {it.impact && (
                    <span className="inline-flex items-center gap-1.5 text-ui-xs">
                      <span className="font-mono">{usd(it.impact.amount, { compact: true })}{it.impact.suffix === "/mo" ? "/mo" : ""}</span>
                      {it.impact.suffix && it.impact.suffix !== "/mo" && <span className="text-muted-foreground">{it.impact.suffix}</span>}
                      <BasisBadge basis={it.impact.basis} method={it.impact.method} />
                    </span>
                  )}
                  <span className="ml-auto inline-flex items-center gap-1.5">
                    {it.action && <GovernedAction originType={it.action.originType} originId={it.action.originId} actionType={it.action.actionType} params={it.action.params} isSandbox={it.action.isSandbox} label="Remediate" />}
                    <Link to={it.to} className="inline-flex items-center gap-1 rounded-lg border border-border px-2.5 py-1 text-ui-xs font-semibold hover:bg-accent" data-testid="attention-open">
                      Open <ArrowRight size={12} />
                    </Link>
                  </span>
                </li>
              ))}
            </ul>
          )}
          {(alertsRes.error || budgetsUnavailable) && (
            <p className="mt-2 text-ui-2xs text-muted-foreground" data-testid="attention-gaps">
              Not included: {[alertsRes.error && "critical alerts (alerts API not answering)", budgetsRes.error ? "budget breaches (budgets API not answering)" : budgetStoreDown && "budget breaches (app store unreachable)"].filter(Boolean).join(" · ")}.
            </p>
          )}
        </Card>

        <div className="space-y-4">
          <Card title="Security trend" icon={<ShieldCheck size={15} />} subtitle={sevSplit || !findingsTrend.length ? "Open critical + high findings per snapshot." : "Open findings per snapshot (no severity split recorded)."}
            actions={<Link to="/security" className="text-ui-xs font-semibold text-primary hover:underline">Security →</Link>} testId="security-trend">
            {findingsTrend.length > 1 && trendValues.filter(isNum).length > 1 ? (
              <div className="flex items-end justify-between gap-3">
                <div>
                  <div className="num text-ui-2xl" data-testid="security-trend-now">{trendNow ?? "—"}</div>
                  <div className="text-ui-2xs text-muted-foreground">{sevSplit ? "critical + high" : "open findings"} at the latest snapshot · {findingsTrend.length} snapshots</div>
                </div>
                <Sparkline values={trendValues} color="hsl(var(--sev-high))" width={150} height={44} label={sevSplit ? "Critical and high findings per snapshot" : "Open findings per snapshot"} />
              </div>
            ) : s?.findings ? (
              <div className="flex flex-wrap gap-1.5">{(["critical", "high", "medium", "low"] as const).map((k) => <SeverityBadge key={k} severity={k} count={s.findings?.[k] ?? 0} />)}</div>
            ) : <p className="text-ui-xs text-muted-foreground">No snapshot history yet.</p>}
          </Card>

          <Card title="Spend trend" icon={<Coins size={15} />} subtitle="Daily billed vs list, last 30 days."
            actions={<Link to="/cost" className="text-ui-xs font-semibold text-primary hover:underline">Cost →</Link>} testId="cost-trend">
            {costTrend.length > 1 ? <BilledListChart data={costTrend} height={130} testId="cc-cost-trend" /> : <p className="text-ui-xs text-muted-foreground">No daily cost yet.</p>}
          </Card>

          <Card title="Freshness & coverage" icon={<Clock size={15} />} testId="freshness">
            <ul className="space-y-1.5 text-ui-xs">
              <li className="flex justify-between gap-2"><span className="text-muted-foreground">Permission snapshot</span>
                <span className="font-mono" title={dateTime(s?.last_snapshot?.collected_at ?? null)}>{s?.last_snapshot?.collected_at ? ago(s.last_snapshot.collected_at) : "—"}</span></li>
              <li className="flex justify-between gap-2"><span className="text-muted-foreground">Latest privilege event</span>
                <span className="font-mono" title={dateTime(s?.last_event_at ?? null)}>{s?.last_event_at ? ago(s.last_event_at) : "—"}</span></li>
              <li className="flex justify-between gap-2"><span className="text-muted-foreground">Cost data</span>
                <span className="font-mono" title={dateTime(cost.as_of)}>{cost.as_of ? ago(cost.as_of) : "—"}</span></li>
            </ul>
            <div className="mt-3 border-t border-border/60 pt-3">
              {cov ? (
                <Link to="/coverage" className="flex flex-wrap items-center gap-1.5 hover:underline" data-testid="coverage-summary">
                  <PlugZap size={13} className="text-muted-foreground" />
                  <StatusChip status="live" tone="success" label={`${cov.live ?? 0} live`} />
                  <StatusChip status="partial" tone="warning" label={`${cov.partial ?? 0} partial`} />
                  <StatusChip status="not_available" tone="neutral" label={`${cov.not_available ?? 0} not available`} />
                </Link>
              ) : <p className="text-ui-2xs text-muted-foreground">Coverage not available{coverage.error ? " (coverage API not answering)" : ""}.</p>}
              <p className="mt-2 text-ui-2xs text-muted-foreground">Known gaps stay labelled “not available — integration required”, never estimated.</p>
            </div>
          </Card>

          {estateBudget === null && !budgetsUnavailable && budgetsRes.data && (
            <Link to="/cost/budgets" className="glass flex items-center gap-2 rounded-xl px-4 py-3 text-ui-xs hover:border-primary/50">
              <PiggyBank size={15} className="text-primary" /> Set a whole-estate budget to track month-to-date billed against it.
            </Link>
          )}
        </div>
      </div>
    </div>
  );
}
