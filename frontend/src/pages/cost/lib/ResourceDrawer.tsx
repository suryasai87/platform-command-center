// Resource detail drawer (GET /api/cost/resources/{type}/{id}): billed trend, inventory, utilisation, who spends on it,
// open recommendations (with the governed fix) and related alerts.
import { Filter, TrendingDown } from "lucide-react";
import { Link } from "react-router-dom";
import { BasisBadge, Button, Card, Drawer, EmptyState, KeyValue, SeverityBadge, Skeleton, StatusChip } from "../../../components";
import { useApi } from "../../../hooks/useApi";
import { ago, duration, formatValue, num, usd } from "../../../lib/format";
import { ApiProblem, IdentityLink, MoneyHeader } from "./CostBits";
import { BilledListChart } from "./charts";
import { isNum, objectOf, resourceTypeLabel } from "./costLib";
import type { Rec, ResourceDetail } from "./costTypes";
import { GovernedAction } from "./GovernedAction";

export interface ResourceRefWithLabel { type: string; id: string; label?: string | null }

function inventoryItems(inv: Record<string, unknown>) {
  const v = (k: string) => inv[k];
  const tags = objectOf(v("tags"));
  const items = [
    { label: "Owner", value: v("owner") ? <IdentityLink identity={String(v("owner"))} /> : null },
    { label: "State", value: v("state") ? <StatusChip status={String(v("state"))} /> : null },
    { label: "Workspace", value: v("workspace_id") ? String(v("workspace_id")) : null, mono: true },
    { label: "Source", value: v("cluster_source") ? String(v("cluster_source")) : null },
    { label: "Node type", value: v("node_type") ? `${v("node_type")}${v("driver_node_type") && v("driver_node_type") !== v("node_type") ? ` (driver ${v("driver_node_type")})` : ""}` : null, mono: true },
    { label: "Workers", value: isNum(v("min_workers")) || isNum(v("max_workers")) ? `${num(v("min_workers") as number)}–${num(v("max_workers") as number)}` : null, mono: true },
    { label: "Warehouse size", value: v("warehouse_size") ? String(v("warehouse_size")) : null },
    { label: "Auto-termination", value: isNum(v("autotermination_minutes")) ? (v("autotermination_minutes") === 0 ? "off" : duration(v("autotermination_minutes") as number)) : null },
    { label: "Auto-stop", value: isNum(v("auto_stop_mins")) ? duration(v("auto_stop_mins") as number) : null },
    { label: "Runtime", value: v("dbr_version") ? String(v("dbr_version")) : null, mono: true },
    { label: "GPU", value: typeof v("is_gpu") === "boolean" ? (v("is_gpu") ? "yes" : "no") : null },
    { label: "Sandbox object", value: typeof v("is_sandbox") === "boolean" ? (v("is_sandbox") ? "yes — live remediation possible" : "no — remediation is a dry-run") : null },
    { label: "Tags", wide: true, value: Object.keys(tags).length
      ? <span className="flex flex-wrap gap-1">{Object.entries(tags).map(([k, t]) => <span key={k} className="rounded border border-border bg-muted/50 px-1.5 py-px font-mono text-ui-2xs">{k}={String(t)}</span>)}</span>
      : <span className="text-warning">untagged — chargeback cannot attribute it</span> },
  ];
  return items.filter((i) => i.value !== null && i.value !== undefined);
}

function utilizationItems(u: Record<string, unknown>) {
  const v = (k: string) => (isNum(u[k]) ? (u[k] as number) : null);
  return [
    { label: "Running hours (7 d)", value: v("running_hours") !== null ? num(v("running_hours"), 1) : null, mono: true },
    { label: "Idle running hours (7 d)", value: v("idle_running_hours") !== null ? num(v("idle_running_hours"), 1) : null, mono: true,
      hint: v("running_hours") && v("idle_running_hours") !== null ? `${((v("idle_running_hours")! / v("running_hours")!) * 100).toFixed(0)}% of running time` : undefined },
    { label: "Avg CPU", value: v("avg_cpu_pct") !== null ? `${num(v("avg_cpu_pct"), 1)}%` : null, mono: true },
    { label: "p95 CPU", value: v("p95_cpu_pct") !== null ? `${num(v("p95_cpu_pct"), 1)}%` : null, mono: true },
    { label: "Avg memory", value: v("avg_mem_pct") !== null ? `${num(v("avg_mem_pct"), 1)}%` : null, mono: true },
    { label: "Queries (7 d)", value: v("query_count") !== null ? num(v("query_count")) : null, mono: true },
    { label: "Requests (7 d)", value: v("requests") !== null ? num(v("requests")) : null, mono: true },
  ].filter((i) => i.value !== null);
}

export function RecLine({ rec, compact = false }: { rec: Rec; compact?: boolean }) {
  const params = objectOf(rec.action_params);
  return (
    <div className="flex flex-wrap items-start justify-between gap-2 rounded-lg border border-border/80 p-2.5" data-testid="rec-line">
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={rec.severity} />
          {rec.state?.status && rec.state.status !== "open" && <StatusChip status={rec.state.status} />}
          <span className="text-ui-sm font-semibold">{rec.title}</span>
        </div>
        {!compact && (
          <div className="flex flex-wrap items-center gap-1.5 text-ui-xs text-muted-foreground">
            <span className="font-mono text-foreground">{usd(rec.est_monthly_savings)}/mo</span>
            <BasisBadge basis="estimate" method={rec.savings_basis} />
            <span>est. monthly savings</span>
          </div>
        )}
      </div>
      {rec.action_type && (
        <GovernedAction originType="recommendation" originId={rec.rec_id} actionType={rec.action_type} params={params}
          isSandbox={!!rec.is_sandbox} size="sm" />
      )}
    </div>
  );
}

export function ResourceDrawer({ target, onClose, onDrill }: {
  target: ResourceRefWithLabel | null;
  onClose: () => void;
  /** "Filter the explorer to this resource" */
  onDrill?: (t: ResourceRefWithLabel) => void;
}) {
  const path = target ? `/cost/resources/${encodeURIComponent(target.type)}/${encodeURIComponent(target.id)}` : null;
  const res = useApi<ResourceDetail>(path);
  const d = res.data;
  const inv = d?.inventory && typeof d.inventory === "object" ? d.inventory : null;
  const util = d?.utilization && typeof d.utilization === "object" ? d.utilization : null;
  const trend = Array.isArray(d?.trend) ? d!.trend : [];
  const total = trend.reduce((s, p) => s + (isNum(p.billed_cost) ? p.billed_cost : 0), 0);
  const byIdentity = Array.isArray(d?.by_identity) ? d!.by_identity : [];
  const recs = Array.isArray(d?.recs) ? d!.recs : [];
  const alerts = Array.isArray(d?.alerts) ? d!.alerts : [];
  const bySku = Array.isArray(d?.by_sku) ? d!.by_sku : [];
  const name = (inv?.resource_name as string | undefined) || target?.label || target?.id;

  return (
    <Drawer open={!!target} onClose={onClose} width={640} testId="resource-drawer"
      title={<span className="flex items-center gap-2">{name}</span>}
      subtitle={target ? <span className="font-mono">{resourceTypeLabel(target.type)} · {target.id}</span> : null}
      footer={target ? (
        <>
          <Link to={`/cost/optimization?q=${encodeURIComponent(target.id)}`} className="inline-flex items-center gap-1.5 rounded-lg border border-border px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">
            <TrendingDown size={13} /> Optimisation
          </Link>
          {onDrill && <Button size="sm" variant="primary" icon={<Filter size={13} />} onClick={() => onDrill(target)} data-testid="drawer-drill">Filter explorer to this resource</Button>}
        </>
      ) : null}>
      {res.loading && !d ? (
        <div className="space-y-3" role="status" aria-label="Loading resource"><Skeleton className="h-40 w-full" /><Skeleton className="h-24 w-full" /></div>
      ) : res.error ? (
        <ApiProblem error={res.error} endpoint={path ?? ""} onRetry={res.refresh} compact />
      ) : !d ? null : (
        <div className="space-y-4" data-testid="resource-detail">
          {d.found === false && <EmptyState compact title="Not found in the collected estate" message="No inventory, cost or recommendation rows match this resource in the window — it may be deleted or outside the monitored workspaces." />}
          <section className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-ui-sm font-bold">Daily cost</h3>
              <span className="inline-flex items-center gap-1.5 text-ui-xs text-muted-foreground">
                <span className="font-mono text-foreground">{usd(total)}</span> over {trend.length} days <BasisBadge basis="billed" />
              </span>
            </div>
            {trend.length > 1 ? <BilledListChart data={trend} height={170} testId="resource-trend" />
              : <EmptyState compact title="No cost rows" message="No billed usage was recorded for this resource in the window." />}
          </section>

          <section className="space-y-2">
            <h3 className="text-ui-sm font-bold">Inventory</h3>
            {inv ? <KeyValue items={inventoryItems(inv)} /> : <EmptyState compact title="Not in the inventory" message="The collector has no inventory row for this resource (it may be deleted, serverless-only or outside the collector's workspace)." />}
          </section>

          <section className="space-y-2">
            <h3 className="text-ui-sm font-bold">Utilisation (7 days)</h3>
            {util && utilizationItems(util).length ? <KeyValue columns={3} items={utilizationItems(util)} />
              : <EmptyState compact title="No utilisation telemetry" message="node_timeline / query history / endpoint usage had nothing for this resource." />}
          </section>

          {byIdentity.length > 0 && (
            <section className="space-y-2">
              <h3 className="flex items-center gap-1.5 text-ui-sm font-bold"><MoneyHeader label="Who spends on it" basis="billed" /></h3>
              <ul className="divide-y divide-border/60 rounded-lg border border-border/80" data-testid="by-identity">
                {byIdentity.slice(0, 8).map((r, i) => {
                  const id = String(r.identity ?? r.key ?? r.label ?? "");
                  return (
                    <li key={`${id}-${i}`} className="flex items-center justify-between gap-2 px-3 py-1.5 text-ui-sm">
                      <IdentityLink identity={id} type={(r.identity_type as string) ?? null} label={(r.label as string) || id} />
                      <span className="font-mono text-ui-xs">{usd(r.billed_cost as number)}</span>
                    </li>
                  );
                })}
              </ul>
            </section>
          )}

          {bySku.length > 0 && (
            <section className="space-y-2">
              <h3 className="flex items-center gap-1.5 text-ui-sm font-bold"><MoneyHeader label="By SKU" basis="billed" /></h3>
              <ul className="divide-y divide-border/60 rounded-lg border border-border/80" data-testid="by-sku">
                {bySku.slice(0, 6).map((r) => (
                  <li key={r.sku} className="flex items-center justify-between gap-2 px-3 py-1.5 text-ui-xs">
                    <span className="truncate font-mono">{r.sku}</span>
                    <span className="shrink-0 font-mono">{isNum(r.usage_quantity) ? `${num(r.usage_quantity)} ${r.usage_unit ?? ""} · ` : ""}{usd(r.billed_cost)}</span>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="space-y-2">
            <h3 className="text-ui-sm font-bold">Recommendations</h3>
            {recs.length ? <div className="space-y-2">{recs.map((r) => <RecLine key={r.rec_id} rec={r} />)}</div>
              : <EmptyState compact title="No open recommendations" message="The optimisation rules found nothing to fix on this resource." />}
          </section>

          {alerts.length > 0 && (
            <Card title="Related alerts" bodyClassName="space-y-1.5">
              {alerts.map((a) => (
                <Link key={a.alert_id} to={`/security/alerts/${encodeURIComponent(a.alert_id)}`} className="flex items-center justify-between gap-2 rounded px-1 py-1 text-ui-sm hover:bg-accent">
                  <span className="flex min-w-0 items-center gap-2"><SeverityBadge severity={a.severity} /><span className="truncate">{a.title}</span></span>
                  <span className="shrink-0 text-ui-2xs text-muted-foreground">{ago(a.detected_at ?? a.event_time ?? null)}</span>
                </Link>
              ))}
            </Card>
          )}
          {(d.note || res.as_of) && <p className="text-ui-2xs text-muted-foreground" data-testid="resource-note">{d.note ? `${d.note}. ` : ""}{res.as_of ? `Collected ${formatValue(res.as_of, "datetime")}.` : ""}</p>}
        </div>
      )}
    </Drawer>
  );
}
