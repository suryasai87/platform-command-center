import { AnimatePresence, motion } from "framer-motion";
import { BellRing, Clock, Play, Radar } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams, useSearchParams } from "react-router-dom";
import { Button, Card, DataTable, EmptyState, FilterChip, PageHeader, SeverityBadge, StatusChip, Tooltip } from "../../components";
import type { Column } from "../../components";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { errorMessage, post, withQuery } from "../../lib/api";
import { ago, dateTime } from "../../lib/format";
import { AlertDrawer } from "./alerts/AlertDrawer";
import { SimulateEscalation } from "./alerts/SimulateEscalation";
import { facetOptions, facetsOf, isUnavailable, itemsOf, Loadable, NotYet, PrincipalLink, SandboxBadge, SecurableLink, SelectFilter, SeverityChips, useSecWrite } from "./shared";
import type { Alert, AlertsSummaryData, ListData, PollerInfo } from "./types";

export const ALERTS_PAGE_POLL_MS = 15_000;
const STATUSES = ["open", "acknowledged", "in_review", "remediating", "remediated", "dismissed", "false_positive"];
const SOURCES = ["fast_lane", "audit", "snapshot_diff", "cost_rule", "budget", "provisioning"];

/** Poller health: live when the last OK run is within ~2 intervals. */
export function PollerChip({ poller, unavailable }: { poller: PollerInfo | null | undefined; unavailable?: boolean }) {
  if (unavailable || !poller) {
    return <span className="inline-flex items-center gap-1.5 rounded-full border border-border px-2.5 py-1 text-ui-2xs text-muted-foreground" data-testid="poller-chip" data-state="unknown"><Radar size={11} /> Poller status unavailable</span>;
  }
  const interval = poller.interval_s ?? 120;
  const okAge = poller.last_ok_at ? (Date.now() - new Date(poller.last_ok_at).getTime()) / 1000 : Infinity;
  const state = poller.last_error && (!poller.last_ok_at || (poller.last_run_at && poller.last_run_at > poller.last_ok_at)) ? "error"
    : okAge <= interval * 2.5 ? "live" : "stale";
  const cls = state === "live" ? "border-success/40 bg-success/10 text-success" : state === "stale" ? "border-warning/40 bg-warning/10 text-warning" : "border-destructive/40 bg-destructive/10 text-destructive";
  return (
    <Tooltip side="bottom" width={320} content={<span className="block space-y-1">
      <span className="block font-semibold">Fast-lane poller ({poller.status})</span>
      <span className="block">Runs every {interval} s{poller.leader ? ` · leader ${poller.leader}` : ""}.</span>
      <span className="block font-mono">last run {poller.last_run_at ? dateTime(poller.last_run_at) : "never"}</span>
      <span className="block font-mono">last ok {poller.last_ok_at ? dateTime(poller.last_ok_at) : "never"}</span>
      {poller.last_error && <span className="block text-destructive">Last error: {poller.last_error}</span>}
    </span>}>
      <span tabIndex={0} className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-ui-2xs font-semibold ${cls}`} data-testid="poller-chip" data-state={state}>
        <span className={`h-1.5 w-1.5 rounded-full ${state === "live" ? "animate-pulse bg-success" : state === "stale" ? "bg-warning" : "bg-destructive"}`} />
        Poller {state} · {poller.last_ok_at ? `ok ${ago(poller.last_ok_at)}` : "never ok"} · every {interval} s
      </span>
    </Tooltip>
  );
}

export default function Alerts() {
  const params = useParams();
  const alertId = (params["*"] ?? "").split("/")[0] || null;
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  const f = { severity: sp.get("severity") ?? "", status: sp.get("status") ?? "active", category: sp.get("category") ?? "", source: sp.get("source") ?? "", sandbox: sp.get("sandbox") ?? "", q: sp.get("q") ?? "" };
  // status defaults to "active" (open → remediating) — an inbox; "All" is stored as an explicit "all"
  const setF = (k: keyof typeof f, v: string) => { const n = new URLSearchParams(sp); if (k === "status") n.set(k, v || "all"); else if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const [q, setQ] = useState(f.q);
  const dq = useDebounced(q, 300);
  useEffect(() => { if (dq !== f.q) setF("q", dq); }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps

  const path = withQuery("/alerts", { severity: f.severity, status: f.status === "all" ? "" : f.status, category: f.category, source: f.source, sandbox: f.sandbox, q: f.q, limit: 500, sort: "-detected_at" });
  const res = useApi<ListData<Alert>>(path, [], { pollMs: ALERTS_PAGE_POLL_MS });
  const summary = useApi<AlertsSummaryData>("/alerts/summary", [], { pollMs: ALERTS_PAGE_POLL_MS });
  const items = useMemo(() => itemsOf<Alert>(res.data), [res.data]);
  const facets = facetsOf(res.data);
  const runBlocker = useSecWrite();

  // new-alert highlight: ids that appear after the first load of this filter
  const seen = useRef<Set<string> | null>(null);
  const [fresh, setFresh] = useState<Record<string, number>>({});
  useEffect(() => { seen.current = null; setFresh({}); }, [path]);
  useEffect(() => {
    if (!res.data) return;
    const ids = items.map((a) => a.alert_id);
    if (seen.current === null) { seen.current = new Set(ids); return; }
    const added = ids.filter((id) => !seen.current!.has(id));
    added.forEach((id) => seen.current!.add(id));
    if (added.length) {
      const now = Date.now();
      setFresh((m) => ({ ...m, ...Object.fromEntries(added.map((id) => [id, now])) }));
    }
  }, [res.data, items]);
  useEffect(() => {
    if (!Object.keys(fresh).length) return;
    const id = setTimeout(() => setFresh((m) => Object.fromEntries(Object.entries(m).filter(([, t]) => Date.now() - t < 12_000))), 12_500);
    return () => clearTimeout(id);
  }, [fresh]);
  const freshCount = Object.keys(fresh).length;

  const [runMsg, setRunMsg] = useState<string | null>(null);
  const runPoller = async () => {
    setRunMsg(null);
    try { await post("/alerts/poller/run"); setRunMsg("Poller run requested."); res.refresh(); summary.refresh(); }
    catch (e) { setRunMsg(errorMessage(e)); }
  };

  const open = (a: Alert) => navigate({ pathname: `/security/alerts/${encodeURIComponent(a.alert_id)}`, search: sp.toString() });
  const close = () => navigate({ pathname: "/security/alerts", search: sp.toString() });

  const columns: Column<Alert>[] = [
    { key: "severity", header: "Severity", required: true, width: 110, sortValue: (a) => ({ critical: 0, high: 1, medium: 2, low: 3 }[a.severity] ?? 9),
      render: (a) => (
        <span className="flex items-center gap-1.5">
          <SeverityBadge severity={a.severity} />
          {fresh[a.alert_id] && (
            <motion.span initial={{ scale: 0.6, opacity: 0 }} animate={{ scale: [1, 1.15, 1], opacity: 1 }} transition={{ duration: 0.6, repeat: 3 }}
              className="rounded bg-db-lava px-1 text-[0.65rem] font-black text-white" data-testid="new-alert">NEW</motion.span>
          )}
        </span>
      ) },
    { key: "title", header: "Alert", required: true, render: (a) => (
      <div className="min-w-[16rem]">
        <div className="font-semibold leading-snug">{a.title}</div>
        <div className="mt-0.5 flex flex-wrap items-center gap-2 text-ui-2xs text-muted-foreground">
          <span className="font-mono">{a.rule_id ?? a.category}</span>
          <SandboxBadge on={a.is_sandbox} />
          {a.request_id && <StatusChip status="linked request" tone="violet" />}
        </div>
      </div>
    ) },
    { key: "identity", header: "Identity", render: (a) => a.identity ? <PrincipalLink principalKey={a.identity.includes(":") ? a.identity : `${a.identity_type === "GROUP" ? "GROUP" : a.identity_type === "SERVICE_PRINCIPAL" ? "SP" : "USER"}:${a.identity}`} label={a.identity.replace(/^(USER|GROUP|SP|UNKNOWN):/, "")} /> : "—" },
    { key: "resource", header: "Resource", render: (a) => <SecurableLink type={a.resource_type} name={a.resource} /> },
    { key: "privilege", header: "Privilege", mono: true },
    { key: "granting_actor", header: "Actor", render: (a) => a.granting_actor ? <span className="font-mono text-ui-xs">{a.granting_actor}</span> : <span className="text-ui-2xs italic text-warning">pending audit correlation</span>,
      csvValue: (a) => a.granting_actor ?? "pending audit correlation" },
    { key: "source", header: "Source", render: (a) => <span className="font-mono text-ui-2xs">{a.source}</span> },
    { key: "status", header: "Status", render: (a) => <StatusChip status={a.status} /> },
    { key: "assignee", header: "Assignee", mono: true, hidden: true },
    { key: "category", header: "Category", hidden: true },
    { key: "detected_at", header: "Detected", format: "ago", render: (a) => <span title={dateTime(a.detected_at)} className="whitespace-nowrap text-ui-xs">{ago(a.detected_at)}</span> },
  ];

  const by = summary.data?.by_severity ?? {};
  return (
    <div data-testid="alerts-page">
      <PageHeader title="Alerts" icon={<BellRing size={18} />} eyebrow="Security & Governance" meta={res}
        subtitle="Near-real-time privilege and cost alerts — fast-lane API diffs, sensitive audit events and cost rules. Open one to investigate and remediate."
        actions={<>
          <PollerChip poller={summary.data?.poller} unavailable={!!summary.error} />
          {!runBlocker && <Button size="sm" icon={<Play size={12} />} onClick={runPoller} data-testid="poller-run">Run poller now</Button>}
          <SimulateEscalation onStarted={() => { res.refresh(); summary.refresh(); }} />
        </>} />
      {runMsg && <div role="status" className="mb-3 rounded-lg border border-border bg-muted/40 px-3 py-2 text-ui-xs" data-testid="poller-run-msg">{runMsg}</div>}

      <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5" data-testid="alert-counts">
        {(["critical", "high", "medium", "low"] as const).map((s, i) => (
          <motion.button key={s} type="button" onClick={() => setF("severity", f.severity === s ? "" : s)} aria-pressed={f.severity === s}
            initial={{ opacity: 0, y: 12 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, ease: "easeOut", delay: i * 0.05 }}
            className={`glass card-hover flex items-center justify-between rounded-xl px-4 py-3 text-left ${f.severity === s ? "ring-2 ring-ring" : ""}`} data-testid={`count-${s}`}>
            <SeverityBadge severity={s} />
            <span className={`num text-ui-2xl font-semibold ${s === "critical" && by[s] ? "text-sev-critical" : ""}`}>{summary.data ? (by[s] ?? 0) : "—"}</span>
          </motion.button>
        ))}
        <div className="glass flex flex-col justify-center rounded-xl px-4 py-3 text-ui-xs text-muted-foreground">
          <span className="flex items-center gap-1.5"><Clock size={12} /> latest alert {summary.data?.latest_at ? ago(summary.data.latest_at) : "—"}</span>
          <span>refreshes every {ALERTS_PAGE_POLL_MS / 1000} s</span>
        </div>
      </div>

      <AnimatePresence>
        {freshCount > 0 && (
          <motion.div initial={{ opacity: 0, y: -8 }} animate={{ opacity: 1, y: 0 }} exit={{ opacity: 0, y: -8 }} transition={{ duration: 0.35, ease: "easeOut" }}
            className="mb-3 flex items-center gap-2 rounded-lg border border-db-lava/50 bg-db-lava/12 px-3 py-2 text-ui-sm font-semibold" role="status" data-testid="new-alerts-banner">
            <span className="relative grid h-2.5 w-2.5 place-items-center"><span className="absolute h-2.5 w-2.5 rounded-full bg-db-lava [animation:pulse-ring_1.6s_ease-out_infinite]" /><span className="h-2 w-2 rounded-full bg-db-lava" /></span>
            {freshCount} new alert{freshCount === 1 ? "" : "s"} arrived
          </motion.div>
        )}
      </AnimatePresence>

      <Card testId="alerts-inbox">
        <div className="mb-3 flex flex-wrap items-center gap-2.5" data-testid="alert-filters">
          <SeverityChips value={f.severity} onChange={(v) => setF("severity", v)} counts={facets.severity} />
          <SelectFilter label="Status" name="status" value={f.status === "all" ? "" : f.status} onChange={(v) => setF("status", v)}
            options={[{ value: "active", label: "active (open → remediating)" },
              ...STATUSES.map((s) => ({ value: s, label: s.replace(/_/g, " "), count: facets.status?.[s] }))]} />
          <SelectFilter label="Category" name="category" value={f.category} onChange={(v) => setF("category", v)}
            options={[{ value: "security", label: "security", count: facets.category?.security }, { value: "cost", label: "cost", count: facets.category?.cost }]} />
          <SelectFilter label="Source" name="source" value={f.source} onChange={(v) => setF("source", v)}
            options={facets.source ? facetOptions(facets.source) : SOURCES.map((s) => ({ value: s, label: s }))} />
          <FilterChip active={f.sandbox === "true"} onClick={() => setF("sandbox", f.sandbox === "true" ? "" : "true")} color="hsl(var(--db-teal))">sandbox only</FilterChip>
          <label className="ml-auto flex items-center gap-1.5 text-ui-xs">
            <span className="font-semibold text-muted-foreground">Search</span>
            <input type="search" name="alert-q" value={q} onChange={(e) => setQ(e.target.value)} placeholder="identity, resource, title…" aria-label="Search alerts"
              className="h-8 w-56 rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring" />
          </label>
        </div>
        <Loadable res={res} what="Alerts" endpoint="GET /api/alerts">
          {() => (
            <DataTable columns={columns} rows={items} rowKey={(a) => a.alert_id} onRowClick={open} selectedKey={alertId} exportName="alerts" dense
              initialSort={{ key: "detected_at", dir: "desc" }} caption="Alerts" testId="alerts-table" filterPlaceholder="Filter these alerts…"
              empty={<EmptyState title="No alerts match" message={f.severity || (f.status && f.status !== "all") || f.category || f.source || f.sandbox || f.q ? "Clear a filter to see more." : "No alerts yet. The poller checks the watch list every cycle; sensitive audit events raise alerts automatically."} />} />
          )}
        </Loadable>
        {summary.error && !isUnavailable(summary.error) && <p className="mt-2 text-ui-2xs text-muted-foreground">Alert summary could not load: {summary.error.message}</p>}
        {summary.error && isUnavailable(summary.error) && !res.error && <div className="mt-3"><NotYet what="Alert summary" endpoint="GET /api/alerts/summary" /></div>}
      </Card>

      <AlertDrawer alertId={alertId} onClose={close} onChanged={() => { res.refresh(); summary.refresh(); }} />
    </div>
  );
}
