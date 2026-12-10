import { motion } from "framer-motion";
import { GitCompare, History as HistoryIcon, ListTree } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { BarChart, Card, DataTable, EmptyState, FilterChip, KpiTile, PageHeader, StatusChip, Tabs } from "../../components";
import type { Column, SourceMeta } from "../../components";
import { useApi } from "../../hooks/useApi";
import { useDebounced } from "../../hooks/useDebounced";
import { withQuery } from "../../lib/api";
import { ago, dateTime, parseJson, shortDate } from "../../lib/format";
import { itemsOf, Loadable, PrincipalLink, SandboxBadge, SecurableLink, SelectFilter } from "./shared";
import type { ChangeRow, DiffData, ListData, Snapshot } from "./types";

const DOMAINS = ["uc_grant", "workspace_acl", "group_membership", "admin", "entitlement", "ownership"];

function privs(r: ChangeRow): string {
  if (r.privilege) return r.privilege;
  const p = parseJson<unknown>(r.privileges, r.privileges);
  if (Array.isArray(p)) return p.join(", ") || "—";
  if (p && typeof p === "object") {
    const o = p as { added?: string[]; removed?: string[] };
    const parts = [o.added?.length ? `+${o.added.join(", +")}` : "", o.removed?.length ? `−${o.removed.join(", −")}` : ""].filter(Boolean);
    return parts.join(" ") || "—";
  }
  return p ? String(p) : "—";
}
const DIFF_DOMAINS = [{ value: "uc", label: "Unity Catalog grants" }, { value: "workspace", label: "workspace ACLs" }];

function ChangeTimeline({ onMeta }: { onMeta: (m: SourceMeta) => void }) {
  const [sp, setSp] = useSearchParams();
  const get = (k: string) => sp.get(k) ?? "";
  const set = (k: string, v: string) => { const n = new URLSearchParams(sp); if (v) n.set(k, v); else n.delete(k); setSp(n, { replace: true }); };
  const [principal, setPrincipal] = useState(get("principal"));
  const [securable, setSecurable] = useState(get("securable"));
  const dp = useDebounced(principal, 350);
  const ds = useDebounced(securable, 350);
  useEffect(() => { if (dp !== get("principal")) set("principal", dp); }, [dp]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (ds !== get("securable")) set("securable", ds); }, [ds]); // eslint-disable-line react-hooks/exhaustive-deps
  const res = useApi<ListData<ChangeRow>>(withQuery("/security/history/changes", {
    principal: get("principal"), securable: get("securable"), domain: get("domain"), sensitive: get("sensitive"), since: get("since"), limit: 1000,
  }));
  const rows = useMemo(() => itemsOf<ChangeRow>(res.data), [res.data]);
  useEffect(() => { onMeta({ source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason }); }, [res.source, res.as_of, res.degraded_reason, onMeta]);
  const perDay = useMemo(() => {
    const m = new Map<string, { date: string; sensitive: number; other: number }>();
    for (const r of rows) {
      const d = String(r.at ?? "").slice(0, 10);
      if (!d) continue;
      const e = m.get(d) ?? { date: d, sensitive: 0, other: 0 };
      if (r.is_sensitive) e.sensitive += 1; else e.other += 1;
      m.set(d, e);
    }
    return [...m.values()].sort((a, b) => a.date.localeCompare(b.date));
  }, [rows]);

  const cols: Column<ChangeRow>[] = [
    { key: "at", header: "When", render: (r) => <span title={dateTime(r.at)} className="whitespace-nowrap text-ui-xs">{dateTime(r.at)}</span> },
    { key: "kind", header: "Seen by", render: (r) => <StatusChip status={r.kind} tone={r.kind === "audit_event" ? "info" : "violet"} label={r.kind === "audit_event" ? "audit event" : "snapshot diff"} /> },
    { key: "change", header: "Change", sortValue: (r) => r.change_type ?? r.change_kind ?? "", csvValue: (r) => r.change_type ?? r.change_kind ?? "",
      render: (r) => { const c = r.change_type ?? r.change_kind ?? "—"; return (
        <span className="flex flex-wrap items-center gap-1">
          <StatusChip status={c} tone={/ADD|GRANT|OWNER/.test(c) ? "warning" : /REMOV|REVOKE/.test(c) ? "success" : "neutral"} />
          {typeof r.status_code === "number" && r.status_code >= 400 && <span title={`The API call was refused (HTTP ${r.status_code}) — an attempt, not a change`}><StatusChip status="denied" tone="danger" label={`denied ${r.status_code}`} /></span>}
        </span>
      ); } },
    { key: "principal", header: "Principal", render: (r) => r.principal_key ? <PrincipalLink principalKey={r.principal_key} label={r.principal ?? undefined} /> : <span className="font-mono text-ui-xs">{r.principal ?? "—"}</span> },
    { key: "securable", header: "Securable", render: (r) => <span className="flex items-center gap-1.5"><SecurableLink type={r.securable_type} name={r.securable} /><SandboxBadge on={r.is_sandbox} /></span> },
    { key: "privilege", header: "Privilege(s)", render: (r) => <span className={`font-mono text-ui-xs ${r.is_sensitive ? "font-semibold text-db-lava" : ""}`}>{privs(r)}</span>, csvValue: privs },
    { key: "actor", header: "Actor", render: (r) => r.actor ? <span className="font-mono text-ui-xs">{r.actor}</span> : <span className="text-ui-2xs italic text-muted-foreground" title="Snapshot diffs get an actor only when an audit event correlates within ±2 h">not correlated</span>, csvValue: (r) => r.actor ?? "" },
    { key: "is_sensitive", header: "Sensitive", format: "bool", hidden: true },
    { key: "domain", header: "Domain", hidden: true },
  ];

  return (
    <div className="space-y-4">
      <Card testId="timeline-filters">
        <div className="flex flex-wrap items-center gap-2.5">
          <label className="flex items-center gap-1.5 text-ui-xs"><span className="font-semibold text-muted-foreground">Principal</span>
            <input type="search" name="principal" value={principal} onChange={(e) => setPrincipal(e.target.value)} placeholder="USER:a@b, group, SP id…" aria-label="Filter by principal" className="h-8 w-56 rounded-lg border border-border bg-card/60 px-2.5 text-ui-sm outline-none focus:border-ring" /></label>
          <label className="flex items-center gap-1.5 text-ui-xs"><span className="font-semibold text-muted-foreground">Securable</span>
            <input type="search" name="securable" value={securable} onChange={(e) => setSecurable(e.target.value)} placeholder="catalog.schema.table…" aria-label="Filter by securable" className="h-8 w-56 rounded-lg border border-border bg-card/60 px-2.5 font-mono text-ui-sm outline-none focus:border-ring" /></label>
          <SelectFilter label="Domain" name="domain" value={get("domain")} onChange={(v) => set("domain", v)} options={DOMAINS.map((d) => ({ value: d, label: d.replace(/_/g, " ") }))} />
          <label className="flex items-center gap-1.5 text-ui-xs"><span className="font-semibold text-muted-foreground">Since</span>
            <input type="date" name="since" value={get("since")} onChange={(e) => set("since", e.target.value)} aria-label="Since date" className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-xs outline-none focus:border-ring" /></label>
          <FilterChip active={get("sensitive") === "true"} onClick={() => set("sensitive", get("sensitive") === "true" ? "" : "true")} color="hsl(var(--db-lava))">sensitive only</FilterChip>
        </div>
      </Card>
      <Card title="Privilege changes per day" subtitle="Merged audit events and snapshot diffs" testId="changes-per-day">
        {perDay.length > 1 ? <BarChart data={perDay} x="date" xFormat={shortDate} height={160} legend
          series={[{ key: "sensitive", label: "sensitive", color: "hsl(var(--db-lava))", stack: "c" }, { key: "other", label: "other", color: "hsl(var(--info))", stack: "c" }]} />
          : <p className="text-ui-xs text-muted-foreground">{rows.length ? "All changes fall on one day." : "No changes in scope."}</p>}
      </Card>
      <Card title="Privilege-change timeline" icon={<ListTree size={15} />} testId="change-timeline">
        <Loadable res={res} what="Privilege-change timeline" endpoint="GET /api/security/history/changes">
          {() => <DataTable columns={cols} rows={rows} rowKey={(r, i) => r.event_id ?? r.change_id ?? `${r.at}-${i}`} exportName="privilege-changes" dense testId="changes-table"
            initialSort={{ key: "at", dir: "desc" }} empty={<EmptyState compact title="No privilege changes" message="Nothing matched these filters." />} />}
        </Loadable>
      </Card>
    </div>
  );
}

function SnapshotsAndDiff({ onMeta }: { onMeta: (m: SourceMeta) => void }) {
  const snaps = useApi<ListData<Snapshot>>("/security/history/snapshots");
  useEffect(() => { onMeta({ source: snaps.source, as_of: snaps.as_of, degraded_reason: snaps.degraded_reason }); }, [snaps.source, snaps.as_of, snaps.degraded_reason, onMeta]);
  const list = useMemo(() => [...itemsOf<Snapshot>(snaps.data)].sort((a, b) => b.snapshot_id.localeCompare(a.snapshot_id)), [snaps.data]);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [domain, setDomain] = useState("");
  useEffect(() => { if (list.length >= 2 && !from && !to) { setTo(list[0].snapshot_id); setFrom(list[1].snapshot_id); } }, [list, from, to]);
  const diff = useApi<DiffData>(from && to && from !== to ? withQuery("/security/history/diff", { from_snapshot: from, to_snapshot: to, domain }) : null);
  const diffRows = diff.data?.items ?? [];
  const diffCols: Column<Record<string, unknown>>[] = useMemo(() => {
    const keys = Array.from(new Set(diffRows.slice(0, 50).flatMap((r) => Object.keys(r)))).filter((k) => !["collected_at", "snapshot_id", "grant_key", "acl_key", "row_key", "principal_key"].includes(k));
    const order = ["change_type", "domain", "principal", "principal_name", "securable_type", "securable", "securable_full_name", "privilege", "permission_level", "inherited_from", "is_sensitive", "is_sandbox"];
    keys.sort((a, b) => (order.indexOf(a) === -1 ? 99 : order.indexOf(a)) - (order.indexOf(b) === -1 ? 99 : order.indexOf(b)));
    return keys.slice(0, 9).map((k) => ({
      key: k, header: k.replace(/_/g, " "),
      render: k === "change_type" ? (r: Record<string, unknown>) => <StatusChip status={String(r[k] ?? "")} tone={r[k] === "ADDED" ? "warning" : "success"} /> : undefined,
      format: k.startsWith("is_") ? ("bool" as const) : undefined,
      mono: ["securable", "securable_full_name", "privilege", "principal_key"].includes(k),
    }));
  }, [diffRows]);

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <Card title="Snapshots" icon={<HistoryIcon size={15} />} subtitle="One per collector run (history retained 90 days)" testId="snapshots">
        <Loadable res={snaps} what="Snapshots" endpoint="GET /api/security/history/snapshots">
          {() => list.length ? (
            <ol className="relative max-h-[34rem] space-y-2 overflow-y-auto pl-5">
              <span className="absolute bottom-1 left-[5px] top-1 w-px bg-border" aria-hidden="true" />
              {list.map((s, i) => {
                const counts = parseJson<Record<string, number>>(s.counts, {});
                const on = s.snapshot_id === from || s.snapshot_id === to;
                return (
                  <motion.li key={s.snapshot_id} initial={{ opacity: 0, y: 6 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.3, ease: "easeOut", delay: Math.min(i, 12) * 0.03 }}
                    className={`relative rounded-lg border px-2.5 py-1.5 text-ui-xs ${on ? "border-primary/50 bg-primary/8" : "border-border"}`} data-testid="snapshot-item">
                    <span className={`absolute -left-5 top-2.5 h-[11px] w-[11px] rounded-full ring-2 ring-background ${s.status === "ok" ? "bg-success" : "bg-warning"}`} aria-hidden="true" />
                    <div className="flex items-center justify-between gap-2"><span className="font-mono font-semibold">{s.snapshot_id}</span><StatusChip status={s.status} /></div>
                    <div className="text-muted-foreground">{dateTime(s.collected_at)} · {ago(s.collected_at)}{s.duration_s ? ` · ${Math.round(s.duration_s)} s` : ""}</div>
                    {Object.keys(counts).length > 0 && <div className="mt-0.5 flex flex-wrap gap-x-2 font-mono text-ui-2xs text-muted-foreground">{Object.entries(counts).map(([k, v]) => <span key={k}>{k} {Number(v).toLocaleString()}</span>)}</div>}
                    <div className="mt-1 flex gap-1.5">
                      <button type="button" className={`rounded border px-1.5 text-ui-2xs ${s.snapshot_id === from ? "border-primary text-primary" : "border-border hover:bg-accent"}`} onClick={() => setFrom(s.snapshot_id)}>from</button>
                      <button type="button" className={`rounded border px-1.5 text-ui-2xs ${s.snapshot_id === to ? "border-primary text-primary" : "border-border hover:bg-accent"}`} onClick={() => setTo(s.snapshot_id)}>to</button>
                    </div>
                  </motion.li>
                );
              })}
            </ol>
          ) : <EmptyState compact title="No snapshots yet" message="The collect job writes one per run." />}
        </Loadable>
      </Card>
      <div className="space-y-4 xl:col-span-2">
        <Card title="Diff between two snapshots" icon={<GitCompare size={15} />} subtitle="Computed on the warehouse over the hist_* tables (≤ 500 rows shown)" testId="diff-card">
          <div className="mb-3 flex flex-wrap items-center gap-2.5">
            <SelectFilter label="From" name="from" value={from} onChange={setFrom} allLabel={null} options={list.map((s) => ({ value: s.snapshot_id, label: s.snapshot_id }))} />
            <SelectFilter label="To" name="to" value={to} onChange={setTo} allLabel={null} options={list.map((s) => ({ value: s.snapshot_id, label: s.snapshot_id }))} />
            <SelectFilter label="Domain" name="diff-domain" value={domain} onChange={setDomain} allLabel="default (UC)" options={DIFF_DOMAINS} />
          </div>
          {!from || !to ? <p className="text-ui-xs text-muted-foreground">Needs two snapshots.</p> : from === to ? <p className="text-ui-xs text-muted-foreground">Pick two different snapshots.</p> : (
            <Loadable res={diff} what="Snapshot diff" endpoint="GET /api/security/history/diff">
              {(dd) => (
                <div className="space-y-3">
                  <div className="grid grid-cols-2 gap-3">
                    <KpiTile label="Added" value={dd.added} tone={dd.added ? "warning" : "default"} testId="diff-added" />
                    <KpiTile label="Removed" value={dd.removed} tone={dd.removed ? "success" : "default"} testId="diff-removed" />
                  </div>
                  <DataTable columns={diffCols} rows={diffRows} rowKey={(r, i) => String(r.change_id ?? r.grant_key ?? r.acl_key ?? i)} exportName={`diff-${from}-${to}`} dense testId="diff-table"
                    empty={<EmptyState compact title="No differences" message="The two snapshots are identical for this domain." />} />
                </div>
              )}
            </Loadable>
          )}
        </Card>
      </div>
    </div>
  );
}

export default function History() {
  const [sp, setSp] = useSearchParams();
  const tab = sp.get("tab") === "snapshots" ? "snapshots" : "timeline";
  const [meta, setMeta] = useState<SourceMeta | null>(null);
  const onMeta = useCallback((m: SourceMeta) => setMeta(m), []);
  return (
    <div data-testid="history-page">
      <PageHeader title="History & Diffs" icon={<HistoryIcon size={18} />} eyebrow="Security & Governance" meta={meta}
        subtitle="What changed, when and by whom: the merged privilege-change timeline (audit events + snapshot diffs), collector snapshots and a diff between any two of them." />
      <Tabs label="History view" value={tab} onChange={(t) => { const n = new URLSearchParams(sp); if (t === "snapshots") n.set("tab", t); else n.delete("tab"); setSp(n); }} testId="history-tabs"
        tabs={[{ id: "timeline", label: "Change timeline", icon: <ListTree size={14} /> }, { id: "snapshots", label: "Snapshots & diff", icon: <GitCompare size={14} /> }]}>
        {tab === "timeline" ? <ChangeTimeline onMeta={onMeta} /> : <SnapshotsAndDiff onMeta={onMeta} />}
      </Tabs>
    </div>
  );
}
