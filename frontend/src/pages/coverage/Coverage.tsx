// Integrations & coverage — what telemetry is live, partial or not available (GET /api/coverage), grouped by domain,
// with "what you can trust today" up top and explicit cards for the known gaps on this account. The gap cards are
// shown even when the endpoint is down: they are documented facts about this deployment, and their status chip says
// "not reported" until the collector reports the row.
import { motion } from "framer-motion";
import { CheckCircle2, CircleAlert, CircleSlash, ExternalLink, PlugZap } from "lucide-react";
import { ReactNode, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Card, Column, DataTable, EmptyState, ErrorState, FilterChip, KpiTile, PageHeader, SkeletonCard, SkeletonTiles, StatusChip, Tooltip } from "../../components";
import { useApi } from "../../hooks/useApi";
import { ago, compact, dateTime } from "../../lib/format";

export type CoverageStatus = "live" | "partial" | "not_available";
export interface CoverageRow {
  source_key: string;
  domain: string;
  label: string;
  status: CoverageStatus | string;
  detail: string | null;
  row_count: number | null;
  last_collected_at: string | null;
  integration_required: string | null;
  docs_url: string | null;
}
interface CoveragePayload { items?: CoverageRow[]; summary?: Partial<Record<CoverageStatus, number>> }

const STATUSES: CoverageStatus[] = ["live", "partial", "not_available"];
const STATUS_LABEL: Record<CoverageStatus, string> = { live: "Live", partial: "Partial", not_available: "Not available" };
const STATUS_TONE = { live: "success", partial: "warning", not_available: "neutral" } as const;
const DOMAIN_LABEL: Record<string, string> = { security: "Security & identity", cost: "Cost", ops: "Operations" };
const DOMAIN_ORDER = ["security", "cost", "ops"];

const normStatus = (s: string | null | undefined): CoverageStatus => (s === "live" || s === "partial" ? s : "not_available");

/** Known gaps on this account (CLAUDE.md honesty rules) — what is missing, what it means for the app, what closes it. */
export const KNOWN_GAPS: { id: string; title: string; keys: string[]; impact: string; integration: string; to?: { href: string; label: string } }[] = [
  { id: "cloud_infra", title: "Cloud infrastructure cost", keys: ["cloud_infra_cost"],
    impact: "Cost pages show Databricks spend only (billed and list). VM, storage and network cost is not included — and is never estimated as if it were billed.",
    integration: "AWS CUR / Azure Cost Management export" },
  { id: "account", title: "Account admins + account groups", keys: ["account_admins", "group_membership_account"],
    impact: "Account-admin status shows “unknown”, never “no”. Account groups not assigned to this workspace cannot be expanded into members.",
    integration: "Account-level service principal (account console APIs)" },
  { id: "idp", title: "IdP sign-in and MFA logs", keys: ["idp_federation"],
    impact: "No sign-in, MFA or risky-login signals. Dormancy is measured from Databricks activity only.",
    integration: "Okta System Log / Entra ID sign-in logs" },
  { id: "cloud_iam", title: "Cloud IAM", keys: ["cloud_iam"],
    impact: "The AWS IAM roles behind instance profiles and storage credentials are not inspected, so cloud-side privilege is out of scope.",
    integration: "AWS IAM Access Analyzer export" },
  { id: "itsm", title: "ITSM effort", keys: ["itsm"],
    impact: "Labour estimates cover admin actions seen in the audit log only; ticket handling time is not included.",
    integration: "ServiceNow / Jira integration" },
  { id: "notifications", title: "Notifications", keys: ["notifications"],
    impact: "Alerts are in-app only until an email relay or Slack webhook is configured.",
    integration: "Slack webhook or SMTP relay secret", to: { href: "/admin?tab=channels", label: "Configure in Admin → Notification channels" } },
];

const STATUS_ICON: Record<CoverageStatus, ReactNode> = {
  live: <CheckCircle2 size={14} className="text-success" />,
  partial: <CircleAlert size={14} className="text-warning" />,
  not_available: <CircleSlash size={14} className="text-muted-foreground" />,
};

function DomainBar({ counts }: { counts: Record<CoverageStatus, number> }) {
  const total = STATUSES.reduce((n, s) => n + counts[s], 0) || 1;
  const color = { live: "bg-success", partial: "bg-warning", not_available: "bg-muted-foreground/40" };
  return (
    <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted" role="img"
      aria-label={STATUSES.map((s) => `${counts[s]} ${STATUS_LABEL[s].toLowerCase()}`).join(", ")}>
      {STATUSES.map((s) => counts[s] > 0 && (
        <motion.span key={s} className={color[s]} initial={{ width: 0 }} animate={{ width: `${(counts[s] / total) * 100}%` }} transition={{ duration: 0.6, ease: "easeOut" }} />
      ))}
    </div>
  );
}

export default function Coverage() {
  const res = useApi<CoveragePayload>("/coverage");
  const [filter, setFilter] = useState<CoverageStatus | null>(null);
  const items: CoverageRow[] = useMemo(() => (Array.isArray(res.data?.items) ? res.data!.items : []).filter((r) => r && r.source_key), [res.data]);
  const counts = useMemo(() => {
    const c: Record<CoverageStatus, number> = { live: 0, partial: 0, not_available: 0 };
    for (const r of items) c[normStatus(r.status)] += 1;
    if (!items.length && res.data?.summary) for (const s of STATUSES) c[s] = Number(res.data.summary[s] ?? 0);
    return c;
  }, [items, res.data]);
  const byKey = useMemo(() => new Map(items.map((r) => [r.source_key, r])), [items]);
  const domains = useMemo(() => {
    const ds = [...new Set(items.map((r) => r.domain || "other"))];
    ds.sort((a, b) => (DOMAIN_ORDER.indexOf(a) < 0 ? 99 : DOMAIN_ORDER.indexOf(a)) - (DOMAIN_ORDER.indexOf(b) < 0 ? 99 : DOMAIN_ORDER.indexOf(b)) || a.localeCompare(b));
    return ds.map((d) => {
      const rows = items.filter((r) => (r.domain || "other") === d);
      const c: Record<CoverageStatus, number> = { live: 0, partial: 0, not_available: 0 };
      for (const r of rows) c[normStatus(r.status)] += 1;
      return { domain: d, rows, counts: c, shown: filter ? rows.filter((r) => normStatus(r.status) === filter) : rows };
    });
  }, [items, filter]);
  const total = counts.live + counts.partial + counts.not_available;

  const columns: Column<CoverageRow>[] = [
    { key: "label", header: "Source", sortable: true, required: true, render: (r) => (
      <span className="block min-w-[12rem]"><span className="font-semibold">{r.label}</span><span className="block font-mono text-ui-2xs text-muted-foreground">{r.source_key}</span></span>
    ) },
    { key: "status", header: "Status", sortable: true, sortValue: (r) => STATUSES.indexOf(normStatus(r.status)), render: (r) => (
      <StatusChip status={normStatus(r.status)} tone={STATUS_TONE[normStatus(r.status)]} label={STATUS_LABEL[normStatus(r.status)]} />
    ) },
    { key: "detail", header: "Detail", render: (r) => <span className="block max-w-md text-ui-xs leading-snug text-muted-foreground">{r.detail || "—"}</span> },
    { key: "row_count", header: "Rows", align: "right", sortable: true, render: (r) => <span className="num">{compact(r.row_count)}</span> },
    { key: "last_collected_at", header: "Last collected", sortable: true, render: (r) => r.last_collected_at
      ? <span title={dateTime(r.last_collected_at)} className="whitespace-nowrap">{ago(r.last_collected_at)}</span> : <span className="text-muted-foreground">never</span> },
    { key: "integration_required", header: "Integration required", render: (r) => r.integration_required ? (
      <span className="block max-w-xs text-ui-xs">
        {r.integration_required}
        {r.docs_url && <a href={r.docs_url} target="_blank" rel="noreferrer" className="ml-1.5 inline-flex items-center gap-0.5 text-info hover:underline">docs <ExternalLink size={10} /></a>}
      </span>
    ) : r.docs_url ? <a href={r.docs_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-0.5 text-ui-xs text-info hover:underline">docs <ExternalLink size={10} /></a>
      : <span className="text-muted-foreground">—</span> },
  ];

  const meta = { source: res.source, as_of: res.as_of, degraded_reason: res.degraded_reason };
  const loading = res.loading && res.data === null;
  const live = items.filter((r) => normStatus(r.status) === "live");
  const partial = items.filter((r) => normStatus(r.status) === "partial");

  return (
    <div className="space-y-5" data-testid="coverage-page">
      <PageHeader title="Integrations & Coverage" icon={<PlugZap size={18} />} meta={meta}
        subtitle="What telemetry is live, partial or not available — and which integration would close each gap. Pages say “not available” instead of guessing." />

      {loading ? (
        <><SkeletonTiles count={3} /><SkeletonCard lines={6} /></>
      ) : res.error && res.data === null ? (
        <Card>
          <ErrorState title="Coverage could not load" onRetry={res.refresh}
            error={res.error.status === 404 ? "The coverage endpoint (GET /api/coverage) is not deployed yet. The known gaps below are documented for this deployment." : res.error} />
        </Card>
      ) : (
        <>
          <section aria-labelledby="trust-title" className="space-y-3" data-testid="coverage-summary">
            <h2 id="trust-title" className="text-ui-lg font-extrabold tracking-tight">What you can trust today</h2>
            <div className="grid gap-3 sm:grid-cols-3">
              <KpiTile label="Live" value={counts.live} tone="success" icon={<CheckCircle2 size={14} />} hint="collected and current" testId="coverage-live" />
              <KpiTile label="Partial" value={counts.partial} tone="warning" icon={<CircleAlert size={14} />} hint="usable — read the caveat" testId="coverage-partial" />
              <KpiTile label="Not available" value={counts.not_available} icon={<CircleSlash size={14} />} hint="integration required" testId="coverage-na" />
            </div>
            {total > 0 && (
              <Card bodyClassName="space-y-3">
                <p className="text-ui-sm leading-relaxed" data-testid="coverage-sentence">
                  <b>{counts.live} of {total}</b> telemetry sources are live{counts.partial ? <>, <b>{counts.partial}</b> are partial (usable with the caveat shown)</> : null}
                  {counts.not_available ? <> and <b>{counts.not_available}</b> need an integration before the app can use them</> : null}.
                </p>
                {domains.length > 0 && (
                  <div className="grid gap-3 md:grid-cols-3">
                    {domains.map((d) => (
                      <div key={d.domain} className="space-y-1.5" data-testid={`coverage-bar-${d.domain}`}>
                        <div className="flex items-center justify-between text-ui-xs font-semibold">
                          <span>{DOMAIN_LABEL[d.domain] ?? d.domain}</span>
                          <span className="num text-muted-foreground">{d.counts.live}/{d.rows.length} live</span>
                        </div>
                        <DomainBar counts={d.counts} />
                      </div>
                    ))}
                  </div>
                )}
                {(live.length > 0 || partial.length > 0) && (
                  <div className="grid gap-3 md:grid-cols-2 text-ui-xs">
                    {live.length > 0 && (
                      <div><div className="mb-1 font-semibold text-success">Trust as-is</div>
                        <p className="leading-relaxed text-muted-foreground">{live.map((r) => r.label).join(" · ")}</p></div>
                    )}
                    {partial.length > 0 && (
                      <div><div className="mb-1 font-semibold text-warning">Use with the caveat</div>
                        <ul className="space-y-0.5 text-muted-foreground">{partial.map((r) => <li key={r.source_key}><span className="text-foreground">{r.label}</span>{r.detail ? ` — ${r.detail}` : ""}</li>)}</ul></div>
                    )}
                  </div>
                )}
              </Card>
            )}
          </section>

          <section aria-labelledby="sources-title" className="space-y-3">
            <div className="flex flex-wrap items-end justify-between gap-2">
              <h2 id="sources-title" className="text-ui-lg font-extrabold tracking-tight">Every source, by domain</h2>
              <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter by status">
                <FilterChip active={filter === null} onClick={() => setFilter(null)} count={total}>All</FilterChip>
                {STATUSES.map((s) => (
                  <FilterChip key={s} active={filter === s} onClick={() => setFilter(filter === s ? null : s)} count={counts[s]}>{STATUS_LABEL[s]}</FilterChip>
                ))}
              </div>
            </div>
            {domains.length === 0 ? (
              <Card><EmptyState title="No coverage rows yet" message="The collector writes one coverage row per telemetry source on its first run." /></Card>
            ) : domains.map((d, i) => (
              <Card key={d.domain} delay={i} testId={`coverage-domain-${d.domain}`} title={DOMAIN_LABEL[d.domain] ?? d.domain}
                subtitle={`${d.rows.length} sources · ${d.counts.live} live · ${d.counts.partial} partial · ${d.counts.not_available} not available`}>
                <DataTable columns={columns} rows={d.shown} rowKey={(r) => r.source_key} pageSize={0} maxHeight="none" dense
                  exportName={`coverage-${d.domain}`} filterable={false} columnChooser={false}
                  empty={<EmptyState compact title="Nothing with this status" message="Clear the status filter to see every source in this domain." />} />
              </Card>
            ))}
          </section>
        </>
      )}

      <section aria-labelledby="gaps-title" className="space-y-3" data-testid="known-gaps">
        <div>
          <h2 id="gaps-title" className="text-ui-lg font-extrabold tracking-tight">Known gaps on this account</h2>
          <p className="text-ui-sm text-muted-foreground">Where the app says “not available — integration required”, and what would close it.</p>
        </div>
        <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {KNOWN_GAPS.map((g, i) => {
            const rows = g.keys.map((k) => byKey.get(k)).filter((r): r is CoverageRow => !!r);
            const worst = rows.length ? rows.map((r) => normStatus(r.status)).sort((a, b) => STATUSES.indexOf(b) - STATUSES.indexOf(a))[0] : null;
            const integration = rows.find((r) => r.integration_required)?.integration_required ?? g.integration;
            const docs = rows.find((r) => r.docs_url)?.docs_url;
            return (
              <Card key={g.id} delay={i} testId={`gap-${g.id}`} className="h-full" bodyClassName="flex h-full flex-col gap-2">
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2 text-ui-md font-bold">{worst ? STATUS_ICON[worst] : <CircleSlash size={14} className="text-muted-foreground" />}{g.title}</div>
                  {worst ? <StatusChip status={worst} tone={STATUS_TONE[worst]} label={STATUS_LABEL[worst]} />
                    : <Tooltip content="The collector has not reported a coverage row for this source yet." width={240}><StatusChip status="not_reported" tone="neutral" label="not reported" /></Tooltip>}
                </div>
                <p className="text-ui-xs leading-relaxed text-muted-foreground">{g.impact}</p>
                {rows.map((r) => r.detail && <p key={r.source_key} className="text-ui-2xs text-muted-foreground"><span className="font-mono">{r.source_key}</span>: {r.detail}</p>)}
                <div className="mt-auto rounded-md border border-dashed border-border px-2.5 py-1.5 text-ui-xs">
                  <span className="font-semibold">Integration required:</span> {integration}
                  {docs && <a href={docs} target="_blank" rel="noreferrer" className="ml-1.5 inline-flex items-center gap-0.5 text-info hover:underline">docs <ExternalLink size={10} /></a>}
                </div>
                {g.to && <Link to={g.to.href} className="text-ui-xs font-semibold text-primary hover:underline">{g.to.label}</Link>}
              </Card>
            );
          })}
        </div>
      </section>
    </div>
  );
}
