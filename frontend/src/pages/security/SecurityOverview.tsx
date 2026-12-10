import { motion } from "framer-motion";
import { BellRing, Crown, EyeOff, GitMerge, KeyRound, RefreshCw, ShieldAlert, ShieldCheck, Split, UserX, Users } from "lucide-react";
import { ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { BarChart, Button, Card, ErrorState, KpiTile, PageHeader, PermissionPath, SeverityBadge, SkeletonCard, SkeletonTiles, StatusChip, Tooltip, TrendChart } from "../../components";
import { RemediateButton } from "../../components/remediation";
import { useApi } from "../../hooks/useApi";
import { dateTime, parseJson, shortDate } from "../../lib/format";
import type { Severity } from "../../lib/types";
import { findingRoute, Freshness, isUnavailable, NotYet, PrincipalLink, SandboxBadge, SecurableLink, SEV_COLOR, SEVERITIES } from "./shared";
import type { CoverageRow, Finding, SecurityOverview as Overview } from "./types";

const ENDPOINT = "/api/security/overview";

function tone(score: number): string {
  return score >= 80 ? "hsl(var(--success))" : score >= 60 ? "hsl(var(--warning))" : "hsl(var(--destructive))";
}

/** Animated posture ring (0–100) with the letter grade. */
export function PostureRing({ score, grade, size = 148 }: { score: number | null; grade: string | null; size?: number }) {
  const r = 54;
  const c = 2 * Math.PI * r;
  const s = typeof score === "number" && Number.isFinite(score) ? Math.max(0, Math.min(100, score)) : null;
  const color = s === null ? "hsl(var(--muted-foreground))" : tone(s);
  return (
    <div className="relative grid place-items-center" style={{ width: size, height: size }} data-testid="posture-ring" data-score={s ?? ""}>
      <svg viewBox="0 0 128 128" width={size} height={size} role="img" aria-label={s === null ? "Posture score unknown" : `Posture score ${s} of 100, grade ${grade ?? "—"}`}>
        <circle cx="64" cy="64" r={r} fill="none" stroke="hsl(var(--muted))" strokeWidth="11" />
        <motion.circle cx="64" cy="64" r={r} fill="none" stroke={color} strokeWidth="11" strokeLinecap="round" transform="rotate(-90 64 64)"
          strokeDasharray={c} initial={{ strokeDashoffset: c }} animate={{ strokeDashoffset: s === null ? c : c * (1 - s / 100) }}
          transition={{ duration: 1.1, ease: "easeOut" }} style={{ filter: `drop-shadow(0 0 6px ${color})` }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center">
        <div>
          <div className="num text-[2.1rem] font-semibold leading-none" style={{ color }} data-testid="posture-score">{s ?? "—"}</div>
          <div className="mt-1 text-ui-2xs font-bold uppercase tracking-[0.18em] text-muted-foreground">grade <span className="text-foreground" data-testid="posture-grade">{grade ?? "—"}</span></div>
        </div>
      </div>
    </div>
  );
}

function SevRow({ sev, n, to }: { sev: Severity; n: number | undefined; to: string }) {
  return (
    <Link to={to} className="flex items-center justify-between rounded-lg px-2 py-1.5 hover:bg-accent focus-visible:bg-accent" data-testid={`sev-row-${sev}`}>
      <SeverityBadge severity={sev} />
      <span className={`num text-ui-lg font-semibold ${sev === "critical" && n ? "text-sev-critical" : ""}`}>{typeof n === "number" ? n.toLocaleString() : "—"}</span>
    </Link>
  );
}

function AdminLine({ label, value, note, to }: { label: string; value: number | null | undefined; note?: ReactNode; to?: string }) {
  const body = (
    <>
      <span className="text-ui-sm">{label}</span>
      {value === null || value === undefined ? (
        <Tooltip width={300} content={note ?? "Not reported by the collector."}>
          <span tabIndex={0} className="text-ui-sm italic text-muted-foreground" data-testid={`admins-${label.toLowerCase().replace(/\W+/g, "-")}`}>unknown</span>
        </Tooltip>
      ) : <span className="num text-ui-lg font-semibold" data-testid={`admins-${label.toLowerCase().replace(/\W+/g, "-")}`}>{value.toLocaleString()}</span>}
    </>
  );
  return to ? <Link to={to} className="flex items-center justify-between rounded-lg px-2 py-1.5 hover:bg-accent">{body}</Link>
    : <div className="flex items-center justify-between px-2 py-1.5">{body}</div>;
}

function remediationParams(f: Finding): Record<string, unknown> | null {
  const p = parseJson<Record<string, unknown> | null>(f.remediation_params, null);
  return p && typeof p === "object" ? p : null;
}

export function FindingActions({ f, onChanged }: { f: Finding; onChanged?: () => void }) {
  const params = remediationParams(f);
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {f.remediation_action && params ? (
        <RemediateButton origin_type="finding" origin_id={f.finding_id} action_type={f.remediation_action} params={params}
          variant={f.severity === "critical" ? "cta" : "secondary"} mode={f.is_sandbox ? "live" : "dry_run"} onChanged={onChanged} />
      ) : (
        <RemediateButton origin_type="finding" origin_id={f.finding_id} action_type="submit_for_review"
          params={{ subject_type: "finding", subject: f.finding_id }} label="Submit for review" onChanged={onChanged} />
      )}
    </div>
  );
}

function CoverageStrip({ rows }: { rows: CoverageRow[] }) {
  if (!rows.length) return <p className="text-ui-xs text-muted-foreground">No coverage rows returned for the security domain.</p>;
  return (
    <ul className="grid gap-1.5" data-testid="coverage-strip">
      {rows.map((r) => (
        <li key={r.source_key} className="flex items-center justify-between gap-2 rounded-lg border border-border/70 px-2.5 py-1.5" data-testid="coverage-row">
          <Tooltip width={320} content={<span className="block space-y-1"><span className="block font-semibold">{r.label}</span>{r.detail && <span className="block text-muted-foreground">{r.detail}</span>}
            {r.integration_required && <span className="block text-warning">Integration required: {r.integration_required}</span>}
            {r.last_collected_at && <span className="block font-mono">collected {dateTime(r.last_collected_at)}</span>}</span>} className="min-w-0 flex-1">
            <span tabIndex={0} className="block min-w-0 truncate text-ui-xs">{r.label}</span>
          </Tooltip>
          <StatusChip className="shrink-0" status={r.status} tone={r.status === "live" ? "success" : r.status === "partial" ? "warning" : "neutral"} label={r.status === "not_available" ? "not available" : r.status} />
        </li>
      ))}
    </ul>
  );
}

export default function SecurityOverview() {
  const res = useApi<Overview>("/security/overview");
  const navigate = useNavigate();
  const o = res.data;
  const accountCov = (o?.coverage ?? []).find((c) => c.source_key === "account_admins");
  const accountNote = <>Account admins need the account-level API{accountCov?.integration_required ? <> — integration required: {accountCov.integration_required}</> : " (integration required: account-level service principal)"}. Unknown is not zero.</>;

  return (
    <div data-testid="security-overview">
      <PageHeader title="Security Overview" icon={<ShieldCheck size={18} />} eyebrow="Security & Governance" meta={res}
        subtitle="Posture across identities, privileges, findings and alerts — real telemetry of the monitored workspaces. Every number links to the list behind it."
        actions={<>
          {o && <Freshness label="snapshot" at={o.last_snapshot?.collected_at} testId="fresh-snapshot" />}
          {o && <Freshness label="last event" at={o.last_event_at} testId="fresh-event" />}
          <Button size="sm" icon={<RefreshCw size={13} />} onClick={res.refresh} aria-label="Refresh">Refresh</Button>
        </>} />

      {res.loading && !o ? (
        <div className="space-y-4"><div className="grid gap-4 lg:grid-cols-4">{[0, 1, 2, 3].map((i) => <SkeletonCard key={i} lines={4} />)}</div><SkeletonTiles count={6} /></div>
      ) : res.error && !o ? (
        isUnavailable(res.error) ? <NotYet what="Security overview" endpoint={ENDPOINT} compact={false} /> : <ErrorState error={res.error} onRetry={res.refresh} title="The security overview could not load" />
      ) : o ? (
        <div className="space-y-4">
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
            <Card title="Security posture" icon={<ShieldCheck size={15} />} testId="posture-card"
              subtitle={<>0–100, higher is better{o.posture_method ? <> · <Tooltip width={360} content={<span className="block font-mono text-ui-2xs leading-relaxed" data-testid="posture-method">{o.posture_method}</span>}><span tabIndex={0} className="cursor-help underline decoration-dotted underline-offset-2">method</span></Tooltip></> : null}</>}>
              <div className="flex items-center gap-4">
                <PostureRing score={o.posture_score} grade={o.posture_grade} />
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="text-ui-2xs font-bold uppercase tracking-wide text-muted-foreground">Open findings</div>
                  {SEVERITIES.map((s) => (
                    <Link key={s} to={`/security/findings?severity=${s}`} className="flex items-center justify-between rounded px-1 py-0.5 text-ui-xs hover:bg-accent">
                      <span className="flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: SEV_COLOR[s] }} />{s}</span>
                      <span className="num font-semibold">{o.findings?.[s] ?? 0}</span>
                    </Link>
                  ))}
                </div>
              </div>
            </Card>
            <Card title="Open alerts" icon={<BellRing size={15} />} subtitle="Near-real-time: fast-lane poller + audit events" delay={1} testId="alerts-card"
              actions={<Link to="/security/alerts" className="text-ui-xs font-semibold text-primary hover:underline">Inbox →</Link>}>
              <div className="space-y-0.5">{SEVERITIES.map((s) => <SevRow key={s} sev={s} n={o.open_alerts?.[s]} to={`/security/alerts?severity=${s}`} />)}</div>
            </Card>
            <Card title="Administrators" icon={<Crown size={15} />} subtitle="Standing admin rights by scope" delay={2} testId="admins-card">
              <div className="space-y-0.5">
                <AdminLine label="Workspace admins" value={o.admins?.workspace} to="/security/privileged?kind=WORKSPACE_ADMIN" />
                <AdminLine label="Metastore admins" value={o.admins?.metastore} to="/security/privileged?kind=METASTORE_ADMIN" />
                <AdminLine label="Account admins" value={o.admins?.account} note={accountNote} />
                <AdminLine label="Service principals as admin" value={o.admins?.service_principal_admins} to="/security/findings?rule_id=SEC-ADM-003" />
              </div>
              {(o.admins?.account === null || o.admins?.account === undefined) && (
                <p className="mt-2 rounded-lg border border-dashed border-border px-2 py-1.5 text-ui-2xs text-muted-foreground" data-testid="account-admins-note">{accountNote}</p>
              )}
            </Card>
            <Card title="Workflow" icon={<GitMerge size={15} />} subtitle="What needs a decision now" delay={3} testId="workflow-card">
              <div className="space-y-2">
                <Link to="/remediation?tab=awaiting" className="flex items-center justify-between rounded-lg border border-border px-3 py-2 hover:bg-accent" data-testid="pending-approvals">
                  <span className="text-ui-sm">Pending approvals</span><span className="num text-ui-xl font-semibold">{o.pending_approvals ?? "—"}</span>
                </Link>
                <div className="rounded-lg border border-border px-3 py-2 text-ui-xs">
                  <div className="text-muted-foreground">Last snapshot</div>
                  <div className="font-mono">{o.last_snapshot?.snapshot_id ?? "—"}</div>
                  <div className="text-muted-foreground">{o.last_snapshot?.collected_at ? dateTime(o.last_snapshot.collected_at) : "no snapshot yet"}</div>
                </div>
                <Link to="/security/history" className="block text-ui-xs font-semibold text-primary hover:underline">Snapshots, diffs & change timeline →</Link>
              </div>
            </Card>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 2xl:grid-cols-6" data-testid="risk-tiles">
            <KpiTile label="Privileged identities" value={o.privileged_identities} icon={<KeyRound size={14} />} to="/security/privileged" testId="tile-privileged" definition="Identities holding an admin role, ownership, MANAGE/ALL PRIVILEGES or a sensitive entitlement (direct or via group)." />
            <KpiTile label="Dormant privileged" value={o.dormant_privileged} icon={<EyeOff size={14} />} to="/security/privileged?dormant=1" tone={o.dormant_privileged ? "warning" : "default"} testId="tile-dormant" definition={`Privileged identities with no activity for ${o.dormant_threshold_days ?? 30}+ days (dormant-days policy).`} />
            <KpiTile label="Orphaned identities" value={o.orphaned_identities} icon={<UserX size={14} />} to="/security/findings?category=ORPHANED_IDENTITY" testId="tile-orphaned" definition="Grants held by deactivated users, unresolvable grantees, inactive SPs or empty groups." />
            <KpiTile label="Broad grants" value={o.broad_grants} icon={<Users size={14} />} to="/security/findings?category=EXCESSIVE_ACCESS" tone={o.broad_grants ? "warning" : "default"} testId="tile-broad" definition="Sensitive privileges granted to `account users`, `users` or groups with more than 500 members." />
            <KpiTile label="Sensitive exposure" value={o.sensitive_exposures} icon={<ShieldAlert size={14} />} to="/security/findings?category=SENSITIVE_EXPOSURE" tone={o.sensitive_exposures ? "danger" : "default"} testId="tile-sensitive" definition="PII-classified tables readable by a broad grantee." />
            <KpiTile label="SoD violations" value={o.sod_violations} icon={<Split size={14} />} to="/security/findings?tab=sod" tone={o.sod_violations ? "warning" : "default"} testId="tile-sod" definition="Principals holding two capabilities that a separation-of-duties rule forbids together." />
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <Card title="Findings by category × severity" subtitle="Click a bar to open that category" testId="by-category">
              {o.findings_by_category?.length ? (
                <BarChart data={o.findings_by_category} x="category" layout="vertical" categoryWidth={170} height={Math.max(180, o.findings_by_category.length * 34)}
                  series={SEVERITIES.map((s) => ({ key: s, label: s, color: SEV_COLOR[s], stack: "sev" }))} legend
                  xFormat={(v) => v.replace(/_/g, " ").toLowerCase()} onBarClick={(row) => navigate(`/security/findings?category=${encodeURIComponent(row.category)}`)} />
              ) : <p className="text-ui-xs text-muted-foreground">No open findings by category.</p>}
            </Card>
            <Card title="Trends over snapshots" subtitle="Open findings by severity and privileged identities per collector snapshot" testId="trends">
              {(() => {
                const t = o.findings_trend ?? [];
                const bySev = t.some((r) => SEVERITIES.some((s) => typeof r[s] === "number"));
                const byTotal = !bySev && t.some((r) => typeof r.total === "number");
                if (t.length < 2 || (!bySev && !byTotal)) return <p className="py-4 text-ui-xs text-muted-foreground">Needs at least two snapshots with finding counts for a trend.</p>;
                return (
                  <>
                    <TrendChart data={t} x="collected_at" height={150} legend xFormat={shortDate}
                      series={bySev ? SEVERITIES.map((s) => ({ key: s, label: s, color: SEV_COLOR[s] })) : [{ key: "total", label: "findings (all severities)", color: "hsl(var(--primary))" }]} />
                    {byTotal && <p className="text-ui-2xs text-muted-foreground" data-testid="trend-total-note">Snapshots record the total only — no per-severity split.</p>}
                  </>
                );
              })()}
              {(() => {
                const t = o.privileged_trend ?? [];
                const has = t.some((r) => typeof r.privileged === "number" || typeof r.workspace_admins === "number");
                if (t.length < 2 || !has) return <p className="py-2 text-ui-xs text-muted-foreground" data-testid="priv-trend-empty">Privileged-identity counts are not recorded in the snapshots yet — no trend to show.</p>;
                return <TrendChart data={t} x="collected_at" height={130} legend xFormat={shortDate}
                  series={[{ key: "privileged", label: "privileged identities", color: "hsl(var(--violet))" }, { key: "workspace_admins", label: "workspace admins", color: "hsl(var(--db-lava))" }]} />;
              })()}
            </Card>
          </div>

          <div className="grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2" title="Top findings" icon={<ShieldAlert size={15} />} subtitle="Highest-risk open findings — remediate (plan preview → approval) or send for review"
              actions={<Link to="/security/findings" className="text-ui-xs font-semibold text-primary hover:underline">All findings →</Link>} testId="top-findings">
              {o.top_findings?.length ? (
                <ol className="divide-y divide-border/60">
                  {o.top_findings.slice(0, 5).map((f, i) => (
                    <motion.li key={f.finding_id} initial={{ opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.35, ease: "easeOut", delay: i * 0.05 }}
                      className="flex flex-wrap items-start justify-between gap-3 py-2.5" data-testid="top-finding">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <SeverityBadge severity={f.severity} />
                          <Link to={findingRoute(f.finding_id)} className="text-ui-sm font-semibold hover:text-primary hover:underline">{f.title}</Link>
                          <SandboxBadge on={f.is_sandbox} />
                        </div>
                        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-ui-xs text-muted-foreground">
                          <span className="font-mono">{f.rule_id}</span>
                          {f.principal_key && <PrincipalLink principalKey={f.principal_key} label={f.principal_name ?? undefined} />}
                          {f.securable && <SecurableLink type={f.securable_type} name={f.securable} />}
                        </div>
                        <PermissionPath path={f.permission_path} compact />
                      </div>
                      <FindingActions f={f} onChanged={res.refresh} />
                    </motion.li>
                  ))}
                </ol>
              ) : <p className="text-ui-xs text-muted-foreground">No open findings — nothing to remediate.</p>}
            </Card>
            <Card title="Security sources" subtitle="What is real, partial or missing (from the coverage table)" testId="coverage-card"
              actions={<Link to="/coverage" className="text-ui-xs font-semibold text-primary hover:underline">Coverage →</Link>}>
              <CoverageStrip rows={o.coverage ?? []} />
            </Card>
          </div>
        </div>
      ) : null}
    </div>
  );
}
