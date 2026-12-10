// Building blocks shared by the security, remediation and audit pages (frontend-security).
import { Clock, FlaskConical, PlugZap } from "lucide-react";
import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { EmptyState, ErrorState, FilterChip, SkeletonCard, Tooltip } from "../../components";
import type { ApiState } from "../../hooks/useApi";
import type { ApiError } from "../../lib/api";
import { ago, dateTime, parseJson } from "../../lib/format";
import type { Role, Severity } from "../../lib/types";
import { useMe } from "../../context/Me";
import { writeBlocker } from "../../components/remediation";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
export const SEV_COLOR: Record<Severity, string> = {
  critical: "hsl(var(--sev-critical))", high: "hsl(var(--sev-high))", medium: "hsl(var(--sev-medium))", low: "hsl(var(--sev-low))",
};

/** The endpoint is not deployed in this build (backend track still building it) — not an error to retry. */
export function isUnavailable(e: ApiError | null | undefined): boolean {
  return !!e && (e.status === 404 || e.status === 405 || e.status === 501);
}

export function NotYet({ what, endpoint, compact = true }: { what: string; endpoint?: string; compact?: boolean }) {
  return (
    <EmptyState compact={compact} icon={<PlugZap size={compact ? 18 : 24} />} title={`${what}: not available yet`}
      message={<>This build's backend does not serve {endpoint ? <span className="font-mono">{endpoint}</span> : "this endpoint"} yet. Nothing is shown rather than a guess.</>} />
  );
}

/**
 * One read's three non-happy states: skeleton while the first load runs, "not available yet" for a missing
 * endpoint, an ErrorState (with retry) for anything else. Renders `children(data)` otherwise.
 */
export function Loadable<T>({ res, what, endpoint, children, skeleton, compact = true }: {
  res: ApiState<T>;
  what: string;
  endpoint?: string;
  children: (data: T) => ReactNode;
  skeleton?: ReactNode;
  compact?: boolean;
}) {
  if (res.loading && res.data == null) return <>{skeleton ?? <SkeletonCard lines={5} />}</>;
  if (res.error && res.data == null) {
    if (isUnavailable(res.error)) return <NotYet what={what} endpoint={endpoint} compact={compact} />;
    return <ErrorState compact={compact} error={res.error} onRetry={res.refresh} title={`${what} could not load`} />;
  }
  if (res.data == null) return <EmptyState compact={compact} title={`${what}: no data`} message="The server returned nothing for this view." />;
  return <>{children(res.data)}</>;
}

/** Items of a list response, tolerant of `{items}` or a bare array. */
export function itemsOf<T>(data: unknown): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && typeof data === "object" && Array.isArray((data as { items?: unknown }).items)) return (data as { items: T[] }).items;
  return [];
}

export function facetsOf(data: unknown): Record<string, Record<string, number>> {
  const f = data && typeof data === "object" ? (data as { facets?: unknown }).facets : null;
  return f && typeof f === "object" ? (f as Record<string, Record<string, number>>) : {};
}

// ---------------------------------------------------------------- deep links
export const principalRoute = (key: string) => `/security/access?principal=${encodeURIComponent(key)}`;
export const securableRoute = (type: string | null | undefined, name: string) =>
  `/security/access?securable=${encodeURIComponent(name)}${type ? `&type=${encodeURIComponent(type)}` : ""}`;
export const findingRoute = (id: string) => `/security/findings/${encodeURIComponent(id)}`;
export const alertRoute = (id: string) => `/security/alerts/${encodeURIComponent(id)}`;
export const requestRoute = (id: string) => `/remediation/${encodeURIComponent(id)}`;

const stop = (e: React.MouseEvent) => e.stopPropagation();

export function PrincipalLink({ principalKey, label, className = "" }: { principalKey: string | null | undefined; label?: ReactNode; className?: string }) {
  if (!principalKey) return <span className="text-muted-foreground">—</span>;
  return (
    <Link to={principalRoute(principalKey)} onClick={stop} className={`font-medium text-foreground underline-offset-2 hover:text-primary hover:underline ${className}`} data-testid="principal-link">
      {label ?? principalKey.replace(/^(USER|GROUP|SP|UNKNOWN):/, "")}
    </Link>
  );
}

/** Link to the object view. `name` is what the API resolves (UC full name, or a workspace object id); `label` is shown. */
export function SecurableLink({ type, name, label, className = "" }: { type: string | null | undefined; name: string | null | undefined; label?: string | null; className?: string }) {
  if (!name) return <span className="text-muted-foreground">—</span>;
  return (
    <Link to={securableRoute(type, name)} onClick={stop} className={`break-all font-mono text-ui-xs underline-offset-2 hover:text-primary hover:underline ${className}`} data-testid="securable-link">
      {label || name}
    </Link>
  );
}

export function SandboxBadge({ on }: { on: boolean | null | undefined }) {
  if (!on) return null;
  return (
    <Tooltip width={260} content="Sandbox ledger object — live remediation is possible here (sandbox_live mode).">
      <span tabIndex={0} className="inline-flex items-center gap-1 rounded border border-db-teal/45 bg-db-teal/10 px-1.5 py-px text-ui-2xs font-bold uppercase tracking-wide text-db-teal" data-testid="sandbox-badge">
        <FlaskConical size={10} /> sandbox
      </span>
    </Tooltip>
  );
}

/** "unknown" for null booleans (unknown ≠ false). */
export function TriBool({ v, unknownHint }: { v: boolean | null | undefined; unknownHint?: string }) {
  if (v === true) return <span className="font-semibold text-warning">yes</span>;
  if (v === false) return <span className="text-muted-foreground">no</span>;
  return <span className="italic text-muted-foreground" title={unknownHint}>unknown{unknownHint ? ` (${unknownHint})` : ""}</span>;
}

export function Freshness({ label, at, testId }: { label: string; at: string | null | undefined; testId?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-border px-2.5 py-1 text-ui-2xs text-muted-foreground" title={at ? dateTime(at) : "never"} data-testid={testId}>
      <Clock size={11} /> {label} <span className="font-mono text-foreground">{at ? ago(at) : "never"}</span>
    </span>
  );
}

/** Native select with a visible label (accessible, keyboard friendly). */
export function SelectFilter({ label, value, onChange, options, name, allLabel = "All" }: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: { value: string; label: string; count?: number }[];
  name: string;
  allLabel?: string | null;
}) {
  return (
    <label className="flex items-center gap-1.5 text-ui-xs text-muted-foreground">
      <span className="font-semibold">{label}</span>
      <select name={name} value={value} onChange={(e) => onChange(e.target.value)} aria-label={label}
        className="h-8 rounded-lg border border-border bg-card/60 px-2 text-ui-xs text-foreground outline-none focus:border-ring">
        {allLabel !== null && <option value="">{allLabel}</option>}
        {options.map((o) => <option key={o.value} value={o.value}>{o.label}{o.count !== undefined ? ` (${o.count})` : ""}</option>)}
      </select>
    </label>
  );
}

export function SeverityChips({ value, onChange, counts }: { value: string; onChange: (v: string) => void; counts?: Partial<Record<string, number>> }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Severity filter">
      {SEVERITIES.map((s) => (
        <FilterChip key={s} active={!value || value === s} onClick={() => onChange(value === s ? "" : s)} color={SEV_COLOR[s]} count={counts?.[s]}>
          {s}
        </FilterChip>
      ))}
    </div>
  );
}

/** facet map → select options sorted by count. */
export function facetOptions(f: Record<string, number> | undefined, label: (k: string) => string = (k) => k): { value: string; label: string; count: number }[] {
  return Object.entries(f ?? {}).sort((a, b) => b[1] - a[1]).map(([k, n]) => ({ value: k, label: label(k), count: n }));
}

/** Principal key → the grantee string Unity Catalog uses (email, group name, SP application id). */
export function granteeOf(principalKey: string | null | undefined, fallback?: string | null): string {
  if (!principalKey) return fallback ?? "";
  const m = principalKey.match(/^(USER|GROUP|SP|UNKNOWN):(.*)$/);
  return m ? m[2] : principalKey;
}

export function jsonList(v: unknown): string[] {
  const x = parseJson<unknown>(v, []);
  return Array.isArray(x) ? x.map((s) => (typeof s === "string" ? s : JSON.stringify(s))) : [];
}

/** Why the user cannot do a [sec] write (null = allowed). */
export function useSecWrite(roles: Role[] = ["security_admin"]): string | null {
  const { me, can } = useMe();
  return writeBlocker(me, can, roles);
}

export function Pill({ children, tone = "neutral", testId }: { children: ReactNode; tone?: "neutral" | "danger" | "warning" | "success" | "info"; testId?: string }) {
  const cls = { neutral: "border-border bg-muted text-muted-foreground", danger: "border-destructive/40 bg-destructive/10 text-destructive",
    warning: "border-warning/40 bg-warning/10 text-warning", success: "border-success/40 bg-success/10 text-success", info: "border-info/40 bg-info/10 text-info" }[tone];
  return <span className={`inline-flex items-center gap-1 whitespace-nowrap rounded-full border px-2 py-px text-ui-2xs font-semibold ${cls}`} data-testid={testId}>{children}</span>;
}

/** Simple horizontal progress bar. */
export function Progress({ value, total, label, testId = "progress" }: { value: number; total: number; label?: string; testId?: string }) {
  const p = total > 0 ? Math.min(100, Math.round((value / total) * 100)) : 0;
  return (
    <div className="w-full" data-testid={testId}>
      <div className="h-2 w-full overflow-hidden rounded-full bg-muted" role="progressbar" aria-valuemin={0} aria-valuemax={total} aria-valuenow={value} aria-label={label ?? "progress"}>
        <div className="h-full rounded-full bg-gradient-to-r from-primary to-db-orange transition-[width] duration-700" style={{ width: `${p}%` }} />
      </div>
      <div className="mt-1 flex justify-between text-ui-2xs text-muted-foreground"><span>{label}</span><span className="font-mono">{value}/{total} · {p}%</span></div>
    </div>
  );
}
