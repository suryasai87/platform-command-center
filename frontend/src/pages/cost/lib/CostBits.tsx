// Small local building blocks shared by the cost pages and the Command Center.
import { CloudOff, DatabaseZap, ExternalLink, PlugZap, RefreshCw } from "lucide-react";
import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { BasisBadge, ErrorState, NotAvailable } from "../../../components";
import { useTheme } from "../../../context/Theme";
import type { ApiError } from "../../../lib/api";
import type { Basis } from "../../../lib/types";
import { accessHref, CATEGORICAL, OTHER_COLOR } from "./costLib";
import type { CloudInfra } from "./costTypes";

/** Table column header with its money basis: "Billed cost [BILLED]". */
export function MoneyHeader({ label, basis, method, rule }: { label: string; basis: Basis; method?: string | null; rule?: string | null }) {
  return (
    <span className="inline-flex items-center gap-1.5">
      {label}
      <span onClick={(e) => e.stopPropagation()} className="normal-case">
        <BasisBadge basis={basis} method={method} rule={rule} />
      </span>
    </span>
  );
}

/**
 * A read failed. Reads never 5xx by contract, so a 404 means the endpoint is not mounted yet (its backend package
 * is missing) — say exactly that instead of a scary error; anything else is an ErrorState with retry.
 */
export function ApiProblem({ error, endpoint, onRetry, compact = false, title }: {
  error: ApiError | null;
  endpoint: string;
  onRetry?: () => void;
  compact?: boolean;
  title?: string;
}) {
  if (error && error.status === 404) {
    return (
      <div data-testid="api-unavailable" role="status"
        className={`flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-border text-center ${compact ? "p-4" : "p-8"}`}>
        <CloudOff size={compact ? 18 : 24} className="text-muted-foreground" />
        <div className="text-ui-base font-semibold">{title ?? "Not available yet"}</div>
        <div className="max-w-lg text-ui-xs leading-relaxed text-muted-foreground">
          The backend does not answer <span className="font-mono text-foreground">{endpoint}</span> (404) — its API package is not
          mounted in this deployment. Nothing is estimated in its place; check <Link className="underline" to="/coverage">Coverage</Link> or
          retry once the module is up.
        </div>
        {onRetry && (
          <button type="button" onClick={onRetry} className="mt-1 inline-flex items-center gap-1.5 rounded-md border border-border px-3 py-1.5 text-ui-xs font-semibold hover:bg-accent">
            <RefreshCw size={13} /> Retry
          </button>
        )}
      </div>
    );
  }
  return <ErrorState error={error} title={title ?? "This panel could not load"} onRetry={onRetry} compact={compact} />;
}

/** Cloud infrastructure cost (VM, storage, network) — honest "not available" unless the coverage says live. */
export function CloudInfraNotice({ cloud, compact = false }: { cloud?: CloudInfra | null; compact?: boolean }) {
  const integration = cloud?.integration_required || "AWS CUR / Azure Cost Management export";
  if (cloud && cloud.status === "live") {
    return (
      <div className="flex items-start gap-2 rounded-lg border border-border px-3 py-2.5 text-ui-xs text-muted-foreground" data-testid="cloud-infra-live">
        <PlugZap size={14} className="mt-px shrink-0 text-success" />
        <span><span className="font-semibold text-foreground">Cloud infrastructure (VM, storage, network)</span>: live{cloud.detail ? ` — ${cloud.detail}` : ""}</span>
      </div>
    );
  }
  return <NotAvailable compact={compact} what="Cloud infrastructure (VM, storage, network)" integration={integration} />;
}

/** An identity (email / SP application id) with a deep link to the security Access Explorer. */
export function IdentityLink({ identity, type, label, className = "" }: { identity: string | null | undefined; type?: string | null; label?: ReactNode; className?: string }) {
  if (!identity) return <span className="text-muted-foreground">—</span>;
  const href = accessHref(identity, type);
  const text = label ?? identity;
  if (!href) return <span className={className}>{text}</span>;
  return (
    <Link to={href} onClick={(e) => e.stopPropagation()} title="Open this identity's access in the Security Access Explorer"
      className={`inline-flex max-w-full items-center gap-1 truncate text-info hover:underline ${className}`} data-testid="identity-link">
      <span className="truncate">{text}</span>
      <ExternalLink size={11} className="shrink-0 opacity-70" />
    </Link>
  );
}

/** Categorical chart colours for the active theme (fixed order; see costLib.CATEGORICAL). */
export function useChartPalette(): { colors: readonly string[]; other: string; surface: string } {
  const { theme } = useTheme();
  return theme === "light"
    ? { colors: CATEGORICAL.light, other: OTHER_COLOR.light, surface: "hsl(var(--card))" }
    : { colors: CATEGORICAL.dark, other: OTHER_COLOR.dark, surface: "hsl(var(--card))" };
}

/** Legend row (always present for ≥ 2 series): swatch + label (+ optional value). */
export function Legend({ items, testId = "chart-legend" }: { items: { key: string; label: ReactNode; color: string; dashed?: boolean; value?: ReactNode }[]; testId?: string }) {
  return (
    <ul className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-ui-xs text-muted-foreground" data-testid={testId}>
      {items.map((it) => (
        <li key={it.key} className="inline-flex min-w-0 items-center gap-1.5">
          {it.dashed
            ? <span aria-hidden="true" className="inline-block w-4 border-t-2 border-dashed" style={{ borderColor: it.color }} />
            : <span aria-hidden="true" className="inline-block h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: it.color }} />}
          <span className="truncate text-foreground/90">{it.label}</span>
          {it.value !== undefined && <span className="font-mono text-ui-2xs">{it.value}</span>}
        </li>
      ))}
    </ul>
  );
}

/** Horizontal share bar (table cells): 0–100. */
export function ShareBar({ pct, color = "hsl(var(--primary))" }: { pct: number | null | undefined; color?: string }) {
  const v = typeof pct === "number" && Number.isFinite(pct) ? Math.max(0, Math.min(100, pct)) : 0;
  return (
    <span className="inline-flex w-full min-w-[84px] items-center gap-2">
      <span className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
        <span className="absolute inset-y-0 left-0 rounded-full" style={{ width: `${v}%`, background: color }} />
      </span>
      <span className="w-12 text-right font-mono text-ui-2xs tabular-nums">{typeof pct === "number" ? `${pct.toFixed(1)}%` : "—"}</span>
    </span>
  );
}

/**
 * The app's own Lakebase store (budgets, rec state, mappings, rate cards) could not be read: say what is missing
 * instead of showing an empty list as if it were real. Reads that carry `store: {ok:false, error}` trigger it.
 */
export function StoreNotice({ store, what }: { store: unknown; what: string }) {
  const s = store && typeof store === "object" ? (store as { ok?: boolean; error?: string | null }) : null;
  if (!s || s.ok !== false) return null;
  return (
    <div role="status" data-testid="store-notice" className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/8 px-3 py-2 text-ui-xs">
      <DatabaseZap size={14} className="mt-px shrink-0 text-warning" />
      <span><span className="font-semibold">{what}: not available — the app store (Lakebase) is unreachable.</span>{" "}
        Collector data is still shown; changes cannot be saved until it is back.{s.error ? <span className="block truncate text-muted-foreground" title={s.error}>{s.error}</span> : null}</span>
    </div>
  );
}
