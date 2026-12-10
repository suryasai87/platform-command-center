// Cost-page helpers: money normalisation, explorer dimensions + URL state, identity → security deep links,
// resource-type mapping, the categorical chart palette (validated per theme with the dataviz validator).
import { parseJson } from "../../../lib/format";
import type { Basis } from "../../../lib/types";
import type { ListData, MoneyLike, MoneyValue } from "./costTypes";

// ---------------------------------------------------------------- money
/** Normalise a contract money value (`{amount, basis, method}`) or a bare number into a MoneyValue. */
export function money(v: MoneyLike, fallbackBasis: Basis): MoneyValue {
  if (v && typeof v === "object") {
    const amount = typeof v.amount === "number" && Number.isFinite(v.amount) ? v.amount : null;
    return { amount, basis: (v.basis as Basis) || fallbackBasis, method: v.method ?? null };
  }
  return { amount: typeof v === "number" && Number.isFinite(v) ? v : null, basis: fallbackBasis, method: null };
}

export const isNum = (v: unknown): v is number => typeof v === "number" && Number.isFinite(v);

/** Percent change a → b (already-percent number, e.g. 12.5), null when not computable. */
export function changePct(current: number | null | undefined, previous: number | null | undefined): number | null {
  if (!isNum(current) || !isNum(previous) || previous === 0) return null;
  return ((current - previous) / Math.abs(previous)) * 100;
}

/** A list read: accepts `{items}` (contract), `{rows}` or a bare array. */
export function itemsOf<T>(d: ListData<T> | T[] | { rows?: T[] } | null | undefined): T[] {
  if (!d) return [];
  if (Array.isArray(d)) return d;
  const o = d as { items?: T[]; rows?: T[] };
  if (Array.isArray(o.items)) return o.items;
  if (Array.isArray(o.rows)) return o.rows;
  return [];
}

export function objectOf(v: unknown): Record<string, unknown> {
  const o = parseJson<unknown>(v, null);
  return o && typeof o === "object" && !Array.isArray(o) ? (o as Record<string, unknown>) : {};
}

// ---------------------------------------------------------------- dates
export function isoDay(d: Date): string {
  return d.toISOString().slice(0, 10);
}
export function addDays(day: string, n: number): string {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return isoDay(d);
}
/** The last `n` months as YYYY-MM, newest first. */
export function recentMonths(n: number, now = new Date()): string[] {
  const out: string[] = [];
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
  for (let i = 0; i < n; i += 1) {
    out.push(d.toISOString().slice(0, 7));
    d.setUTCMonth(d.getUTCMonth() - 1);
  }
  return out;
}
export function monthLabel(m: string): string {
  const d = new Date(`${m}-01T00:00:00Z`);
  return Number.isNaN(d.getTime()) ? m : d.toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
}

// ---------------------------------------------------------------- explorer dimensions
export const DIMENSIONS = [
  { id: "workspace", label: "Workspace", group: "Platform" },
  { id: "product", label: "Product", group: "Platform" },
  { id: "sku", label: "SKU", group: "Platform" },
  { id: "resource_type", label: "Resource type", group: "Platform" },
  { id: "resource", label: "Resource", group: "Resource" },
  { id: "job", label: "Job", group: "Resource" },
  { id: "warehouse", label: "Warehouse", group: "Resource" },
  { id: "cluster", label: "Cluster", group: "Resource" },
  { id: "endpoint", label: "Serving endpoint", group: "Resource" },
  { id: "identity", label: "Identity", group: "Who" },
  { id: "business_unit", label: "Business unit", group: "Organisation (tags + mapping)" },
  { id: "department", label: "Department", group: "Organisation (tags + mapping)" },
  { id: "team", label: "Team", group: "Organisation (tags + mapping)" },
  { id: "environment", label: "Environment", group: "Organisation (tags + mapping)" },
  { id: "project", label: "Project", group: "Organisation (tags + mapping)" },
  { id: "cost_center", label: "Cost center", group: "Organisation (tags + mapping)" },
] as const;
export type Dimension = (typeof DIMENSIONS)[number]["id"];
export const DIMENSION_IDS = DIMENSIONS.map((d) => d.id) as Dimension[];
export const DIM_LABEL: Record<Dimension, string> = Object.fromEntries(DIMENSIONS.map((d) => [d.id, d.label])) as Record<Dimension, string>;
export const isDimension = (v: string | null | undefined): v is Dimension => !!v && (DIMENSION_IDS as string[]).includes(v);

/** Where a click on a row of `dim` drills next (skipping dimensions already filtered). */
const DRILL_NEXT: Record<Dimension, Dimension[]> = {
  workspace: ["product", "resource", "identity"],
  product: ["resource", "sku", "identity"],
  sku: ["resource", "identity"],
  resource_type: ["resource", "identity"],
  resource: ["identity", "sku"],
  job: ["identity", "sku"],
  warehouse: ["identity"],
  cluster: ["identity"],
  endpoint: ["identity"],
  identity: ["resource", "product"],
  business_unit: ["team", "project", "resource"],
  department: ["team", "resource"],
  team: ["project", "resource", "identity"],
  environment: ["workspace", "product"],
  project: ["resource", "identity"],
  cost_center: ["team", "resource"],
};
export function nextDimension(dim: Dimension, filtered: Dimension[]): Dimension {
  const used = new Set<Dimension>([dim, ...filtered]);
  const pick = DRILL_NEXT[dim].find((d) => !used.has(d)) ?? DIMENSION_IDS.find((d) => !used.has(d));
  return pick ?? dim;
}

/** Dimensions whose rows are resources (row click opens the resource drawer). */
const RESOURCE_DIM_TYPE: Partial<Record<Dimension, string>> = {
  job: "JOB", warehouse: "SQL_WAREHOUSE", cluster: "CLUSTER", endpoint: "SERVING_ENDPOINT",
};
/** Resolve a row to `{type, id}` when it is a resource, else null. Rows of `resource` carry resource_type or "TYPE:id" keys. */
export function resourceRef(dim: string, row: { key: string; resource_type?: string | null }): { type: string; id: string } | null {
  const mapped = RESOURCE_DIM_TYPE[dim as Dimension];
  if (mapped) return { type: mapped, id: row.key };
  if (dim !== "resource") return null;
  if (row.resource_type) {
    const prefix = `${row.resource_type}:`;
    return { type: row.resource_type, id: row.key.startsWith(prefix) ? row.key.slice(prefix.length) : row.key };
  }
  const m = /^([A-Z_]+):(.+)$/.exec(row.key);
  return m ? { type: m[1], id: m[2] } : null;
}


export interface Crumb { dim: Dimension; key: string; label: string }

export interface ExplorerState {
  group_by: Dimension;
  range: string;          // 7d · 30d · 90d · mtd · custom
  from: string;
  to: string;
  grain: "day" | "week" | "month";
  basis: "billed" | "list";
  crumbs: Crumb[];
  open: string | null;    // "TYPE:id" of the resource drawer
}

export const RANGES = [
  { value: "7d", label: "7 d" },
  { value: "30d", label: "30 d" },
  { value: "90d", label: "90 d" },
  { value: "mtd", label: "MTD" },
  { value: "custom", label: "Custom" },
] as const;

export function rangeDates(range: string, now = new Date()): { from: string; to: string } {
  const to = isoDay(now);
  if (range === "7d") return { from: addDays(to, -6), to };
  if (range === "90d") return { from: addDays(to, -89), to };
  if (range === "mtd") return { from: `${to.slice(0, 7)}-01`, to };
  return { from: addDays(to, -29), to };
}

/** Read explorer state from the URL (`?group_by=identity&product=SQL&product_label=SQL&from=…`). */
export function readExplorerState(sp: URLSearchParams, now = new Date()): ExplorerState {
  const range = sp.get("range") || (sp.get("from") || sp.get("to") ? "custom" : "30d");
  const dflt = rangeDates(range, now);
  const crumbs: Crumb[] = [];
  sp.forEach((value, key) => {
    if (isDimension(key) && value && !crumbs.some((c) => c.dim === key)) {
      crumbs.push({ dim: key, key: value, label: sp.get(`${key}_label`) || value });
    }
  });
  const g = sp.get("group_by");
  const grain = sp.get("grain");
  return {
    group_by: isDimension(g) ? g : crumbs.length ? nextDimension(crumbs[crumbs.length - 1].dim, crumbs.map((c) => c.dim)) : "product",
    range,
    from: range === "custom" ? sp.get("from") || dflt.from : dflt.from,
    to: range === "custom" ? sp.get("to") || dflt.to : dflt.to,
    grain: grain === "week" || grain === "month" ? grain : "day",
    basis: sp.get("basis") === "list" ? "list" : "billed",
    crumbs,
    open: sp.get("open"),
  };
}

export function writeExplorerState(s: ExplorerState): URLSearchParams {
  const sp = new URLSearchParams();
  sp.set("group_by", s.group_by);
  if (s.range !== "30d") sp.set("range", s.range);
  if (s.range === "custom") { sp.set("from", s.from); sp.set("to", s.to); }
  if (s.grain !== "day") sp.set("grain", s.grain);
  if (s.basis !== "billed") sp.set("basis", s.basis);
  for (const c of s.crumbs) {
    sp.set(c.dim, c.key);
    if (c.label && c.label !== c.key) sp.set(`${c.dim}_label`, c.label);
  }
  if (s.open) sp.set("open", s.open);
  return sp;
}

/** The backend query for a state (dimension filters as `<dimension>=<key>`). */
export function exploreQuery(s: ExplorerState, limit = 200): Record<string, string | number> {
  const q: Record<string, string | number> = { group_by: s.group_by, from: s.from, to: s.to, grain: s.grain, basis: s.basis, limit };
  for (const c of s.crumbs) q[c.dim] = c.key;
  return q;
}

/** Deep link into the explorer, filtered to `filters` and grouped by `groupBy`. */
export function explorerHref(filters: { dim: Dimension; key: string; label?: string | null }[], groupBy?: Dimension, range?: { from: string; to: string }): string {
  const s: ExplorerState = {
    group_by: groupBy ?? (filters.length ? nextDimension(filters[filters.length - 1].dim, filters.map((f) => f.dim)) : "product"),
    range: range ? "custom" : "30d",
    from: range?.from ?? "",
    to: range?.to ?? "",
    grain: "day",
    basis: "billed",
    crumbs: filters.map((f) => ({ dim: f.dim, key: f.key, label: f.label || f.key })),
    open: null,
  };
  return `/cost/explorer?${writeExplorerState(s).toString()}`;
}

/** Anomaly / alert scope_type → explorer dimension. */
export function scopeDimension(scope: string | null | undefined): Dimension | null {
  if (!scope) return null;
  const s = scope.toLowerCase();
  if (s === "total" || s === "account") return null;
  return isDimension(s) ? s : null;
}

// ---------------------------------------------------------------- identities → security deep links
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** principal_key for a billing identity (email → USER:, application id → SP:). */
export function principalKey(identity: string | null | undefined, identityType?: string | null): string | null {
  if (!identity) return null;
  if (/^(USER|SP|GROUP|UNKNOWN):/.test(identity)) return identity;
  const t = (identityType || "").toUpperCase();
  if (t === "SERVICE_PRINCIPAL" || t === "SP" || UUID.test(identity)) return `SP:${identity}`;
  if (identity.includes("@")) return `USER:${identity.toLowerCase()}`;
  if (t === "GROUP") return `GROUP:${identity}`;
  return null;
}

export function accessHref(identity: string | null | undefined, identityType?: string | null): string | null {
  const k = principalKey(identity, identityType);
  return k ? `/security/access?principal=${encodeURIComponent(k)}` : null;
}

// ---------------------------------------------------------------- chart palette
/**
 * Categorical slots in fixed order (never cycled; the tail folds into "Other"). Each mode is its own selected set,
 * validated with the dataviz validator against the app's card surfaces (dark #0e1925, light #ffffff):
 * lightness band, chroma floor, adjacent CVD ΔE ≥ 8 and normal-vision ΔE ≥ 15 all pass.
 */
export const CATEGORICAL = {
  dark: ["#e8452c", "#3987e5", "#0f9e8a", "#c98500", "#d55181", "#9085e9"],
  light: ["#e0401f", "#2a78d6", "#00897b", "#b07400", "#c4467a", "#6a4fd0"],
} as const;
export const OTHER_COLOR = { dark: "#5d6b7b", light: "#a3adb8" } as const;
export const MAX_SERIES = CATEGORICAL.dark.length;

/** Basis colours for billed-vs-list lines (the same tokens the BasisBadge uses). */
export const BASIS_COLOR: Record<Basis, string> = {
  billed: "hsl(var(--basis-billed))",
  list: "hsl(var(--basis-list))",
  estimate: "hsl(var(--basis-estimate))",
  allocated: "hsl(var(--basis-allocated))",
};

/** "TYPE" → "Type" with known acronyms kept. */
export function resourceTypeLabel(t: string | null | undefined): string {
  if (!t) return "—";
  const map: Record<string, string> = {
    SQL_WAREHOUSE: "SQL warehouse", CLUSTER: "Cluster", JOB: "Job", PIPELINE: "Pipeline", SERVING_ENDPOINT: "Serving endpoint",
    APP: "App", NOTEBOOK: "Notebook", LAKEBASE: "Lakebase", LAKEBASE_PROJECT: "Lakebase project", VECTOR_SEARCH: "Vector search",
    AI_GATEWAY: "AI Gateway", INSTANCE_POOL: "Instance pool", OTHER: "Other",
  };
  return map[t] ?? t.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}

export const REC_TYPE_LABEL: Record<string, string> = {
  IDLE_CLUSTER: "Idle clusters",
  NO_AUTOTERMINATION: "No auto-termination",
  LONG_AUTOTERMINATION: "Long auto-termination",
  UNDERUTILIZED_CLUSTER: "Under-utilised clusters",
  IDLE_WAREHOUSE: "Idle warehouses",
  WAREHOUSE_AUTOSTOP_HIGH: "Warehouse auto-stop too long",
  OVERSIZED_WAREHOUSE: "Oversized warehouses",
  ALL_PURPOSE_FOR_JOBS: "All-purpose compute for jobs",
  FAILED_JOB_SPEND: "Failed-job spend",
  IDLE_SERVING_ENDPOINT: "Idle serving endpoints",
  OLD_RUNTIME: "Old runtimes",
  UNTAGGED_SPEND: "Untagged spend",
};
export function recTypeLabel(t: string): string {
  return REC_TYPE_LABEL[t] ?? t.replace(/_/g, " ").toLowerCase().replace(/^\w/, (c) => c.toUpperCase());
}
