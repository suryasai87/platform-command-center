// Shared API types (backend ↔ frontend). Page-specific shapes live next to the page until contracts/api.md lists them.
// Times are ISO-8601 UTC strings; ratios are 0–1 floats (the UI formats %); money is USD numbers with a basis.

// ---------------------------------------------------------------- conventions
export type Source = "lakebase" | "warehouse" | "synthetic" | "live";

/** Read envelope — every GET that returns data (`core.reader.envelope`). `source` is null for non-envelope bodies. */
export interface Envelope<T> {
  source: Source | null;
  as_of: string | null;
  degraded_reason: string | null;
  data: T;
}

/** Write error body (400 → 503 → 403 → 409). */
export interface ApiErrorBody {
  detail: string;
  code: string;
  [extra: string]: unknown;
}

/** Cost basis vocabulary — every number on a cost page carries one. */
export type Basis = "billed" | "list" | "estimate" | "allocated";
export type Severity = "critical" | "high" | "medium" | "low";
export type Role = "platform_admin" | "security_admin" | "finops_admin" | "approver" | "auditor" | "viewer";
export const ROLES: Role[] = ["platform_admin", "security_admin", "finops_admin", "approver", "auditor", "viewer"];

// ---------------------------------------------------------------- platform (backend.platform)
export interface Me {
  email: string;
  display_name: string | null;
  roles: Role[];
  is_platform_admin: boolean;
  admin_source: "deployer" | "bootstrap" | "granted" | null;
  anonymous: boolean;
  kiosk: boolean;
  execution_mode: "sandbox_live" | "dry_run";
  app_name: string;
  version: string;
  role_store: { ok: boolean; error: string | null };
}

export interface ProbeState { ok: boolean | null; latency_ms: number | null; error: string | null; checked_at: string | null }

export interface Health {
  status: "ok";
  app_name: string;
  version: string;
  execution_mode?: string;
  kiosk?: boolean;
  store?: { lakebase: ProbeState & Record<string, unknown>; warehouse: ProbeState & Record<string, unknown> };
  sources: { lakebase: boolean; warehouse: boolean; synthetic: boolean };
  modules: Record<string, { mounted: boolean; error?: string; routes?: number; on_startup?: boolean }>;
  migrations?: { status: string; error: string | null; applied?: string[]; missing?: string[] };
}

export interface ResourceItem { group: string; label: string; url: string | null; detail: string }
export interface PlatformResources { items: ResourceItem[]; groups: string[]; workspace_host: string | null; note?: string }

// ---------------------------------------------------------------- shell contracts with other tracks
/** GET /api/alerts/summary (backend-workflow). Any missing field is treated as 0; a 404 hides the badge. */
export interface AlertsSummary {
  open?: number;
  critical?: number;
  high?: number;
  by_severity?: Partial<Record<Severity, number>>;
}

/** GET /api/search?q= (backend-security). */
export interface SearchResult {
  kind: string;            // principal · group · securable · finding · alert · workspace · resource · request …
  id: string;
  label: string;
  sublabel?: string | null;
  route: string;           // app route to open, e.g. /security/access?principal=USER:a@b
}
export interface SearchResponse { results: SearchResult[] }

/** One step of a `permission_path` (risk_findings / privileged_identities / cert_item). */
export interface PermissionStep {
  kind: "principal" | "group" | "grant" | "inherit" | "owner" | "admin" | "object" | string;
  label: string;
}
