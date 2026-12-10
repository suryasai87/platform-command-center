// Cost-domain response shapes (contracts/api.md "Cost" + "Executive overview"; rows per contracts/data_contract.md).
// Fields the contract leaves open are optional; the pages read them defensively (lib/costLib.ts normalisers).
import type { Basis, Severity } from "../../../lib/types";

/** Money as the contract ships it on its own (KPI): `{amount, basis, method}`. A bare number is tolerated. */
export interface MoneyValue { amount: number | null; basis: Basis; method?: string | null }
export type MoneyLike = MoneyValue | number | null | undefined;

export interface ListData<T> { items: T[]; total?: number; facets?: Record<string, Record<string, number>>; [extra: string]: unknown }

export interface TrendPoint { date: string; billed_cost: number | null; list_cost?: number | null }

export interface CloudInfra { status: "live" | "partial" | "not_available" | string; integration_required?: string | null; detail?: string | null }

/** optimization_recs row + its workflow overlay (pcc.rec_state). */
export interface Rec {
  rec_id: string;
  rec_type: string;
  severity: Severity | string;
  title: string;
  resource_type?: string | null;
  resource_id?: string | null;
  resource_name?: string | null;
  workspace_id?: string | null;
  owner?: string | null;
  evidence?: unknown;
  est_monthly_savings?: number | null;
  savings_basis?: string | null;
  action_type?: string | null;
  action_params?: unknown;
  is_sandbox?: boolean | null;
  first_seen_at?: string | null;
  collected_at?: string | null;
  state?: { status?: string | null; note?: string | null; updated_by?: string | null; updated_at?: string | null; request_id?: string | null } | null;
}

/** GET /api/overview/cost → data. */
export interface CostOverviewData {
  mtd?: MoneyLike;
  mtd_list?: MoneyLike;
  discount?: MoneyLike;
  prev_period?: MoneyLike;
  projected_month_end?: MoneyLike;
  budgets?: { count?: number; breached?: number; at_risk?: number } | null;
  anomalies_open?: number | null;
  savings_potential?: MoneyLike;
  top_recs?: Rec[];
  by_product?: { product: string; billed_cost: number | null }[];
  trend_30d?: TrendPoint[];
  cloud_infra?: CloudInfra | null;
  // GET /api/cost/overview adds:
  by_workspace?: Record<string, unknown>[];
  top_resources?: { resource_type: string; resource_id: string; resource_name?: string | null; billed_cost: number | null; [k: string]: unknown }[];
  top_identities?: Record<string, unknown>[];
  basis_legend?: { basis: Basis; meaning: string }[];
}

/** GET /api/overview/security → data (backend-security). */
export interface SecurityOverviewData {
  posture_score?: number | null;
  posture_grade?: string | null;
  open_alerts?: Partial<Record<Severity, number>> | null;
  findings?: Partial<Record<Severity, number>> | null;
  admins?: { workspace?: number | null; metastore?: number | null; account?: number | null; service_principal_admins?: number | null } | null;
  privileged_identities?: number | null;
  dormant_privileged?: number | null;
  orphaned_identities?: number | null;
  broad_grants?: number | null;
  sensitive_exposures?: number | null;
  sod_violations?: number | null;
  pending_approvals?: number | null;
  last_snapshot?: { snapshot_id?: string | null; collected_at?: string | null } | null;
  last_event_at?: string | null;
  top_findings?: Finding[];
  // GET /api/security/overview adds:
  findings_trend?: { snapshot_id?: string; collected_at: string; critical?: number | null; high?: number | null; medium?: number | null; low?: number | null; total?: number | null }[];
  privileged_trend?: { snapshot_id?: string; collected_at: string; workspace_admins?: number; privileged?: number }[];
}

export interface Finding {
  finding_id: string;
  rule_id?: string;
  category?: string;
  severity: Severity | string;
  title: string;
  principal_key?: string | null;
  principal_name?: string | null;
  securable_type?: string | null;
  securable?: string | null;
  privilege?: string | null;
  recommendation?: string | null;
  remediation_action?: string | null;
  remediation_params?: unknown;
  is_sandbox?: boolean | null;
  state?: { status?: string | null } | null;
}

export interface Alert {
  alert_id: string;
  category?: string;
  severity: Severity | string;
  title: string;
  status?: string;
  identity?: string | null;
  resource?: string | null;
  resource_type?: string | null;
  detected_at?: string | null;
  event_time?: string | null;
  is_sandbox?: boolean | null;
}

// ---------------------------------------------------------------- explorer
export interface ExploreRow {
  key: string;
  label?: string | null;
  billed_cost: number | null;
  list_cost?: number | null;
  usage_quantity?: number | null;
  share_pct?: number | null;
  delta_pct_vs_prev?: number | null;
  resource_type?: string | null;
  identity_type?: string | null;
  [extra: string]: unknown;
}
export interface ExploreData {
  group_by: string;
  series_keys?: { key: string; label: string }[];
  method?: string | null;
  truncated?: boolean;
  rows: ExploreRow[];
  series: { date: string; key: string; billed_cost?: number | null; list_cost?: number | null; cost?: number | null }[];
  total?: { billed_cost?: number | null; list_cost?: number | null } | null;
  unattributed?: { billed_cost?: number | null; share_pct?: number | null } | null;
}

export interface ResourceDetail {
  found?: boolean;
  note?: string | null;
  by_sku?: { sku: string; usage_unit?: string | null; billed_cost: number | null; usage_quantity?: number | null }[];
  inventory?: Record<string, unknown> | null;
  utilization?: Record<string, unknown> | null;
  trend?: TrendPoint[];
  by_identity?: Record<string, unknown>[];
  recs?: Rec[];
  alerts?: Alert[];
}

// ---------------------------------------------------------------- anomalies / provisioning / hourly
export interface Anomaly {
  anomaly_id: string;
  usage_date: string;
  scope_type: string;
  scope_key: string;
  scope_label?: string | null;
  actual_cost: number | null;
  expected_cost: number | null;
  mad?: number | null;
  z_score?: number | null;
  deviation_pct?: number | null;
  severity: Severity | string;
  top_drivers?: unknown;
  detected_at?: string | null;
  trend?: TrendPoint[];
}
export interface ProvisioningEvent {
  event_id: string;
  event_time: string;
  workspace_id?: string | null;
  actor?: string | null;
  action_name?: string | null;
  resource_type?: string | null;
  resource_id?: string | null;
  resource_name?: string | null;
  size_label?: string | null;
  is_gpu?: boolean | null;
  est_hourly_cost?: number | null;
  is_unusual?: boolean | null;
  is_sandbox?: boolean | null;
}
export interface HourlyRow { usage_hour: string; workspace_id?: string | null; billing_origin_product?: string | null; billed_cost: number | null; list_cost?: number | null }

// ---------------------------------------------------------------- budgets / forecast
export type BudgetScope = "account" | "workspace" | "business_unit" | "team" | "product" | "tag";
export interface BudgetStatus {
  spent_mtd?: number | null;
  projected_month_end?: number | null;
  pct_spent?: number | null;
  pct_projected?: number | null;
  thresholds_crossed?: number[] | null;
  projected_breach_date?: string | null;
  state?: "ok" | "at_risk" | "breached" | string | null;
  method?: string | null;
}
export interface Budget extends BudgetStatus {
  budget_id: string;
  name: string;
  scope_type: BudgetScope | string;
  scope_value?: string | null;
  period?: string | null;
  amount_usd: number;
  thresholds?: number[] | null;
  owner_email?: string | null;
  created_by?: string | null;
  version?: number | null;
  active?: boolean | null;
  status?: BudgetStatus | null;
}
export interface ForecastData {
  series: { date: string; actual_cost: number | null; forecast_cost: number | null; p10: number | null; p90: number | null }[];
  month_to_date?: number | null;
  projected_month_end?: number | null;
  method?: string | null;
}

// ---------------------------------------------------------------- optimisation tabs
export interface InventoryRow {
  resource_key: string;
  resource_type: string;
  resource_id: string;
  resource_name?: string | null;
  workspace_id?: string | null;
  owner?: string | null;
  state?: string | null;
  node_type?: string | null;
  warehouse_size?: string | null;
  min_workers?: number | null;
  max_workers?: number | null;
  autotermination_minutes?: number | null;
  auto_stop_mins?: number | null;
  is_gpu?: boolean | null;
  billed_cost_30d?: number | null;
  running_hours?: number | null;
  idle_running_hours?: number | null;
  avg_cpu_pct?: number | null;
  query_count?: number | null;
  requests?: number | null;
  is_sandbox?: boolean | null;
  [extra: string]: unknown;
}
export interface JobCostRow {
  job_id: string;
  workspace_id?: string | null;
  job_name?: string | null;
  run_as?: string | null;
  creator?: string | null;
  compute_kind?: string | null;
  runs?: number | null;
  failed_runs?: number | null;
  billed_cost?: number | null;
  failed_run_cost?: number | null;
  avg_duration_min?: number | null;
  last_run_at?: string | null;
  is_sandbox?: boolean | null;
}

// ---------------------------------------------------------------- chargeback / labour
export type ChargebackDimension = "business_unit" | "department" | "team" | "project" | "cost_center" | "workspace" | "identity";
export interface ChargebackRow {
  key: string;
  label?: string | null;
  direct_billed: number | null;
  allocated_shared?: number | null;
  total: number | null;
  share_pct?: number | null;
  labour_estimate?: number | null;
}
export interface ChargebackData {
  rows: ChargebackRow[];
  unattributed_billed?: number | null;
  /** proportional mode: the unattributed cost before it was spread (unattributed_billed is then 0) */
  unattributed_before_allocation?: number | null;
  unattributed_share_pct?: number | null;
  method?: string | null;
  month?: string | null;
  allocation?: string | null;
  from?: string | null;
  to?: string | null;
}
export interface LaborData {
  rows: { principal_key?: string | null; principal_name: string; role?: string | null; active_hours?: number | null; action_count?: number | null; rate?: number | null; estimate?: number | null }[];
  total?: number | null;
  hours?: number | null;
  roles_without_rate?: string[];
  basis?: "estimate";
  method?: string | null;
  support_effort?: { status?: string; integration_required?: string | null; detail?: string | null } | null;
}
