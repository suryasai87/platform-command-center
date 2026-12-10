// Contract-shaped fixtures (contracts/api.md "Cost" + "Executive overview") for the cost + Command Center page tests.
// Test-only — imported by *.test.tsx, never by app code.
import type {
  Anomaly, Budget, ChargebackData, CostOverviewData, ExploreData, ForecastData, InventoryRow, JobCostRow, LaborData, ProvisioningEvent, Rec,
  ResourceDetail, SecurityOverviewData,
} from "./costTypes";

export const recs: Rec[] = [
  {
    rec_id: "rec-gpu", rec_type: "NO_AUTOTERMINATION", severity: "high", title: "GPU cluster gpu-dev-a100 has auto-termination off",
    resource_type: "CLUSTER", resource_id: "1121-091200-gpudev", resource_name: "gpu-dev-a100", workspace_id: "2002", owner: "omar.farouk@example.com",
    evidence: JSON.stringify({ autotermination_minutes: 0, idle_running_hours_7d: 120, is_gpu: true }), est_monthly_savings: 3150,
    savings_basis: "estimate: idle GPU hours × DBU rate × list price × 4.3 weeks", action_type: "cluster_set_autotermination",
    action_params: JSON.stringify({ cluster_id: "1121-091200-gpudev", minutes: 45 }), is_sandbox: false, first_seen_at: "2026-12-03T06:00:00Z", state: { status: "open" },
  },
  {
    rec_id: "rec-idle", rec_type: "IDLE_CLUSTER", severity: "high", title: "Cluster shared-analytics ran 140 idle hours in 7 days",
    resource_type: "CLUSTER", resource_id: "1208-061500-nwhshared", resource_name: "shared-analytics", workspace_id: "2001", owner: "ava.chen@example.com",
    evidence: { idle_running_hours_7d: 140, avg_cpu_pct: 9.5 }, est_monthly_savings: 1420,
    savings_basis: "estimate: idle hours × node DBU rate × list price × 4.3 weeks, at billed discount", action_type: "cluster_set_autotermination",
    action_params: { cluster_id: "1208-061500-nwhshared", minutes: 30 }, is_sandbox: false, state: { status: "open" },
  },
  {
    rec_id: "rec-sbx", rec_type: "WAREHOUSE_AUTOSTOP_HIGH", severity: "low", title: "Sandbox warehouse auto-stops after 30 min (10 is enough)",
    resource_type: "SQL_WAREHOUSE", resource_id: "a1b2c3d4e5f6sbx1", resource_name: "platform-command-center-sandbox-wh", owner: "ava.chen@example.com",
    evidence: { auto_stop_mins: 30, query_count_7d: 14 }, est_monthly_savings: 12, savings_basis: "estimate: idle minutes after the last query × warehouse DBU rate",
    action_type: "warehouse_set_autostop", action_params: { warehouse_id: "a1b2c3d4e5f6sbx1", auto_stop_mins: 10 }, is_sandbox: true, state: { status: "open" },
  },
  {
    rec_id: "rec-ap", rec_type: "ALL_PURPOSE_FOR_JOBS", severity: "medium", title: "finance-close-report runs on all-purpose compute",
    resource_type: "JOB", resource_id: "880044556677", resource_name: "finance-close-report", owner: "sofia.marin@example.com",
    evidence: { compute_kind: "all_purpose", runs_30d: 22 }, est_monthly_savings: 260, savings_basis: "estimate: (all-purpose − jobs) DBU rate × job DBUs",
    action_type: null, action_params: null, is_sandbox: false, state: { status: "open" },
  },
];

export const costOverview: CostOverviewData = {
  mtd: { amount: 12450.5, basis: "billed", method: null },
  mtd_list: { amount: 15183.5, basis: "list", method: null },
  discount: { amount: 2733, basis: "billed", method: "list − billed" },
  prev_period: { amount: 11200, basis: "billed", method: null },
  projected_month_end: { amount: 41800, basis: "estimate", method: "dow-seasonal linear trend, 56-day fit" },
  budgets: { count: 3, breached: 1, at_risk: 1 },
  anomalies_open: 4,
  savings_potential: { amount: 4842, basis: "estimate", method: "sum of open recommendations" },
  top_recs: recs.slice(0, 3),
  by_product: [{ product: "SQL", billed_cost: 5200 }, { product: "MODEL_SERVING", billed_cost: 3900 }, { product: "JOBS", billed_cost: 2100 }],
  trend_30d: Array.from({ length: 30 }, (_, i) => ({ date: `2026-11-${String(i + 1).padStart(2, "0")}`, billed_cost: 1300 + i * 5, list_cost: 1585 + i * 6 })),
  cloud_infra: { status: "not_available", integration_required: "AWS CUR / Azure Cost Management export" },
  by_workspace: [{ workspace_id: "2001", workspace_name: "nwh-prod", billed_cost: 8100 }, { workspace_id: "2002", workspace_name: "nwh-dev-ml", billed_cost: 4350 }],
  top_resources: [{ resource_type: "SQL_WAREHOUSE", resource_id: "a1b2c3d4e5f60001", resource_name: "nwh-bi-warehouse", billed_cost: 4100 }],
  top_identities: [{ identity: "liam.okafor@example.com", identity_type: "USER", billed_cost: 4600 }, { identity: "0a1b2c3d-1111-2222-3333-444455556666", identity_type: "SERVICE_PRINCIPAL", billed_cost: 3000 }],
  basis_legend: [{ basis: "billed", meaning: "effective cost after discounts" }, { basis: "list", meaning: "list price" }],
};

export const securityOverview: SecurityOverviewData = {
  posture_score: 72, posture_grade: "C", open_alerts: { critical: 2, high: 3, medium: 1, low: 0 }, findings: { critical: 3, high: 9, medium: 14, low: 6 },
  admins: { workspace: 12, metastore: 2, account: null, service_principal_admins: 1 }, privileged_identities: 41, dormant_privileged: 5,
  orphaned_identities: 3, broad_grants: 7, sensitive_exposures: 2, sod_violations: 4, pending_approvals: 3,
  last_snapshot: { snapshot_id: "20261209060000", collected_at: "2026-12-09T06:00:00Z" }, last_event_at: "2026-12-09T05:40:00Z",
  top_findings: [
    { finding_id: "f-crit", rule_id: "SEC-UC-002", severity: "critical", title: "PII table readable by account users", principal_name: "account users",
      securable: "main.clinical.patients", remediation_action: "uc_revoke",
      remediation_params: JSON.stringify({ securable_type: "TABLE", securable_full_name: "main.clinical.patients", principal: "account users", privileges: ["SELECT"] }), is_sandbox: false },
    { finding_id: "f-med", rule_id: "SEC-UC-003", severity: "medium", title: "Direct schema grant to a user", principal_name: "grace.kim@example.com", securable: "main.ops", remediation_action: null },
  ],
};

export const explore = (groupBy = "product"): ExploreData => ({
  group_by: groupBy,
  rows: groupBy === "product" ? [
    { key: "SQL", label: "SQL", billed_cost: 5200, list_cost: 6341, usage_quantity: 9000, share_pct: 41.8, delta_pct_vs_prev: 12.4 },
    { key: "MODEL_SERVING", label: "MODEL_SERVING", billed_cost: 3900, list_cost: 4756, usage_quantity: 47000, share_pct: 31.3, delta_pct_vs_prev: -3.1 },
  ] : [
    { key: "a1b2c3d4e5f60001", label: "nwh-bi-warehouse", resource_type: "SQL_WAREHOUSE", billed_cost: 4100, list_cost: 5000, usage_quantity: 7100, share_pct: 78.8, delta_pct_vs_prev: 8 },
    { key: "c1c2c3c4c5c60003", label: "clinical-large-wh", resource_type: "SQL_WAREHOUSE", billed_cost: 1100, list_cost: 1341, usage_quantity: 1900, share_pct: 21.2, delta_pct_vs_prev: null },
  ],
  series: [
    { date: "2026-12-01", key: "SQL", billed_cost: 170, list_cost: 207 },
    { date: "2026-12-02", key: "SQL", billed_cost: 180, list_cost: 219 },
    { date: "2026-12-01", key: "MODEL_SERVING", billed_cost: 120, list_cost: 146 },
    { date: "2026-12-02", key: "MODEL_SERVING", billed_cost: 130, list_cost: 158 },
  ],
  total: { billed_cost: 12450, list_cost: 15183 },
  unattributed: { billed_cost: 2240, share_pct: 18 },
});

export const resourceDetail: ResourceDetail = {
  inventory: { resource_key: "SQL_WAREHOUSE:a1b2c3d4e5f60001", resource_type: "SQL_WAREHOUSE", resource_id: "a1b2c3d4e5f60001", resource_name: "nwh-bi-warehouse",
    owner: "liam.okafor@example.com", state: "RUNNING", warehouse_size: "Medium", auto_stop_mins: 10, tags: JSON.stringify({ team: "bi" }), is_sandbox: false },
  utilization: { running_hours: 120, idle_running_hours: 22, query_count: 18400 },
  trend: [{ date: "2026-12-01", billed_cost: 140, list_cost: 170 }, { date: "2026-12-02", billed_cost: 150, list_cost: 183 }],
  by_identity: [{ identity: "liam.okafor@example.com", identity_type: "USER", billed_cost: 210 }],
  recs: [], alerts: [],
};

export const anomalies: Anomaly[] = [
  { anomaly_id: "an-1", usage_date: "2026-12-04", scope_type: "resource", scope_key: "ep-claims-triage", scope_label: "Serving endpoint claims-triage-llm",
    actual_cost: 1550, expected_cost: 240, mad: 19, z_score: 9.4, deviation_pct: 545.8, severity: "critical",
    top_drivers: JSON.stringify([{ key: "PREMIUM_SERVERLESS_REAL_TIME_INFERENCE_GPU_US_EAST", delta_usd: 1310 }]), detected_at: "2026-12-05T01:00:00Z" },
  { anomaly_id: "an-2", usage_date: "2026-11-27", scope_type: "identity", scope_key: "grace.kim@example.com", scope_label: "Grace Kim",
    actual_cost: 96, expected_cost: 41, mad: 3.3, z_score: 4.1, deviation_pct: 134.1, severity: "medium", top_drivers: [{ key: "1101-120000-clinadhoc", delta_usd: 55 }] },
];

export const hourly = Array.from({ length: 48 }, (_, i) => {
  const t = new Date(Date.UTC(2026, 11, 7, 0) + i * 3600_000).toISOString();
  return [
    { usage_hour: t, workspace_id: "2001", billing_origin_product: "SQL", billed_cost: 9 + (i % 5), list_cost: 11 },
    { usage_hour: t, workspace_id: "2002", billing_origin_product: "MODEL_SERVING", billed_cost: 5, list_cost: 6 },
  ];
}).flat();

export const provisioning: ProvisioningEvent[] = [
  { event_id: "ev-1", event_time: "2026-12-08T10:00:00Z", workspace_id: "2002", actor: "omar.farouk@example.com", action_name: "clusters.create",
    resource_type: "CLUSTER", resource_id: "1206-080000-gpux8", resource_name: "gpu-burst-x8", size_label: "p4d.24xlarge × 8 workers", is_gpu: true,
    est_hourly_cost: 262, is_unusual: true, is_sandbox: false },
];

export const budgets: Budget[] = [
  { budget_id: "b-estate", name: "Estate — monthly", scope_type: "account", scope_value: null, period: "month", amount_usd: 40000, thresholds: [50, 80, 100],
    owner_email: "pat.admin@example.com", version: 3, active: true,
    status: { spent_mtd: 12450, projected_month_end: 41800, pct_spent: 31.1, pct_projected: 104.5, thresholds_crossed: [], projected_breach_date: "2026-12-29", state: "at_risk" } },
  { budget_id: "b-ml", name: "ML workspace", scope_type: "workspace", scope_value: "2002", period: "month", amount_usd: 3000, thresholds: [80, 100],
    version: 1, active: true, status: { spent_mtd: 4350, projected_month_end: 9100, pct_spent: 145, pct_projected: 303, thresholds_crossed: [80, 100], state: "breached" } },
  { budget_id: "b-sql", name: "SQL product", scope_type: "product", scope_value: "SQL", period: "month", amount_usd: 20000, thresholds: [80, 100],
    version: 2, active: true, spent_mtd: 5200, projected_month_end: 15500, pct_spent: 26, pct_projected: 77.5, thresholds_crossed: [], state: "ok" },
];

export const forecast: ForecastData = {
  series: [
    ...Array.from({ length: 9 }, (_, i) => ({ date: `2026-12-${String(i + 1).padStart(2, "0")}`, actual_cost: 1380, forecast_cost: 1350, p10: 1160, p90: 1570 })),
    ...Array.from({ length: 22 }, (_, i) => ({ date: `2026-12-${String(i + 10).padStart(2, "0")}`, actual_cost: null, forecast_cost: 1360, p10: 1150, p90: 1600 })),
  ],
  month_to_date: 12450, projected_month_end: 41800, method: "dow-seasonal linear trend, 56-day fit",
};

export const inventory: InventoryRow[] = [
  { resource_key: "CLUSTER:1121-091200-gpudev", resource_type: "CLUSTER", resource_id: "1121-091200-gpudev", resource_name: "gpu-dev-a100", workspace_id: "2002",
    owner: "omar.farouk@example.com", state: "RUNNING", node_type: "p4d.24xlarge", min_workers: 1, max_workers: 2, autotermination_minutes: 0, is_gpu: true,
    billed_cost_30d: 4300, running_hours: 168, idle_running_hours: 120, avg_cpu_pct: 6 },
];

export const jobs: JobCostRow[] = [
  { job_id: "880055667788", job_name: "gl-reconciliation", run_as: "0a1b2c3d-1111-2222-3333-444455556666", compute_kind: "serverless", runs: 30, failed_runs: 9,
    billed_cost: 233, failed_run_cost: 70, avg_duration_min: 14, last_run_at: "2026-12-09T04:00:00Z" },
  { job_id: "880044556677", job_name: "finance-close-report", run_as: "sofia.marin@example.com", compute_kind: "all_purpose", runs: 22, failed_runs: 0,
    billed_cost: 640, failed_run_cost: 0, avg_duration_min: 31, last_run_at: "2026-12-09T03:00:00Z" },
];

export const chargeback = (allocation: "direct" | "proportional"): ChargebackData => ({
  rows: [
    { key: "Clinical Operations", label: "Clinical Operations", direct_billed: 4200, allocated_shared: allocation === "proportional" ? 900 : 0, total: allocation === "proportional" ? 5100 : 4200, share_pct: 41 },
    { key: "Commercial Analytics", label: "Commercial Analytics", direct_billed: 3100, allocated_shared: allocation === "proportional" ? 660 : 0, total: allocation === "proportional" ? 3760 : 3100, share_pct: 30 },
  ],
  unattributed_billed: 2240,
  method: allocation === "proportional" ? "unattributed billed cost spread by each unit's share of direct billed cost" : "direct attribution (tags + pcc.cost_mapping)",
  month: "2026-12",
});

export const labor: LaborData = {
  rows: [{ principal_name: "Liam Okafor", role: "workspace_admin", active_hours: 52, rate: 95, estimate: 4940 }, { principal_name: "Ava Chen", role: "metastore_admin", active_hours: 38, rate: 110, estimate: 4180 }],
  total: 9120, basis: "estimate", method: "15-minute admin-action buckets × 0.25 h × rate card",
  support_effort: { status: "not_available", integration_required: "ITSM (ServiceNow / Jira)" },
};
