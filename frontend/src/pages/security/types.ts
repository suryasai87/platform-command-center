// Security / alerts / certification / audit shapes — contracts/api.md + contracts/data_contract.md + app_store.md.
import type { PermissionStep, Severity } from "../../lib/types";
import type { RemediationRequest } from "../../components/remediation";

export type PathValue = PermissionStep[] | string | null;

export interface ListData<T> { items: T[]; total?: number; facets?: Record<string, Record<string, number>> }

export interface FindingState { status: string; note: string | null; updated_by: string | null; updated_at: string | null; request_id: string | null; expires_at?: string | null }

export interface Finding {
  finding_id: string;
  rule_id: string;
  category: string;
  severity: Severity;
  title: string;
  principal_key: string | null;
  principal_type: string | null;
  principal_name: string | null;
  securable_type: string | null;
  securable: string | null;
  privilege: string | null;
  permission_path: PathValue;
  evidence: unknown;
  recommendation: string | null;
  remediation_action: string | null;
  remediation_params: unknown;
  is_sandbox: boolean;
  control_refs: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  state?: FindingState | null;
}

export interface CoverageRow {
  source_key: string;
  domain: string;
  label: string;
  status: "live" | "partial" | "not_available" | string;
  detail: string | null;
  row_count: number | null;
  last_collected_at: string | null;
  integration_required: string | null;
  docs_url?: string | null;
}

export interface SecurityOverview {
  posture_score: number | null;
  posture_grade: string | null;
  open_alerts: Partial<Record<Severity, number>>;
  findings: Partial<Record<Severity, number>>;
  admins: { workspace: number | null; metastore: number | null; account: number | null; service_principal_admins: number | null };
  privileged_identities: number | null;
  dormant_privileged: number | null;
  orphaned_identities: number | null;
  broad_grants: number | null;
  sensitive_exposures: number | null;
  sod_violations: number | null;
  pending_approvals: number | null;
  last_snapshot: { snapshot_id: string; collected_at: string } | null;
  last_event_at: string | null;
  top_findings: Finding[];
  findings_by_category?: ({ category: string } & Partial<Record<Severity, number>>)[];
  findings_trend?: ({ snapshot_id: string; collected_at: string; total?: number | null } & Partial<Record<Severity, number | null>>)[];
  privileged_trend?: { snapshot_id: string; collected_at: string; workspace_admins: number | null; privileged: number | null }[];
  posture_method?: string | null;
  dormant_threshold_days?: number | null;
  sandbox_findings?: number | null;
  coverage?: CoverageRow[];
}

export interface Principal {
  principal_key: string;
  principal_type: string;
  scim_id?: string | null;
  name: string;
  display_name: string | null;
  application_id?: string | null;
  active: boolean | null;
  source: string | null;
  entitlements?: unknown;
  is_workspace_admin: boolean | null;
  is_metastore_admin: boolean | null;
  is_account_admin: boolean | null;
  group_count: number | null;
  direct_grant_count: number | null;
  owned_object_count: number | null;
  privilege_tier: string | null;
  last_activity_at: string | null;
  dormant_days: number | null;
  risk_score: number | null;
}

export interface ActivityRow { principal_key: string; last_activity_at: string | null; last_action: string | null; events_30d: number | null; active_days_30d: number | null; last_login_at: string | null; last_query_at: string | null }

export interface SodRow { finding_id?: string; state?: FindingState | null; description?: string | null; rule_id: string; rule_name: string; severity: Severity; principal_key: string; principal_name: string; capability_a: string; source_a: string; capability_b: string; source_b: string }

export interface ChangeRow {
  at: string;
  kind: "snapshot_diff" | "audit_event" | string;
  change_type?: string | null;
  change_kind?: string | null;
  principal: string | null;
  principal_key?: string | null;
  securable_type: string | null;
  securable: string | null;
  privilege?: string | null;
  privileges?: string | string[] | { added?: string[]; removed?: string[] } | null;
  action_name?: string | null;
  status_code?: number | null;
  actor: string | null;
  event_id?: string | null;
  change_id?: string | null;
  is_sensitive: boolean;
  is_sandbox: boolean;
  domain?: string | null;
}

export interface Alert {
  alert_id: string;
  category: "security" | "cost" | string;
  rule_id: string | null;
  severity: Severity;
  title: string;
  identity: string | null;
  identity_type: string | null;
  resource_type: string | null;
  resource: string | null;
  privilege: string | null;
  granting_actor: string | null;
  event_time: string | null;
  detected_at: string;
  source: string;
  permission_source: string | null;
  risk_class: string | null;
  impact: string | null;
  evidence?: unknown;
  status: string;
  assignee: string | null;
  request_id: string | null;
  is_sandbox: boolean;
  updated_at?: string | null;
}

export interface AlertEvent { alert_id?: string; at: string; actor: string | null; kind: string; detail: unknown }

export interface PrivilegeEvent {
  event_id: string;
  event_time: string;
  service_name: string;
  action_name: string;
  actor: string | null;
  actor_type?: string | null;
  target_principal: string | null;
  securable_type: string | null;
  securable: string | null;
  privileges_added?: unknown;
  privileges_removed?: unknown;
  change_kind: string;
  is_sensitive: boolean;
  status_code?: number | null;
  source_ip?: string | null;
  is_sandbox?: boolean;
}

export interface PermChange {
  change_id: string;
  detected_at: string;
  change_type: string;
  domain: string;
  principal_key: string | null;
  principal_name: string | null;
  securable_type: string | null;
  securable: string | null;
  privilege: string | null;
  actor: string | null;
  event_time: string | null;
  is_sensitive: boolean;
  is_sandbox: boolean;
}

export interface SuggestedAction { action_type: string; params: Record<string, unknown>; label: string; mode: "live" | "dry_run" }

export interface AlertDetail {
  alert: Alert;
  events: AlertEvent[];
  request: RemediationRequest | null;
  related: { privilege_events?: PrivilegeEvent[]; perm_changes?: PermChange[]; principal_url?: string | null; securable_url?: string | null };
  suggested_actions: SuggestedAction[];
}

export interface PollerInfo { status: string; last_run_at: string | null; last_ok_at: string | null; interval_s: number | null; last_error?: string | null; leader?: string | null }

export interface AlertsSummaryData {
  open: number;
  critical: number;
  by_severity: Partial<Record<Severity, number>>;
  latest_at: string | null;
  poller: PollerInfo | null;
}

export interface PrivilegedRow {
  priv_key: string;
  principal_key: string;
  principal_type: string;
  principal_name: string;
  privilege_kind: string;
  target_type: string | null;
  target: string | null;
  source: string | null;
  path: PathValue;
  last_activity_at: string | null;
  dormant_days: number | null;
  granted_at: string | null;
  granted_by: string | null;
  is_sandbox: boolean;
}

export interface Campaign {
  campaign_id: string;
  name: string;
  scope: Record<string, unknown> | null;
  created_by: string;
  created_at: string;
  due_at: string | null;
  status: "draft" | "active" | "closed" | string;
  item_count: number | null;
  decided_count: number | null;
  reviewer?: string | null;
  progress?: CampaignProgress | null;
}

export interface CampaignProgress { total: number; decided: number; keep: number; revoke: number; modify: number; pending: number }

export interface CertItem {
  item_id: string;
  campaign_id: string;
  principal_key: string;
  principal_name: string | null;
  securable_type: string | null;
  securable: string | null;
  privilege: string | null;
  path: PathValue;
  reviewer: string | null;
  decision: "pending" | "keep" | "revoke" | "modify" | string;
  decided_by: string | null;
  decided_at: string | null;
  comment: string | null;
  request_id: string | null;
}

export interface CampaignDetail { campaign: Campaign; items: CertItem[]; progress: CampaignProgress }

export interface Snapshot { snapshot_id: string; collected_at: string; finished_at: string | null; duration_s: number | null; counts: unknown; status: string; notes: string | null; collected_by?: string | null }

export interface DiffData { added: number; removed: number; items: Record<string, unknown>[] }

export interface ComplianceControl {
  framework: string;
  control_id: string;
  title: string;
  status: "pass" | "fail" | "partial" | "not_assessed" | string;
  rationale: string | null;
  evidence: Record<string, unknown> | null;
  finding_ids: string[];
}

export interface ComplianceData { frameworks: string[]; controls: ComplianceControl[]; summary: { pass: number; fail: number; partial: number; not_assessed: number } }

export interface AccessRow {
  domain: "uc" | "workspace" | string;
  securable_type: string;
  securable: string;
  privilege: string;
  via: "direct" | "group" | "inherited" | "owner" | "admin" | string;
  path: PathValue;
  grant_key?: string | null;
  acl_key?: string | null;
  is_sensitive: boolean;
  is_sandbox: boolean;
  object_id?: string | null;
  object_name?: string | null;
  inherited_from?: string | null;
  group?: string | null;
  /** group (or self) that actually holds the grant */
  holder?: string | null;
  holder_name?: string | null;
  detail?: string | null;
  source?: string | null;
}

export interface PrincipalProfile {
  principal: Principal;
  groups: { group_key: string; group_name: string; depth: number; path: unknown }[];
  entitlements: { value: string; via: string | null }[];
  admin_roles: { kind: string; source: string | null; path: PathValue }[];
  capabilities: { capability: string; source: string | null }[];
  owned: { type: string; name: string; object_id?: string | null; domain?: string | null }[];
  findings: Finding[];
  sod_violations: SodRow[];
  activity: ActivityRow | null;
  recent_changes: Record<string, unknown>[];
  open_alerts: Alert[];
}

export interface GrantRow {
  grant_key?: string;
  securable_type: string;
  securable_full_name?: string;
  securable?: string;
  via?: string | null;
  grantee: string;
  principal_key: string | null;
  grantee_type: string | null;
  privilege: string;
  is_ownership?: boolean;
  inherited_from: string | null;
  grantor?: string | null;
  is_sensitive: boolean;
  is_broad_grantee?: boolean;
  is_sandbox: boolean;
  // workspace ACL rows
  object_type?: string;
  object_id?: string;
  principal_name?: string;
  permission_level?: string;
}

export interface SecurableRow { domain?: string; label?: string | null; object_id?: string | null; securable_type: string; securable: string; owner: string | null; grant_count: number | null; sensitive_grant_count: number | null; data_sensitivity: string | null; is_sandbox: boolean }

export interface SecurableAccess {
  securable: { type: string; name: string; object_id?: string | null; domain?: string | null; owner: string | null; data_sensitivity: string | null; is_sandbox: boolean; found?: boolean; ancestors?: { type: string; name: string }[] };
  owners: (string | { principal_key?: string; name?: string; owner?: string; of?: string; via?: string })[];
  direct: GrantRow[];
  inherited: GrantRow[];
  effective_principals: {
    total_estimate: number | null;
    basis?: string | null;
    groups: { group: string; group_key?: string; members: number | null; members_basis?: string | null; privilege: string; via: string }[];
    users_sample: { principal_key: string; name: string; privilege: string; via: string; path: PathValue }[];
  };
  privileged_holders: Record<string, unknown>[];
  findings: Finding[];
  recent_changes: Record<string, unknown>[];
}
