// Contract-shaped fixtures for the security / remediation / audit page tests (test-only; not imported by app code).
import type { AccessRow, Alert, AlertDetail, CampaignDetail, ComplianceData, Finding, PrincipalProfile, PrivilegedRow, SecurableAccess, SecurityOverview } from "./types";

export const PATH = JSON.stringify([{ kind: "principal", label: "pcc-sandbox-contractor-bot" }, { kind: "grant", label: "SELECT" }, { kind: "object", label: "platform_cc_sandbox.patients_pii_demo" }]);

export function finding(over: Partial<Finding> = {}): Finding {
  return {
    finding_id: "f1a2b3c4d5", rule_id: "SEC-UC-002", category: "SENSITIVE_EXPOSURE", severity: "critical", title: "PII table readable by account users",
    principal_key: "GROUP:account users", principal_type: "GROUP", principal_name: "account users", securable_type: "TABLE", securable: "main.claims.members",
    privilege: "SELECT", permission_path: JSON.stringify([{ kind: "group", label: "account users" }, { kind: "inherit", label: "inherited from main" }, { kind: "grant", label: "SELECT" }]),
    evidence: JSON.stringify({ pii_columns: 4, classes: ["email", "ssn"] }), recommendation: "Revoke SELECT from account users; grant to a scoped group.",
    remediation_action: "uc_revoke", remediation_params: JSON.stringify({ securable_type: "CATALOG", securable_full_name: "main", principal: "account users", privileges: ["SELECT"] }),
    is_sandbox: false, control_refs: "SOC 2 CC6.1 · HIPAA 164.308(a)(4)", first_seen_at: "2026-11-20T06:00:00Z", last_seen_at: "2026-12-08T06:00:00Z",
    state: { status: "open", note: null, updated_by: null, updated_at: null, request_id: null }, ...over,
  };
}

export function overview(over: Partial<SecurityOverview> = {}): SecurityOverview {
  return {
    posture_score: 62, posture_grade: "C", open_alerts: { critical: 2, high: 3, medium: 1, low: 0 }, findings: { critical: 3, high: 8, medium: 6, low: 5 },
    admins: { workspace: 12, metastore: 2, account: null, service_principal_admins: 1 }, privileged_identities: 27, dormant_privileged: 4, orphaned_identities: 3,
    broad_grants: 5, sensitive_exposures: 2, sod_violations: 3, pending_approvals: 2, last_snapshot: { snapshot_id: "20261208060000", collected_at: "2026-12-08T06:00:00Z" },
    last_event_at: "2026-12-08T05:40:00Z", top_findings: [finding(), finding({ finding_id: "f2", rule_id: "SEC-ADM-001", severity: "high", title: "12 workspace admins (policy maximum is 10)", remediation_action: null, remediation_params: null })],
    findings_by_category: [{ category: "EXCESSIVE_ACCESS", critical: 1, high: 3, medium: 2, low: 0 }, { category: "SENSITIVE_EXPOSURE", critical: 2, high: 0, medium: 0, low: 0 }],
    findings_trend: [{ snapshot_id: "a", collected_at: "2026-12-06T06:00:00Z", critical: 2, high: 7, medium: 6, low: 5 }, { snapshot_id: "b", collected_at: "2026-12-08T06:00:00Z", critical: 3, high: 8, medium: 6, low: 5 }],
    privileged_trend: [{ snapshot_id: "a", collected_at: "2026-12-06T06:00:00Z", workspace_admins: 11, privileged: 25 }, { snapshot_id: "b", collected_at: "2026-12-08T06:00:00Z", workspace_admins: 12, privileged: 27 }],
    coverage: [
      { source_key: "scim_workspace", domain: "security", label: "Workspace SCIM", status: "live", detail: "Collector workspace only", row_count: 47, last_collected_at: "2026-12-08T06:00:00Z", integration_required: null },
      { source_key: "account_admins", domain: "security", label: "Account admins", status: "not_available", detail: null, row_count: null, last_collected_at: null, integration_required: "account-level service principal" },
    ],
    ...over,
  };
}

export function alert(over: Partial<Alert> = {}): Alert {
  return {
    alert_id: "al-001", category: "security", rule_id: "ALR-UC-MANAGE", severity: "critical", title: "MANAGE granted on PII table to contractor bot",
    identity: "SP:3c00cb6d-70a8", identity_type: "SERVICE_PRINCIPAL", resource_type: "TABLE", resource: "hls.platform_cc_sandbox.patients_pii_demo", privilege: "MANAGE",
    granting_actor: null, event_time: null, detected_at: "2026-12-09T06:01:00Z", source: "fast_lane", permission_source: "direct", risk_class: "privilege_escalation",
    impact: "The contractor bot can grant itself or others any privilege on PII.", status: "open", assignee: null, request_id: null, is_sandbox: true, ...over,
  };
}

export function alertDetail(over: Partial<AlertDetail> = {}): AlertDetail {
  return {
    alert: { ...alert(), evidence: { before: ["SELECT"], after: ["SELECT", "MANAGE"], watch_id: "w-sbx-1" } },
    events: [{ at: "2026-12-09T06:01:00Z", actor: "poller", kind: "created", detail: { source: "fast_lane" } }],
    request: null,
    related: { privilege_events: [{ event_id: "ev1", event_time: "2026-12-09T06:00:30Z", service_name: "unityCatalog", action_name: "updatePermissions", actor: "app-sp", target_principal: "contractor-bot", securable_type: "TABLE", securable: "hls.platform_cc_sandbox.patients_pii_demo", change_kind: "GRANT", is_sensitive: true }], perm_changes: [] },
    suggested_actions: [{ action_type: "uc_revoke", params: { securable_type: "TABLE", securable_full_name: "hls.platform_cc_sandbox.patients_pii_demo", principal: "3c00cb6d-70a8", privileges: ["MANAGE"] }, label: "Revoke MANAGE", mode: "live" }],
    ...over,
  };
}

export function profile(): PrincipalProfile {
  return {
    principal: { principal_key: "USER:ava.chen@example.com", principal_type: "USER", name: "ava.chen@example.com", display_name: "Ava Chen", active: true, source: "workspace_scim",
      is_workspace_admin: true, is_metastore_admin: false, is_account_admin: null, group_count: 3, direct_grant_count: 2, owned_object_count: 1, privilege_tier: "admin",
      last_activity_at: "2026-12-07T06:00:00Z", dormant_days: 1, risk_score: 40 },
    groups: [{ group_key: "GROUP:data-eng", group_name: "data-eng", depth: 1, path: '["data-eng"]' }, { group_key: "GROUP:all-analysts", group_name: "all-analysts", depth: 2, path: '["data-eng","all-analysts"]' }],
    entitlements: [{ value: "allow-cluster-create", via: "admins" }], admin_roles: [{ kind: "WORKSPACE_ADMIN", source: "member of admins", path: null }],
    capabilities: [{ capability: "WORKSPACE_ADMIN", source: "admins" }], owned: [{ type: "CATALOG", name: "main" }], findings: [finding()], sod_violations: [],
    activity: { principal_key: "USER:ava.chen@example.com", last_activity_at: "2026-12-07T06:00:00Z", last_action: "unityCatalog.getTable", events_30d: 40, active_days_30d: 3, last_login_at: "2026-12-07T05:00:00Z", last_query_at: null },
    recent_changes: [], open_alerts: [],
  };
}

export const accessRows: AccessRow[] = [
  { domain: "uc", securable_type: "TABLE", securable: "main.sales.orders", privilege: "SELECT", via: "direct", path: JSON.stringify([{ kind: "principal", label: "Ava Chen" }, { kind: "grant", label: "SELECT" }]), grant_key: "g1", is_sensitive: false, is_sandbox: false },
  { domain: "uc", securable_type: "SCHEMA", securable: "main.claims", privilege: "MODIFY", via: "group", path: JSON.stringify([{ kind: "principal", label: "Ava Chen" }, { kind: "group", label: "data-eng" }, { kind: "group", label: "all-analysts" }, { kind: "grant", label: "MODIFY" }]), grant_key: "g2", is_sensitive: false, is_sandbox: false },
  { domain: "uc", securable_type: "TABLE", securable: "main.claims.members", privilege: "SELECT", via: "inherited", inherited_from: "main", path: JSON.stringify([{ kind: "principal", label: "Ava Chen" }, { kind: "inherit", label: "inherited from main" }]), grant_key: "g3", is_sensitive: false, is_sandbox: false },
  { domain: "workspace", securable_type: "sql_warehouse", securable: "wh-123", object_id: "wh-123", object_name: "shared-wh", privilege: "CAN_MANAGE", via: "direct", path: null, acl_key: "a1", is_sensitive: true, is_sandbox: true },
];

export function securableAccess(): SecurableAccess {
  return {
    securable: { type: "TABLE", name: "main.claims.members", owner: "ava.chen@example.com", data_sensitivity: "pii", is_sandbox: false },
    owners: [{ principal_key: "USER:ava.chen@example.com", name: "Ava Chen" }],
    direct: [{ grant_key: "d1", securable_type: "TABLE", securable_full_name: "main.claims.members", grantee: "claims-analysts", principal_key: "GROUP:claims-analysts", grantee_type: "GROUP", privilege: "SELECT", inherited_from: null, is_sensitive: false, is_sandbox: false }],
    inherited: [{ grant_key: "i1", securable_type: "TABLE", securable_full_name: "main.claims.members", grantee: "account users", principal_key: "GROUP:account users", grantee_type: "GROUP", privilege: "SELECT", inherited_from: "main", is_sensitive: false, is_broad_grantee: true, is_sandbox: false }],
    effective_principals: { total_estimate: 8939, groups: [{ group: "account users", members: 8939, privilege: "SELECT", via: "inherited" }], users_sample: [{ principal_key: "USER:bo@example.com", name: "Bo", privilege: "SELECT", via: "group", path: JSON.stringify([{ kind: "principal", label: "Bo" }, { kind: "group", label: "claims-analysts" }]) }] },
    privileged_holders: [], findings: [finding()], recent_changes: [],
  };
}

export function privileged(over: Partial<PrivilegedRow> = {}): PrivilegedRow {
  return {
    priv_key: "p1", principal_key: "USER:ethan@example.com", principal_type: "USER", principal_name: "Ethan Brooks", privilege_kind: "WORKSPACE_ADMIN", target_type: "WORKSPACE", target: "7001",
    source: "direct", path: JSON.stringify([{ kind: "principal", label: "Ethan Brooks" }, { kind: "admin", label: "workspace admins" }]), last_activity_at: "2026-11-01T00:00:00Z",
    dormant_days: 38, granted_at: null, granted_by: null, is_sandbox: false, ...over,
  };
}

export function campaignDetail(status = "active"): CampaignDetail {
  return {
    campaign: { campaign_id: "c1", name: "Q4 privileged review", scope: { privileged_only: true }, created_by: "pat.admin@example.com", created_at: "2026-12-01T00:00:00Z", due_at: "2026-12-20T00:00:00Z", status, item_count: 2, decided_count: 1 },
    items: [
      { item_id: "i1", campaign_id: "c1", principal_key: "USER:ethan@example.com", principal_name: "Ethan Brooks", securable_type: "WORKSPACE", securable: "7001", privilege: "WORKSPACE_ADMIN", path: null, reviewer: null, decision: "pending", decided_by: null, decided_at: null, comment: null, request_id: null },
      { item_id: "i2", campaign_id: "c1", principal_key: "USER:mia@example.com", principal_name: "Mia Haddad", securable_type: "CATALOG", securable: "main", privilege: "MANAGE", path: null, reviewer: null, decision: "keep", decided_by: "pat.admin@example.com", decided_at: "2026-12-05T00:00:00Z", comment: "on-call owner", request_id: null },
    ],
    progress: { total: 2, decided: 1, keep: 1, revoke: 0, modify: 0, pending: 1 },
  };
}

export function compliance(): ComplianceData {
  return {
    frameworks: ["SOC 2", "ISO 27001", "NIST 800-53", "HIPAA"],
    controls: [
      { framework: "SOC 2", control_id: "CC6.1", title: "Logical access security", status: "fail", rationale: "2 critical sensitive-exposure findings open", evidence: { open_findings: 2 }, finding_ids: ["f1a2b3c4d5"] },
      { framework: "SOC 2", control_id: "CC6.2", title: "Access reviews", status: "pass", rationale: "1 campaign completed in 90 d", evidence: { campaigns_completed_90d: 1 }, finding_ids: [] },
      { framework: "HIPAA", control_id: "164.312(b)", title: "Audit controls", status: "partial", rationale: "Chain verified; IdP logs not integrated", evidence: { audit_chain_verified: true }, finding_ids: [] },
      { framework: "NIST 800-53", control_id: "AC-5", title: "Separation of duties", status: "not_assessed", rationale: null, evidence: null, finding_ids: [] },
    ],
    summary: { pass: 1, fail: 1, partial: 1, not_assessed: 1 },
  };
}
