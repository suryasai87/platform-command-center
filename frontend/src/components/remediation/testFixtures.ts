// Contract-shaped fixtures for remediation tests (imported by page tests too). Test-only — not imported by app code.
import type { Plan, RemediationRequest, RequestDetail } from "./types";

export const dryPlan: Plan = {
  calls: [{ method: "PATCH", path: "/api/2.1/unity-catalog/permissions/table/main.sales.orders", body: { changes: [{ principal: "users", remove: ["SELECT"] }] } }],
  rollback: [{ method: "PATCH", path: "/api/2.1/unity-catalog/permissions/table/main.sales.orders", body: { changes: [{ principal: "users", add: ["SELECT"] }] } }],
  cli: ["databricks grants update table main.sales.orders --json '{\"changes\":[{\"principal\":\"users\",\"remove\":[\"SELECT\"]}]}'"],
  blast_radius: { principals: 812, objects: 1, summary: "812 members of `users` lose SELECT on main.sales.orders" },
  risk: "high", mode: "dry_run", scope_reason: "target is not in the sandbox ownership ledger",
};
export const livePlan: Plan = { ...dryPlan, mode: "live", risk: "critical", scope_reason: "sandbox ledger object UC_TABLE:hls.platform_cc_sandbox.patients_pii_demo; execution_mode=sandbox_live" };

export function requestFixture(over: Partial<RemediationRequest> = {}): RemediationRequest {
  return {
    request_id: "req0001", origin_type: "finding", origin_id: "f123", action_type: "uc_revoke",
    params: { securable_type: "TABLE", securable_full_name: "main.sales.orders", principal: "users", privileges: ["SELECT"] },
    target_key: "TABLE:main.sales.orders:users", risk: "high", mode: "dry_run", scope_reason: dryPlan.scope_reason, plan: dryPlan,
    status: "pending_approval", requested_by: "sam.sec@example.com", requested_at: "2026-12-09T05:00:00Z", reason: "least privilege",
    executed_at: null, result: null, rollback_of: null, rolled_back_by: null, stale: false, ...over,
  };
}

export function detailFixture(req: RemediationRequest, over: Partial<RequestDetail> = {}): RequestDetail {
  return {
    request: req, approvals: [], execution_log: [],
    audit: [{ seq: 41, at: "2026-12-09T05:00:00Z", actor: req.requested_by, action: "request.create", subject_type: "request", subject_id: req.request_id, hash: "ab".repeat(32), prev_hash: "cd".repeat(32) }],
    can: { approve: true, reject: true, cancel: false, execute: false, rollback: false },
    approval_rule: { approvals_required: 1, allow_break_glass: false, allow_self: false, satisfied: false }, ...over,
  };
}

