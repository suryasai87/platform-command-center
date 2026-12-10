// Remediation workflow shapes — contracts/api.md "Remediation" + contracts/actions.md + contracts/app_store.md.
import type { Severity } from "../../lib/types";

export type Mode = "live" | "dry_run";
export type OriginType = "alert" | "finding" | "recommendation" | "certification" | "manual" | "rollback";
export type RequestStatus =
  | "draft" | "pending_approval" | "approved" | "rejected" | "cancelled" | "expired"
  | "executing" | "executed" | "failed" | "rolled_back" | "in_review" | "closed";

/** One exact API call of a plan (or its inverse). */
export interface PlanCall {
  method: string;
  path: string;
  body?: unknown;
  executor?: string | null;
  description?: string | null;
}

/** Who / what the change touches (from serving tables). Counts or lists — both are accepted. */
export interface BlastRadius {
  principals?: number | string[] | null;
  objects?: number | string[] | null;
  summary?: string | null;
}

/** The ONE canonical plan (`plan(action_type, params)`): backs the preview and the execution. */
export interface Plan {
  calls: PlanCall[];
  rollback: PlanCall[];
  cli: string[];
  blast_radius: BlastRadius | null;
  risk: Severity;
  mode: Mode;
  scope_reason: string | null;
  executor?: string | null;
}

export interface PreviewResponse { plan: Plan }

export interface RemediationRequest {
  request_id: string;
  origin_type: OriginType | string;
  origin_id: string | null;
  action_type: string;
  params: Record<string, unknown>;
  target_key: string | null;
  risk: Severity;
  mode: Mode;
  scope_reason: string | null;
  plan: Plan | null;
  plan_hash?: string | null;
  status: RequestStatus | string;
  requested_by: string;
  requested_at: string;
  reason: string | null;
  version?: number;
  executed_at?: string | null;
  result?: unknown;
  rollback_of?: string | null;
  rolled_back_by?: string | null;
  stale?: boolean;
  updated_at?: string | null;
  job_run_id?: string | number | null;
  /** some list rows carry the domain of the action */
  domain?: string | null;
}

export interface Approval {
  approval_id: string;
  request_id: string;
  approver: string;
  decision: "approve" | "reject" | string;
  reason: string | null;
  break_glass: boolean;
  at: string;
}

export interface ExecutionLogRow {
  log_id: string;
  request_id: string;
  executor: "app_sp" | "privileged_job" | "dry_run" | string;
  step: string | null;
  method: string | null;
  path: string | null;
  body?: unknown;
  status_code: number | null;
  response?: unknown;
  latency_ms: number | null;
  at: string;
  job_run_id?: string | number | null;
}

export interface AuditRow {
  seq: number;
  at: string;
  actor: string;
  actor_roles?: string[] | null;
  action: string;
  subject_type: string | null;
  subject_id: string | null;
  detail?: unknown;
  ip?: string | null;
  user_agent?: string | null;
  prev_hash?: string | null;
  hash?: string | null;
}

export interface RequestCan { approve: boolean; reject: boolean; cancel: boolean; execute: boolean; rollback: boolean }

export interface ApprovalRule { approvals_required: number; allow_break_glass: boolean; allow_self: boolean; satisfied: boolean }

export interface RequestDetail {
  request: RemediationRequest;
  approvals: Approval[];
  execution_log: ExecutionLogRow[];
  audit: AuditRow[];
  can: RequestCan;
  approval_rule: ApprovalRule | null;
}

export interface ExecutePreview { plan: Plan; token: string; expires_at: string; mode: Mode }

/** GET /api/remediation/actions item. */
export interface ActionInfo {
  action_type: string;
  domain: "security" | "cost" | "both" | string;
  label: string;
  params_schema?: unknown;
  default_risk: Severity;
  executor: string;
  live_capable: boolean;
  rollback_action: string | null;
}

export interface ReviewItem {
  review_id: string;
  subject_type: string;
  subject_id: string;
  queue: "security" | "finops" | string;
  note: string | null;
  opened_by: string;
  opened_at: string;
  status: "open" | "closed" | string;
  closed_by?: string | null;
  closed_at?: string | null;
  outcome?: string | null;
}
