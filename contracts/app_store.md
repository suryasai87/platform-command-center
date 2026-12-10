# App store — Lakebase schema `pcc` (owned by the app service principal)

Created by the app's migrations on startup (`app/backend/core/migrations.py`, idempotent, numbered files
`app/backend/core/migrations/NNN_*.sql`). The app SP owns every object. The collector (deployer) only READS
`pcc.monitored_workspace` (read_config task) — migration 001 grants `USAGE` on schema `pcc` + `SELECT` on that table
to `PUBLIC`-less role `pcc_collector_reader` (NOLOGIN) and grant_app adds the deployer to it. The executor job
(deployer) reads `pcc.remediation_request` the same way (`SELECT` via `pcc_collector_reader`); it never writes —
the app records the executor's result.

All timestamps `timestamptz`, ids `text` (uuid4 hex) unless stated. Every mutable table has `version int` for
optimistic checks and `updated_at`.

## Identity & roles
- `app_role_grant(email, role, granted_by, granted_at, reason, revoked_by, revoked_at, revoke_reason)` — partial
  UNIQUE `(lower(email), role) WHERE revoked_at IS NULL`. Effective roles = bootstrap env (`PCC_PLATFORM_ADMINS` →
  `platform_admin`) ∪ active rows; anyone else signed in = `viewer`. Bootstrap admins cannot be revoked in-app; the
  last `platform_admin` cannot be removed; every change is audited with a required reason.
- `user_seen(email, display_name, first_seen_at, last_seen_at)` — feeds the "add role" picker.

## Configuration (admin-editable, all audited)
- `monitored_workspace(workspace_id PK, workspace_name, added_by, added_at, enabled bool, note)` — seeded with the
  collector's own workspace.
- `policy(key PK, value jsonb, updated_by, updated_at, version)` — keys: `sensitive_privileges`,
  `broad_grantees`, `dormant_days`, `max_workspace_admins`, `alert_rules` (which privilege_events/diffs raise
  alerts at which severity), `cost_alert_thresholds`, `fast_lane_interval_s` (default 120).
- `approval_policy(risk PK, approvals_required int, allow_break_glass bool, allow_self bool)` — defaults per
  `contracts/actions.md`.
- `sod_rule(rule_id PK, name, capability_a, capability_b, severity, enabled, description, version)` — seeded:
  WORKSPACE_ADMIN×METASTORE_ADMIN (high), GRANT_MANAGER×AUDIT_READER (high: can grant and erase evidence trail
  visibility), JOB_MANAGER×SECRET_MANAGER (medium), EXTERNAL_DATA_ADMIN×GRANT_MANAGER (high),
  PROD_DATA_WRITER×WORKSPACE_ADMIN (medium), BILLING_READER×COMPUTE_CREATOR (low — informational).
- `watch_item(watch_id PK, kind, target_type, target, label, added_by, added_at, enabled)` — fast-lane poll list;
  kinds: `uc_permissions` (securable), `ws_acl` (object_type/id), `group_members` (group), `sp_entitlements` (all SPs),
  `admins_group`. Seeded: admins group, all-SP entitlements, every sandbox ledger object, the monitored catalog(s).
- `budget(budget_id PK, name, scope_type (account|workspace|business_unit|team|product|tag), scope_value,
  period (month), amount_usd numeric, thresholds jsonb default [50,80,100], owner_email, created_by, version, active)`.
- `cost_mapping(mapping_id PK, kind (workspace_bu|workspace_env|tag_alias), key, value, updated_by)`.
- `rate_card(role PK, hourly_rate_usd numeric, currency, source_note, updated_by)` — labour estimate inputs.
- `notification_channel(channel_id PK, kind (in_app|email|slack_webhook), target, enabled, secret_ref, created_by)`
  — email/slack are "integration required" until a target + secret is configured; `in_app` is always on.

## Alerts (near-real-time)
- `alert(alert_id PK, dedupe_key UNIQUE, category (security|cost), rule_id, severity, title, identity,
  identity_type, resource_type, resource, privilege, granting_actor, event_time, detected_at, source
  (fast_lane|audit|snapshot_diff|cost_rule|budget|provisioning), permission_source (direct | via group X | ownership |
  admin role), risk_class, impact (text), evidence jsonb, status (open|acknowledged|in_review|remediating|remediated|
  dismissed|false_positive), assignee, request_id, is_sandbox, version, updated_at)`.
  Partial index on `(status) WHERE status IN ('open','acknowledged','in_review','remediating')`.
- `alert_event(alert_id, at, actor, kind (created|enriched|status|comment|linked_request|notified), detail jsonb)`.
- `fast_lane_state(watch_id PK, fingerprint, state jsonb, polled_at, error)` + `poller_status(name PK, last_run_at,
  last_ok_at, last_error, runs, leader)` — leader election via `pg_try_advisory_lock`.
- `notification(notification_id, alert_id, channel_id, at, status, error)`.

## Remediation workflow (contracts/actions.md)
- `remediation_request(request_id PK, origin_type (alert|finding|recommendation|certification|manual|rollback),
  origin_id, action_type, params jsonb, target_key, risk, mode (live|dry_run), scope_reason, plan jsonb (calls,
  rollback, blast_radius, cli), plan_hash, status, requested_by, requested_at, reason, version, executed_at,
  result jsonb, rollback_of, rolled_back_by, stale bool, updated_at)`.
  Partial UNIQUE `(target_key, action_type) WHERE status IN ('draft','pending_approval','approved','executing')`
  — one active request per target+action.
- `approval(approval_id PK, request_id, approver, decision (approve|reject), reason, break_glass bool, at)` —
  UNIQUE `(request_id, approver)`; CHECK approver ≠ requester unless break_glass or policy allow_self.
- `action_token(jti PK, request_id, actor, plan_hash, issued_at, expires_at, used_at, result jsonb)` — partial
  UNIQUE `(request_id) WHERE used_at IS NOT NULL` (one execution per request).
- `execution_log(log_id PK, request_id, executor (app_sp|privileged_job|dry_run), step, method, path, body jsonb,
  status_code, response jsonb, latency_ms, at, job_run_id)`.
- `review_item(review_id PK, subject_type, subject_id, queue (security|finops), note, opened_by, opened_at,
  status (open|closed), closed_by, closed_at, outcome)` — submit_for_review + break-glass post-hoc reviews.

## Access certification
- `cert_campaign(campaign_id PK, name, scope jsonb (securable prefix / privilege tier / principal type), created_by,
  created_at, due_at, status (draft|active|closed), item_count, decided_count)`.
- `cert_item(item_id PK, campaign_id, principal_key, principal_name, securable_type, securable, privilege, path,
  reviewer, decision (pending|keep|revoke|modify), decided_by, decided_at, comment, request_id)` — a `revoke`
  decision creates a remediation request (origin `certification`).

## Audit trail (tamper-evident)
- `audit_log(seq bigserial PK, at, actor, actor_roles text[], action, subject_type, subject_id, detail jsonb,
  ip, user_agent, prev_hash, hash)` — `hash = sha256(prev_hash || canonical_json(row without hash))`; inserts are
  serialized with `pg_advisory_xact_lock`; UPDATE/DELETE revoked from everyone (trigger raises). `GET
  /api/audit/verify` recomputes the chain.

## Misc
- `finding_state(finding_id PK, status (open|accepted_risk|in_review|remediating|remediated|false_positive),
  note, updated_by, updated_at, request_id, expires_at)` — overlays collector findings without changing them.
- `rec_state(rec_id PK, status, note, updated_by, updated_at, request_id)` — same for optimisation recs.
- `export_log(export_id, at, actor, kind, filters jsonb, row_count)` — every export is evidence.
