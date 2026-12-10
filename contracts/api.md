# API contract — backend ↔ frontend

Conventions
- Write endpoints must NOT use `Depends(require_roles)` (it answers 403 before 400): validate the body first, then `core.writes.guard_write(user, roles=...)`.
- Every **GET** returns the envelope `{"source": "lakebase"|"warehouse"|"synthetic"|"live", "as_of": iso|null,
  "degraded_reason": str|null, "data": …}` and NEVER answers 5xx (empty labelled data instead). `live` = read straight
  from a Databricks API at request time (e.g. user picker, job status).
- Lists: `data = {"items": [...], "total": n, "facets": {...}?}`; query params `q`, `limit` (default 100, max 1000),
  `offset`, `sort` (`col` or `-col`) where it makes sense.
- **Writes** (POST/PUT/DELETE) return the written object (no envelope) or `{detail, code}` with 400 (validation) →
  503 (kiosk / store down) → 403 (role) → 409 (conflict / stale / one-active-request) in that order.
- Money: `{"amount": 123.45, "basis": "billed"|"list"|"estimate"|"allocated", "method": str|null}` wherever a
  number is shown on its own (KPI); in tables, columns are named `billed_cost`, `list_cost`, `est_*`, `allocated_*`
  and the column metadata says the basis.
- Roles (see CLAUDE.md): reads need any signed-in user (`viewer`) unless stated; `[sec]` = security_admin or
  platform_admin; `[fin]` = finops_admin or platform_admin; `[adm]` = platform_admin; `[apr]` = approver,
  security_admin (security actions), finops_admin (cost actions) or platform_admin; `[aud]` = auditor or platform_admin.
- Permission path JSON (findings, access rows): `[{"kind":"principal"|"group"|"grant"|"inherit"|"owner"|"admin"|"entitlement","label":str,"detail":str?}]`.

## Platform (foundation; `backend/platform`)
- `GET /api/health` → `{status, version, store, warehouse, tiers, modules: {name: {mounted, error?}}, execution_mode}` (no envelope)
- `GET /api/me` → `{email, display_name, roles: [..], is_bootstrap_admin}` (no envelope)
- `GET /api/platform/resources` → `data.items: [{group, label, url, detail}]` ("Where it runs")

## Search + coverage + data model (backend-security)
- `GET /api/search?q=` → `data: {results: [{kind: "principal"|"group"|"securable"|"resource"|"finding"|"alert"|"job"|"request", id, label, sublabel, route}]}` (≤ 25, ranked; `route` = the app route to open, e.g. `/security/access?principal=USER:a@b`) — the shell already calls this shape
- `GET /api/coverage` → `data.items`: coverage rows (all domains) + `data.summary: {live, partial, not_available}`
- `GET /api/data-model` → the `er-data-model` skill's shape (domains, tables with columns/types/PK/FK/comments,
  relationships, architecture nodes/edges) for gold + serving + app-store tables, lanes: system tables (outside the
  boundary, "read-only link") → collector jobs → UC gold (Delta) → Lakebase serving → app store.

## Executive overview
- `GET /api/overview/security` (backend-security) → `data: {posture_score (0–100), posture_grade, open_alerts:
  {critical, high, medium, low}, findings: {critical, high, medium, low}, admins: {workspace, metastore,
  account: n|null, service_principal_admins}, privileged_identities, dormant_privileged, orphaned_identities,
  broad_grants, sensitive_exposures, sod_violations, pending_approvals, last_snapshot: {snapshot_id, collected_at},
  last_event_at, top_findings: [finding…5]}`
- `GET /api/overview/cost` (backend-cost) → `data: {mtd: money(billed), mtd_list: money(list), discount: money,
  prev_period: money, projected_month_end: money(estimate), budgets: {count, breached, at_risk}, anomalies_open,
  savings_potential: money(estimate), top_recs: [rec…5], by_product: [{product, billed_cost}], trend_30d:
  [{date, billed_cost, list_cost}], cloud_infra: {status, integration_required}}`

## Security (backend-security; `backend/security`)
- `GET /api/security/overview` → `data: {…overview/security…, findings_by_category: [{category, critical, high,
  medium, low}], findings_trend: [{snapshot_id, collected_at, critical, high, medium, low}], privileged_trend:
  [{snapshot_id, collected_at, workspace_admins, privileged}], coverage: [coverage rows, domain security]}`
- `GET /api/security/principals?q&type&tier&active&admin&dormant_days_gte&limit&offset&sort` → items = `principals` rows
- `GET /api/security/principals/{principal_key}` → `data: {principal, groups: [{group_key, group_name, depth, path}],
  entitlements: [{value, via}], admin_roles: [{kind, source, path}], capabilities: [{capability, source}],
  owned: [{type, name}], findings: [finding], sod_violations: [sod], activity: activity row|null,
  recent_changes: [perm_change|privilege_event, max 50], open_alerts: [alert]}`
- `GET /api/security/principals/{principal_key}/access?securable_type&privilege&q&limit&offset` → effective access,
  computed at request time from uc_grants + group_members (+ implicit `account users` for every account principal and
  `users` for every workspace user) + workspace_acls: items `[{domain: "uc"|"workspace", securable_type, securable,
  privilege, via: "direct"|"group"|"inherited"|"owner"|"admin", path, grant_key|acl_key, is_sensitive, is_sandbox}]`,
  `facets: {securable_type: {..}, via: {..}}`
- `GET /api/security/securables?q&type&limit` → items `[{securable_type, securable, owner, grant_count, sensitive_grant_count, data_sensitivity, is_sandbox}]`
- `GET /api/security/securables/access?type=<securable_type|object_type>&name=<full name|object id>` → `data: {securable:
  {type, name, owner, data_sensitivity, is_sandbox}, owners: [...], direct: [grant rows], inherited: [grant rows with
  inherited_from], effective_principals: {total_estimate, groups: [{group, members, privilege, via}], users_sample:
  [{principal_key, name, privilege, via, path}]}, privileged_holders: [...], findings: [...], recent_changes: [...]}`
- `GET /api/security/privileged?kind&dormant&q&limit&offset` → items = `privileged_identities` rows; facets by kind
- `GET /api/security/findings?category&severity&status&rule_id&q&sandbox&limit&offset&sort` → items = risk_findings
  rows + SoD findings, each with `state: {status, note, updated_by, updated_at, request_id}` (from `pcc.finding_state`;
  default `open`); facets by category/severity/status
- `GET /api/security/findings/{finding_id}` → `data: {finding, state, related: {principal, securable_access_url,
  alerts, requests}}`
- `POST /api/security/findings/{finding_id}/state` `[sec]` `{status: "open"|"accepted_risk"|"false_positive"|"in_review", note (req for non-open), expires_at?}` → state (audited)
- `GET /api/security/sod` → items `[{rule_id, rule_name, severity, principal_key, principal_name, capability_a,
  source_a, capability_b, source_b}]` (computed from principal_capabilities × pcc.sod_rule)
- `GET /api/security/history/snapshots` → items = perm_snapshots
- `GET /api/security/history/changes?principal&securable&domain&sensitive&since&until&limit&offset` → items: merged
  timeline `[{at, kind: "snapshot_diff"|"audit_event", change_type|change_kind, principal, securable_type, securable,
  privilege(s), actor, event_id|change_id, is_sensitive, is_sandbox}]`
- `GET /api/security/history/diff?from_snapshot&to_snapshot&domain` → `data: {added: n, removed: n, items: [...≤500]}` (warehouse over hist_*; source "warehouse")
- `GET /api/security/events?since&change_kind&sensitive&actor&limit&offset` → items = privilege_events
- `GET /api/security/compliance` → `data: {frameworks: ["SOC 2","ISO 27001","NIST 800-53","HIPAA"], controls:
  [{framework, control_id, title, status: "pass"|"fail"|"partial"|"not_assessed", rationale, evidence: {..counts..},
  finding_ids: [...]}], summary: {pass, fail, partial, not_assessed}}` — includes workflow evidence (certification
  campaigns completed in 90 d, approvals enforced, audit chain verified, dormant-admin reviews)

## Admin (backend-security; `backend/admin`)
- `GET /api/admin/roles` `[adm]` → items `[{email, role, source: "bootstrap"|"granted", granted_by, granted_at, reason, removable}]`
- `POST /api/admin/roles` `[adm]` `{email, role, reason}` · `DELETE /api/admin/roles` `[adm]` `{email, role, reason}`
- `GET /api/admin/users?q=` `[adm]` → items `[{email, display_name, source: "seen"|"scim", is_workspace_user}]` (source "live"; debounce 300 ms in the UI; never 500)
- `GET /api/admin/policy` `[adm]` → items `[{key, value, updated_by, updated_at, version}]` · `PUT /api/admin/policy/{key}` `{value, version, reason}`
- `GET /api/admin/approval-policy` · `PUT /api/admin/approval-policy/{risk}` `[adm]` `{approvals_required, allow_break_glass, allow_self, reason}`
- `GET /api/admin/sod-rules` · `POST /api/admin/sod-rules` · `PUT /api/admin/sod-rules/{rule_id}` `[adm]`
- `GET /api/admin/monitored-workspaces` · `POST` `{workspace_id, note}` · `DELETE /{workspace_id}` `[adm]`; `GET /api/admin/workspaces/available?q=` → monitored + this workspace only (account list is counts-only by policy — an admin types an id)
- `GET /api/admin/watchlist` · `POST` `{kind, target_type, target, label}` · `DELETE /{watch_id}` `[sec]`
- `GET /api/admin/notification-channels` · `POST` `{kind, target, secret_ref}` · `PUT /{id}` `{enabled}` `[adm]`
- `GET /api/admin/jobs` → items `[{key: "setup"|"collect"|"audit"|"executor", job_id, name, schedule, paused, last_run: {run_id, state, result, started_at, duration_s, url}}]` (source "live")
- `POST /api/admin/jobs/{key}/run` `[adm]` (`collect` and `audit` only; `[fin]` may run collect) → `{run_id, url}`

## Alerts (backend-workflow; `backend/alerts`)
- `GET /api/alerts/summary` (polled by the shell bell every 30 s) → `data: {open, critical, by_severity: {critical, high, medium, low}, latest_at, poller: {status, last_run_at, last_ok_at, interval_s}}`
- `GET /api/alerts?category&severity&status&source&q&since&sandbox&limit&offset&sort` → items = `pcc.alert` rows (evidence omitted), facets
- `GET /api/alerts/{alert_id}` → `data: {alert (with evidence), events: [alert_event], request: remediation_request|null, related: {privilege_events: [...], perm_changes: [...], principal_url, securable_url}, suggested_actions: [{action_type, params, label, mode: "live"|"dry_run"}]}`
- `POST /api/alerts/{alert_id}/status` `[sec]` (cost alerts `[fin]`) `{status, note}` · `POST /{id}/comment` `{text}` · `POST /{id}/assign` `{email}`
- `POST /api/alerts/{alert_id}/remediate` `[sec|fin]` `{action_type, params, reason}` → remediation_request (origin alert)
- `POST /api/alerts/simulate` `[adm|sec]` `{scenario: "uc_manage_grant"|"uc_all_privileges_grant"|"warehouse_acl_manage"|"sp_entitlement_cluster_create"}` → `{change: {...}, executed_by, expected_alert_within_s}` — SANDBOX ONLY, refused (409) when execution_mode = dry_run
- `GET /api/alerts/poller` → `data: {status, interval_s, leader, last_run_at, last_ok_at, last_error, watch_items: [{watch_id, kind, target, label, polled_at, error}], last_diffs: [...]}` · `POST /api/alerts/poller/run` `[sec]`
Alert sources the poller handles each cycle: fast-lane API diffs (watch items), new sensitive `pcc_serving.privilege_events`
(→ alert, dedupe on event_id; also ENRICHES an open fast-lane alert for the same principal+securable+privilege with actor /
event_time / event_id), unusual `provisioning_events`, and `backend.cost.alerts.cost_alert_candidates()` when importable
(anomalies ≥ high, budget threshold crossings, projected budget breaches). Rules/severities from `pcc.policy.alert_rules`.

## Remediation (backend-workflow; `backend/remediation`) — contracts/actions.md
- `GET /api/remediation/actions` → items `[{action_type, domain, label, params_schema (JSON schema), default_risk, executor, live_capable, rollback_action}]`
- `POST /api/remediation/preview` `{action_type, params}` → `{plan: {calls: [{method, path, body}], rollback: [...], cli: [str], blast_radius: {principals, objects, summary}, risk, mode, scope_reason}}`
- `POST /api/remediation/requests` `[sec|fin]` `{origin_type, origin_id?, action_type, params, reason}` → request (status `pending_approval`, or `in_review` for submit_for_review)
- `GET /api/remediation/requests?status&mine&awaiting_me&domain&q&limit&offset` → items; facets by status
- `GET /api/remediation/requests/{id}` → `data: {request, approvals: [...], execution_log: [...], audit: [audit_log rows for this request], can: {approve, reject, cancel, execute, rollback}, approval_rule: {approvals_required, allow_break_glass, allow_self, satisfied}}`
- `POST /api/remediation/requests/{id}/approve` `[apr]` `{reason, break_glass?: bool}` · `/reject` `[apr]` `{reason}` · `/cancel` (requester or `[adm]`) `{reason}`
- `POST /api/remediation/requests/{id}/execute/preview` (requester or `[apr]`) → `{plan, token, expires_at, mode}`
- `POST /api/remediation/requests/{id}/execute` `{token}` → request (`executed` | `failed` | `executing` + `job_run_id` for privileged_job; poll GET); replay of a used token → the recorded result (200) or 409
- `POST /api/remediation/requests/{id}/rollback` `{reason}` → new request (origin rollback)
- `GET /api/remediation/reviews?status&queue` · `POST /api/remediation/reviews` `{subject_type, subject_id, queue, note}` · `POST /api/remediation/reviews/{id}/close` `{outcome, note}`

## Certification (backend-workflow; `backend/certification`)
- `GET /api/certifications` → items = campaigns with progress · `POST /api/certifications` `[sec]` `{name, scope: {securable_prefix?, privilege_tier?, principal_type?, sensitive_only?, privileged_only?}, due_at, reviewer?}` → campaign (draft, items materialised from serving tables)
- `GET /api/certifications/{id}` → `data: {campaign, items: [...], progress: {total, decided, keep, revoke, modify, pending}}`
- `POST /api/certifications/{id}/activate` · `/close` `[sec]`
- `POST /api/certifications/{id}/items/{item_id}/decide` (reviewer or `[sec]`) `{decision, comment}` → item (+ request when revoke)
- `POST /api/certifications/{id}/bulk-decide` `{item_ids, decision, comment}`

## Audit (backend-workflow; `backend/audit`)
- `GET /api/audit?actor&action&subject_type&subject_id&since&until&limit&offset` `[aud]` (viewers see their own entries) → items = audit_log rows
- `GET /api/audit/verify` `[aud]` → `data: {ok, checked, first_bad_seq, head_hash, verified_at}`
- `GET /api/audit/export?format=csv&…filters` `[aud]` → CSV download (logged in export_log)

## Cost (backend-cost; `backend/cost`)
- `GET /api/cost/overview?days=30` → `data: {…overview/cost…, by_workspace, top_resources: [{resource_type, resource_id, resource_name, billed_cost}], top_identities, basis_legend: [{basis, meaning}]}`
- `GET /api/cost/explore?group_by&from&to&grain=day|week|month&basis=billed|list&<dimension filters…>&limit` →
  `data: {group_by, rows: [{key, label, billed_cost, list_cost, usage_quantity, share_pct, delta_pct_vs_prev}],
  series: [{date, key, billed_cost}], total: {billed_cost, list_cost}, unattributed: {billed_cost, share_pct}}` —
  dimensions: workspace, product, sku, resource_type, resource, identity, job, warehouse, cluster, endpoint,
  business_unit, department, team, environment, project, cost_center (tags overlaid with pcc.cost_mapping)
- `GET /api/cost/resources/{resource_type}/{resource_id}` → `data: {inventory, utilization, trend: [...], by_identity, recs, alerts}`
- `GET /api/cost/queries?warehouse_id&executed_by&limit` → items = cost_by_query (basis list)
- `GET /api/cost/jobs?q&compute_kind&failed_only&limit&offset` → items = job_cost
- `GET /api/cost/inventory?resource_type&idle&q&limit&offset` → items = compute_inventory ⋈ utilization
- `GET /api/cost/anomalies?severity&scope_type&since` · `GET /api/cost/provisioning?unusual` · `GET /api/cost/hourly`
- `GET /api/cost/forecast?scope_type=total|workspace|product&scope_key` → `data: {series: [{date, actual_cost, forecast_cost, p10, p90}], month_to_date, projected_month_end, method}`
- `GET /api/cost/budgets` → items with status `{spent_mtd (billed), projected_month_end (estimate), pct_spent, pct_projected, thresholds_crossed, projected_breach_date, state: "ok"|"at_risk"|"breached"}` · `POST /api/cost/budgets` `[fin]` · `PUT /api/cost/budgets/{id}` `[fin]` `{…, version}` · `DELETE /api/cost/budgets/{id}` `[fin]` `{reason}` (soft: active=false)
- `GET /api/cost/optimization?rec_type&severity&status&q&limit&offset` → items = recs + `state` (pcc.rec_state) + facets + `total_est_monthly_savings` · `POST /api/cost/optimization/{rec_id}/state` `[fin]` `{status, note}`
- `GET /api/cost/chargeback?dimension=business_unit|department|team|project|cost_center|workspace|identity&month=YYYY-MM&allocation=direct|proportional` → `data: {rows: [{key, label, direct_billed, allocated_shared, total, share_pct, labour_estimate?}], unattributed_billed, method, month}` · `GET /api/cost/chargeback/export?format=csv&…` (logged)
- `GET /api/cost/labor?month` → `data: {rows: [{principal_name, role, active_hours, rate, estimate}], total, basis: "estimate", method, support_effort: {status: "not_available", integration_required}}`
- `GET /api/cost/mappings` · `PUT /api/cost/mappings` `[fin]` `{items: [...], reason}`; `GET /api/cost/rate-cards` · `PUT /api/cost/rate-cards/{role}` `[fin]`
- Python hook for the alerts poller: `backend.cost.alerts.cost_alert_candidates() -> list[dict]` (keys match `pcc.alert`: dedupe_key, category="cost", rule_id, severity, title, resource_type, resource, event_time, source, risk_class, impact, evidence)

## Genie (backend-cost; `backend/genie`) — conversational analytics, READ-ONLY
- `GET /api/genie/space` → `data: {available, space_id, title, sample_questions: [...], url}`
- `POST /api/genie/ask` `{question, conversation_id?}` → `{conversation_id, message_id, status, text, sql, columns, rows (≤ 500; re-run the SQL on the warehouse when the attachment has no rows), suggested_questions}` — never triggers an action; the UI links to the matching page instead.
