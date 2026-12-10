# Remediation actions — catalogue, workflow, guard rails

Every change the app makes to the platform goes through ONE workflow (`app/backend/remediation/`). Genie never
acts. The frontend never calls a mutating Databricks API. Findings, alerts, certification decisions and
optimisation recommendations all create the same `remediation_request`.

## Workflow states
```
draft ──submit──▶ pending_approval ──approve──▶ approved ──execute(token)──▶ executing ──▶ executed
   │                    │  └─reject──▶ rejected                          │          └──▶ failed
   └─cancel─▶ cancelled └─expire (72 h)─▶ expired                        └─ rolled back by a new request ─▶ rolled_back
submit_for_review (no change requested) ──▶ in_review ──close──▶ closed
```
- **Plan first.** `submit` computes the plan with the ONE canonical `plan(action_type, params)` function: the exact
  API call(s) (method, path, body), the inverse call (rollback), the scope verdict (`live` or `dry_run` + reason),
  the blast radius (principals/objects affected, from serving tables) and the risk level. The same function backs
  the preview the UI shows and the real execution — there is no second code path.
- **Approval policy** (`pcc.approval_policy`, admin-editable; defaults): `critical`/`high` → a second approver
  (≠ requester) holding role `approver` or `platform_admin`; `medium` → second approver OR **break-glass**
  self-approval (mandatory justification ≥ 20 chars; flagged `BREAK_GLASS` in the audit chain and auto-creates a
  post-hoc review item); `low` → self-approval allowed. A rollback of an action the same user executed is `low`.
- **Signed one-use confirm token.** `POST /execute/preview` returns the plan + an HMAC-SHA256 token
  (key = app secret `action-confirm-key`) over `{request_id, request_version, plan_hash, actor, exp}` (TTL 600 s).
  `POST /execute` must present it; the server re-plans, compares `plan_hash` (drift → 409 + request marked `stale`),
  and records the token's `jti` in `pcc.action_token` (partial UNIQUE index ⇒ a replay is refused or returns the
  recorded result). The status transition happens in ONE transaction with `SELECT … FOR UPDATE` on the request.
- **Every step writes the audit chain** (`pcc.audit_log`, hash-chained) and `pcc.execution_log` (request, response,
  latency). Nothing is deleted; rejected/expired requests stay as evidence.

## Risk is computed per plan (implemented 2026-12-09)
The catalogue's `default risk` is a floor; `plan()` computes the request's risk from the blast radius: removing ONE
identity from ONE object = `medium`; a group / broad grantee = `high` (`critical` at catalog level); granting MANAGE /
ALL_PRIVILEGES / OWNER = `critical`; a rollback by the user who executed the original = `low`. `risk_reason` says why.
So the demo loop's single-identity sandbox revoke is `medium` (second approver OR break-glass), while revoking a
broad catalog grant is `critical` (second approver only — break-glass refused with 403 `break_glass_not_allowed`).
The plan's blast radius includes `residual_access` (e.g. "still ALL_PRIVILEGES via account users on the catalog").

Additions: rollback-only actions `cluster_start` and `warehouse_start`; optional params `pause_status`
(job_pause_schedule) and `scale_to_zero_enabled` (serving_scale_to_zero); change kind `ENTITLEMENT_ADD`; alert rules
ALR-SEC-009 (critical: MANAGE / ALL_PRIVILEGES / OWNER on PII data) and ALR-SEC-010 (high: entitlement added).
Token format: `pcc1.<b64url(canonical JSON claims)>.<b64url(HMAC-SHA256(key, "pcc1." + body))>`, claims
`{v, request_id, request_version, plan_hash, actor, iat, exp = iat + 600, jti}`; the executor job accepts up to 900 s
past exp (serverless start-up). Migration 200 adds request columns token_jti / job_run_id / executed_by / executor /
domain / expires_at and grants pcc_collector_reader SELECT on approval, action_token, approval_policy.

## Execution scope — sandbox-live, everywhere else dry-run (user decision 2026-12-09)
`scope_check(target)` is evaluated by the app at plan time AND again by the executor right before the call:
- **live** only if the target is in the ownership ledger `sandbox_resources` (UC objects under
  `${catalog}.platform_cc_sandbox`, the sandbox service principals, the sandbox warehouse/job/cluster) AND
  `PCC_EXECUTION_MODE=sandbox_live` (bundle default). `PCC_EXECUTION_MODE=dry_run` forces dry-run everywhere.
- **dry_run** otherwise: the request still goes through approval, the plan's exact calls are recorded as
  "would execute", a copy-paste CLI equivalent is generated, the status ends `executed` with `mode = dry_run`, and
  the UI labels it **Dry-run — no change made**. Never call a mutating API on a non-sandbox target.
- Never delete identities, never touch the real `admins` group, metastore owner or account admins (always dry-run,
  even if someone adds them to the ledger — hard-coded deny list).

## Executors
| executor | identity | used for |
|---|---|---|
| `app_sp` | the app's service principal, in-process (Databricks SDK) | UC grant/revoke on sandbox objects (the SP holds MANAGE on the sandbox schema), sandbox warehouse stop/resize/auto-stop/ACL, sandbox job pause/resume/ACL, sandbox cluster terminate/edit |
| `privileged_job` | job `pcc-executor` (notebook task) running as the deployer (workspace admin) — the "break-glass executor" pattern | SCIM identity changes on sandbox SPs (deactivate / reactivate, entitlement add/remove), workspace-group membership of sandbox SPs. The app triggers `run-now` with `{request_id, token}`; the job re-verifies the HMAC token, the request state (reads Lakebase as the deployer) and `scope_check`, executes, and returns JSON via `dbutils.notebook.exit`; the app polls the run and records the result. |

## Action catalogue
| action_type | domain | params | live API (sandbox) | rollback | default risk |
|---|---|---|---|---|---|
| `uc_revoke` | security | securable_type, securable_full_name, principal, privileges[] | `PATCH /api/2.1/unity-catalog/permissions/{type}/{name}` `{changes:[{principal, remove:[…]}]}` | `uc_grant` same privileges | high |
| `uc_grant` | security | same | same with `add` | `uc_revoke` | high (MANAGE/ALL_PRIVILEGES/OWNER: critical) |
| `uc_transfer_owner` | security | securable_type, securable_full_name, new_owner | `PATCH /api/2.1/unity-catalog/{type}s/{name}` `{owner}` | transfer back | critical |
| `ws_acl_remove` | security | object_type, object_id, principal, permission_level | `PATCH /api/2.0/permissions/{object_type}/{id}` (set without that entry via `PUT` of the remaining ACL) | `ws_acl_add` | high |
| `ws_acl_add` | security | same | `PATCH /api/2.0/permissions/{object_type}/{id}` `{access_control_list:[…]}` | `ws_acl_remove` | medium |
| `identity_suspend` | security | principal_key (SP or user) | SCIM `PATCH …/ServicePrincipals/{id}` `active=false` (privileged_job) | `identity_reactivate` | critical |
| `identity_reactivate` | security | principal_key | SCIM `active=true` (privileged_job) | `identity_suspend` | medium |
| `entitlement_remove` | security | principal_key, entitlement | SCIM PATCH remove `entitlements[value eq …]` (privileged_job) | `entitlement_add` | high |
| `entitlement_add` | security | principal_key, entitlement | SCIM PATCH add (privileged_job) | `entitlement_remove` | high |
| `group_member_remove` | security | group (workspace group), principal_key | SCIM PATCH group remove member (privileged_job) | `group_member_add` | high |
| `group_member_add` | security | group, principal_key | SCIM PATCH add (privileged_job) | `group_member_remove` | high |
| `cluster_terminate` | cost | cluster_id | `POST /api/2.1/clusters/delete` (terminate, not permanent delete) | `cluster_start` | medium |
| `cluster_set_autotermination` | cost | cluster_id, minutes | `POST /api/2.1/clusters/edit` (full spec with new `autotermination_minutes`; terminated clusters only — running ones restart, so plan says so) | previous value | low |
| `cluster_resize` | cost | cluster_id, num_workers / autoscale | `POST /api/2.1/clusters/resize` | previous size | medium |
| `warehouse_stop` | cost | warehouse_id | `POST /api/2.0/sql/warehouses/{id}/stop` | `warehouse_start` | low |
| `warehouse_resize` | cost | warehouse_id, cluster_size | `POST /api/2.0/sql/warehouses/{id}/edit` | previous size | medium |
| `warehouse_set_autostop` | cost | warehouse_id, auto_stop_mins | edit | previous value | low |
| `job_pause_schedule` | cost | job_id | `POST /api/2.2/jobs/update` `{new_settings:{schedule:{…pause_status:PAUSED}}}` | resume | low |
| `serving_scale_to_zero` | cost | endpoint_name | update config `scale_to_zero_enabled=true` | previous config | medium |
| `submit_for_review` | both | subject (finding/alert/rec id), note | no API — opens a review item (`in_review`) assigned to the security or FinOps queue | — | low |

## Sandbox (created by the setup job, recorded in `sandbox_resources`)
- UC schema `${catalog}.platform_cc_sandbox` (owner: deployer; the app SP gets `USE SCHEMA`, `MANAGE`), tables
  `patients_pii_demo` (synthetic PII columns: name, dob, ssn_last4, email — classification-friendly),
  `finance_ledger_demo`, `ops_metrics_demo` (100–500 synthetic rows each).
- Three inert service principals (no secrets, no tokens): `pcc-sandbox-etl-bot`, `pcc-sandbox-contractor-bot`,
  `pcc-sandbox-reporting-bot` — workspace SPs created via SCIM by the deployer; grants on the sandbox tables:
  etl-bot MODIFY+SELECT on finance_ledger_demo, reporting-bot SELECT on ops_metrics_demo, contractor-bot SELECT on
  patients_pii_demo (a planted least-privilege finding).
- Workspace group `pcc-sandbox-ops` (workspace-local) containing etl-bot.
- SQL warehouse `platform-command-center-sandbox-wh` (serverless, 2X-Small, auto-stop 30 min = a planted
  WAREHOUSE_AUTOSTOP_HIGH rec, tag `pcc_sandbox=true`), app SP CAN_MANAGE; contractor-bot CAN_MANAGE (planted
  SEC-WS-001-style finding on a sandbox object).
- Job `pcc-sandbox-nightly` (no-op notebook, schedule daily, PAUSED=false is fine — it does nothing for 10 s; app SP
  CAN_MANAGE).
- No sandbox cluster (would cost to create); cluster actions are always dry-run.

## Demo loop the app must support end to end ("Simulate escalation", sandbox only, admin only)
1. Admin clicks **Simulate privilege escalation** → app SP grants `MANAGE` (or `ALL_PRIVILEGES`) on
   `platform_cc_sandbox.patients_pii_demo` to `pcc-sandbox-contractor-bot` (a real UC change, audited by UC).
2. The fast-lane poller (≤ 2 min) sees the grant diff → **critical alert** (source `fast_lane`, actor "pending audit
   correlation"); the audit job later fills actor / event time / event id from `privilege_events`.
3. Admin opens the alert → **Revoke** → request (critical) → second approver or break-glass → preview + token →
   execute LIVE through `app_sp` → the poller confirms the grant is gone → alert `remediated` with evidence.
4. **Roll back** is offered (re-grant) and is itself a governed request.
