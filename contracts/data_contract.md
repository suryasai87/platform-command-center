# Data contract — collector output = app input

Single source of truth for every table the collector jobs write and the app reads. Change a table here first,
then the collector (`src/collector/`) and the backend (`app/backend/`) follow. Column names are snake_case and
identical in Delta (UC) and Lakebase (Postgres).

## Where things live

| Layer | Location | Writer | Reader |
|---|---|---|---|
| Gold (Delta, history) | `${catalog}.${schema}` = `demo_catalog.platform_cc` | collector jobs (run as the deployer, a workspace admin) | app warehouse tier, Genie space, history/diff queries |
| Serving (Lakebase) | project `platform-command-center`, db `databricks_postgres`, schema **`pcc_serving`** | collector `load_serving` task (DELETE + COPY in ONE transaction per table, so readers never see an empty table) | app Lakebase tier (primary) |
| App store (Lakebase) | same db, schema **`pcc`** (owned by the app SP, created by app migrations) | app only | app only (see `contracts/app_store.md`) |
| Sandbox (UC) | `demo_catalog.platform_cc_sandbox` + sandbox SPs / warehouse / job (ledger in `sandbox_resources`) | setup job | live remediation target (see `contracts/actions.md`) |

**Security of gold:** every gold table gets a row filter at creation time (`demo_catalog` grants `account users`
ALL_PRIVILEGES, so schema grants cannot restrict it): `${schema}.pcc_reader()` →
`is_member('admins') OR lower(current_user()) IN (<deployer>, <app SP application id>, <extra readers>)`. The
reader list is a job parameter, never hard-coded.

**Scope:** `monitored_workspace_ids` job parameter (default = the workspace the bundle deploys to; the app's
Admin page can add more — the collector reads `pcc.monitored_workspace` from Lakebase at the start of each run and
unions it with the parameter). System-table facts (billing, audit, compute, jobs, query history) cover every
monitored workspace. API facts (SCIM, workspace ACLs) cover **only the collector's own workspace**; for the others
the `coverage` table says so (integration required: per-workspace collector or account-level SP).

**Snapshots:** each collect run has a `snapshot_id` = `yyyyMMddHHmmss` (UTC) of its start. History tables
(`hist_*`) append every snapshot (retain 90 days); current tables are overwritten.

Every table has `collected_at TIMESTAMP` (run start, UTC). `serve: yes` = also loaded into `pcc_serving`.

---

## Security domain

### principals  (serve: yes) — one row per identity known to the estate
| column | type | notes |
|---|---|---|
| principal_key | string PK | `USER:<userName lower>` · `GROUP:<displayName>` · `SP:<applicationId>` · `UNKNOWN:<grantee>` |
| principal_type | string | USER · GROUP · SERVICE_PRINCIPAL · UNKNOWN |
| scim_id | string | workspace SCIM id (null when only seen as a UC grantee) |
| name | string | userName / group displayName / SP applicationId |
| display_name | string | |
| application_id | string | SPs only |
| active | boolean | SCIM `active` (groups: true) |
| source | string | `workspace_scim` · `uc_grantee_only` (account principal not assigned to this workspace) · `system_group` (`account users`, `users`, `admins`) |
| entitlements | string | JSON array (`workspace-access`, `databricks-sql-access`, `allow-cluster-create`, `allow-instance-pool-create`) incl. those inherited from groups (`{"value":..,"via":"group name"|null}`) |
| is_workspace_admin | boolean | member (direct or nested) of `admins` |
| is_metastore_admin | boolean | metastore owner principal or member of it |
| is_account_admin | boolean | NULL = unknown (needs account API) — never guess |
| group_count | int | transitive groups |
| direct_grant_count | int | UC grants + workspace ACLs naming this principal directly |
| owned_object_count | int | UC objects + workspace objects owned |
| privilege_tier | string | `admin` · `owner` · `manage` · `elevated` · `standard` (highest that applies) |
| last_activity_at | timestamp | from `activity` (null = none in window) |
| dormant_days | int | days since last_activity_at (null if never seen in window → treat as ≥ window) |
| risk_score | int | 0–100 (sum of open finding weights, capped) |
| collected_at | timestamp | |

### group_members  (serve: yes) — transitive closure of workspace groups
group_key, group_name, member_key, member_type, member_name, depth (1 = direct), path (JSON array of group names from
the member up to group_name), collected_at. Account groups not assigned to the workspace cannot be expanded →
`coverage` row `group_membership_account` = partial.

### uc_grants  (serve: yes) — every UC privilege row + ownership rows
| column | type | notes |
|---|---|---|
| grant_key | string PK | sha1 of securable_type, securable_full_name, grantee, privilege, inherited_from |
| securable_type | string | METASTORE · CATALOG · SCHEMA · TABLE · VOLUME · EXTERNAL_LOCATION · STORAGE_CREDENTIAL · CONNECTION · FUNCTION |
| securable_full_name | string | `catalog`, `catalog.schema`, `catalog.schema.object`, location/credential name, metastore id |
| catalog_name, schema_name, object_name | string | nullable |
| table_type | string | for TABLE: MANAGED/EXTERNAL/VIEW/MATERIALIZED_VIEW/STREAMING_TABLE/FOREIGN |
| grantee | string | as UC reports it (email, group name, SP application id) |
| principal_key | string | resolved to `principals.principal_key` |
| grantee_type | string | USER · GROUP · SERVICE_PRINCIPAL · UNKNOWN |
| privilege | string | UC privilege, or `OWNER` for ownership rows |
| is_ownership | boolean | |
| inherited_from | string | null = granted directly on this securable; else the ancestor securable name (`information_schema.*_privileges.inherited_from`) |
| grantor | string | |
| is_sensitive | boolean | privilege ∈ {OWNER, MANAGE, ALL_PRIVILEGES, CREATE_CATALOG, CREATE_EXTERNAL_LOCATION, CREATE_STORAGE_CREDENTIAL, CREATE_CONNECTION, MODIFY on METASTORE/CATALOG, EXTERNAL_USE_SCHEMA, EXTERNAL_USE_LOCATION, WRITE_FILES, CREATE_SHARE, CREATE_RECIPIENT, CREATE_PROVIDER, SET_SHARE_PERMISSION, USE_MARKETPLACE_ASSETS(no)} — the list lives in `src/collector/common/policy.py` and is mirrored by the app's default policy |
| is_broad_grantee | boolean | grantee ∈ {`account users`, `users`} or a group with > 500 transitive members |
| data_sensitivity | string | `pii` when the table (or any table under a schema/catalog grant) has `system.data_classification.results` hits, else null |
| is_sandbox | boolean | securable under `${catalog}.${sandbox_schema}` |
| collected_at | timestamp | |
History: `hist_uc_grants` (+ snapshot_id) keeps direct + ownership rows only (`inherited_from IS NULL OR is_ownership`) — inherited rows are derivable and would grow history by ~540 K rows per snapshot. Volume on the reference workspace ≈ 375 K privilege rows + ownership rows.

### workspace_acls  (serve: yes) — workspace object permissions (Permissions API, collector's workspace)
acl_key PK (sha1), object_type (`cluster`, `sql_warehouse`, `job`, `pipeline`, `serving_endpoint`, `app`,
`instance_pool`, `cluster_policy`, `secret_scope`, `directory`, `repo`, `dashboard`, `genie_space`, `lakebase_project`,
`tokens` (authorization/tokens), `passwords`), object_id, object_name, object_owner, principal_key, principal_type,
principal_name, permission_level (CAN_MANAGE, IS_OWNER, CAN_RUN, CAN_USE, CAN_ATTACH_TO, CAN_RESTART, CAN_VIEW,
CAN_QUERY, CAN_EDIT, CAN_READ, MANAGE, WRITE, READ…), inherited (bool), inherited_from_object (string), is_sensitive
(CAN_MANAGE, IS_OWNER, MANAGE, CAN_MANAGE_RUN on a job that runs as someone else, any perm on `tokens`/`passwords`),
is_broad_grantee, is_sandbox, collected_at. Directories: `/Shared` and every top-level folder under `/Users` is
NOT enumerated — only `/Shared` and its first level, plus `/Repos` first level (document the cap in `coverage`).
History: `hist_workspace_acls`.

### privileged_identities  (serve: yes)
priv_key PK, principal_key, principal_type, principal_name, privilege_kind (`WORKSPACE_ADMIN`, `METASTORE_ADMIN`,
`ACCOUNT_ADMIN`, `CATALOG_OWNER`, `METASTORE_PRIVILEGE`, `MANAGE_GRANT`, `ALL_PRIVILEGES_CATALOG`,
`WORKSPACE_OBJECT_MANAGE`, `SECRET_SCOPE_MANAGE`, `TOKEN_ADMIN`, `ENTITLEMENT_CLUSTER_CREATE`), target_type, target,
source (`direct` or `via group <name>`), path (JSON array: principal → groups → grant), last_activity_at,
dormant_days, granted_at (from perm_changes / privilege_events when known, else null), granted_by, is_sandbox,
collected_at.

### risk_findings  (serve: yes)
| column | type | notes |
|---|---|---|
| finding_id | string PK | stable sha1(rule_id, principal_key, securable_type, securable, privilege) — survives re-runs so the app can overlay workflow status |
| rule_id | string | see catalogue below |
| category | string | ADMIN_SPRAWL · PRIVILEGE_ESCALATION · EXCESSIVE_ACCESS · ORPHANED_IDENTITY · DORMANT_PRIVILEGED · SOD_VIOLATION · LEAST_PRIVILEGE · SENSITIVE_EXPOSURE · CONFIG_RISK |
| severity | string | critical · high · medium · low |
| title | string | one line, plain English |
| principal_key, principal_type, principal_name | string | |
| securable_type, securable, privilege | string | |
| permission_path | string | JSON array of steps `{kind: principal|group|grant|inherit|owner|admin, label}` |
| evidence | string | JSON object (counts, dates, sample rows) |
| recommendation | string | |
| remediation_action | string | an action_type from `contracts/actions.md` (null = advisory only) |
| remediation_params | string | JSON matching that action's params |
| is_sandbox | boolean | |
| control_refs | string | e.g. `SOC 2 CC6.1/CC6.3 · ISO 27001 A.5.15/A.8.2 · NIST 800-53 AC-6 · HIPAA 164.308(a)(4)` |
| first_seen_at, last_seen_at | timestamp | first_seen carried over from the previous run's table |
| collected_at | timestamp | |

Rule catalogue (collector computes all of them; thresholds are job parameters with these defaults):
| rule_id | category | severity | logic |
|---|---|---|---|
| SEC-ADM-001 | ADMIN_SPRAWL | high | workspace admins > `max_workspace_admins` (10) — one finding for the workspace, evidence = count + list |
| SEC-ADM-002 | DORMANT_PRIVILEGED | high | workspace/metastore admin with no activity for ≥ `dormant_days` (30) |
| SEC-ADM-003 | EXCESSIVE_ACCESS | high | service principal is a workspace admin |
| SEC-UC-001 | EXCESSIVE_ACCESS | critical | ALL_PRIVILEGES or MANAGE on a CATALOG granted to a broad grantee |
| SEC-UC-002 | SENSITIVE_EXPOSURE | critical | a table with PII classification readable (SELECT/ALL_PRIVILEGES, direct or inherited) by a broad grantee |
| SEC-UC-003 | LEAST_PRIVILEGE | medium | privilege granted directly to a USER (not a group) at CATALOG or SCHEMA level |
| SEC-UC-004 | EXCESSIVE_ACCESS | high | sensitive METASTORE-level privilege (CREATE_CATALOG, CREATE_EXTERNAL_LOCATION, CREATE_STORAGE_CREDENTIAL…) held by a user or broad group |
| SEC-UC-005 | ORPHANED_IDENTITY | high | grant or ownership held by a deactivated user, or by a grantee that resolves to UNKNOWN |
| SEC-UC-006 | LEAST_PRIVILEGE | low | direct SELECT/MODIFY on a table unused by that grantee for ≥ 90 days (`unused_grants`) |
| SEC-UC-007 | DORMANT_PRIVILEGED | medium | catalog/external-location/credential OWNER with no activity ≥ `dormant_days` |
| SEC-WS-001 | EXCESSIVE_ACCESS | high | CAN_MANAGE / IS_OWNER on a workspace object granted to a broad grantee |
| SEC-WS-002 | CONFIG_RISK | high | broad grantee may create tokens (`tokens` CAN_USE for `users`) — advisory |
| SEC-WS-003 | EXCESSIVE_ACCESS | medium | secret scope MANAGE held by a broad grantee or > 5 principals |
| SEC-ID-001 | ORPHANED_IDENTITY | medium | service principal with no activity ≥ 90 days that still holds grants/ACLs |
| SEC-ID-002 | ORPHANED_IDENTITY | low | group with zero members that holds grants/ACLs |
| SEC-ID-003 | EXCESSIVE_ACCESS | medium | `allow-cluster-create` entitlement granted to `users` (everyone) |
| SEC-ESC-001 | PRIVILEGE_ESCALATION | critical | in the last 7 days a principal gained WORKSPACE_ADMIN / METASTORE_ADMIN / ACCOUNT_ADMIN (perm_changes or privilege_events) |
| SEC-ESC-002 | PRIVILEGE_ESCALATION | high | in the last 7 days a principal gained OWNER / MANAGE / ALL_PRIVILEGES on a catalog/schema, or CAN_MANAGE on a job/warehouse/cluster |
| SEC-SOD-* | SOD_VIOLATION | per rule | computed by the APP from `principal_capabilities` × `pcc.sod_rule` (rules are admin-editable) — the collector does not write SOD findings |
| SEC-SBX-* | any | any | the same rules evaluated on sandbox objects carry `is_sandbox = true` (they are the live-remediation demo targets) |

### principal_capabilities  (serve: yes) — input to the app's SoD engine
principal_key, principal_type, principal_name, capability, source (path text), collected_at. Capabilities:
`WORKSPACE_ADMIN`, `METASTORE_ADMIN`, `ACCOUNT_ADMIN`, `CATALOG_OWNER`, `GRANT_MANAGER` (MANAGE/OWNER anywhere),
`SECRET_MANAGER`, `JOB_MANAGER` (CAN_MANAGE on any job), `COMPUTE_CREATOR` (allow-cluster-create),
`BILLING_READER` (SELECT on system.billing), `AUDIT_READER` (SELECT on system.access), `TOKEN_CREATOR`,
`EXTERNAL_DATA_ADMIN` (CREATE_EXTERNAL_LOCATION/CREATE_STORAGE_CREDENTIAL), `PROD_DATA_WRITER` (MODIFY on a catalog
whose name matches the job param `prod_catalog_regex`, default `(?i)prod`).

### activity  (serve: yes) — last-seen per principal (monitored workspaces, `activity_window_days` = 90)
principal_key, last_activity_at, last_action (service.action), events_30d, active_days_30d, last_login_at
(accounts.tokenLogin/oidcTokenAuthorization/login), last_query_at (system.query.history), collected_at.
SP identities appear in audit as application ids.

### privilege_events  (serve: yes) — privilege-relevant audit events (90 days, upserted by the audit job)
| column | type | notes |
|---|---|---|
| event_id | string PK | audit `event_id` |
| event_time | timestamp | |
| workspace_id | string | resolved: `coalesce(request_params.workspace_id, workspace_id)`; account-level = `0` |
| service_name, action_name | string | |
| actor | string | `user_identity.email` (SP = application id) |
| actor_type | string | USER · SERVICE_PRINCIPAL · SYSTEM |
| target_principal | string | the grantee / added member / new admin (parsed from request_params) |
| securable_type, securable | string | |
| privileges_added, privileges_removed | string | JSON arrays |
| change_kind | string | `GRANT` · `REVOKE` · `ADMIN_ADD` · `ADMIN_REMOVE` · `GROUP_ADD` · `GROUP_REMOVE` · `OWNER_CHANGE` · `ACL_CHANGE` · `IDENTITY_CREATE` · `IDENTITY_DEACTIVATE` · `TOKEN_CREATE` · `OTHER` |
| is_sensitive | boolean | adds a sensitive privilege, or any ADMIN_ADD / OWNER_CHANGE |
| status_code | int | `response.status_code` |
| source_ip, user_agent | string | |
| request_params | string | JSON (trimmed to 4 KB) |
| is_sandbox | boolean | |
| collected_at | timestamp | |
Actions covered (seen live on the reference workspace): `unityCatalog.updatePermissions`, `unityCatalog.updateMetastore`
(owner), `unityCatalog.update*` with owner change, `accounts.setAdmin`/`removeAdmin`/`setAccountAdmin`/
`removeAccountAdmin`/`addPrincipalToGroup`/`addPrincipalsToGroup`/`removePrincipalsFromGroup`/`createGroup`/
`removeGroup`/`add`/`activateUser`/`deactivateUser`/`delete`/`generateDbToken`, `workspace.changeWorkspaceAcl`/
`updatePermissionAssignment`, `jobs.changeJobAcl`, `clusters.changeClusterAcl`, `databrickssql.changeEndpointAcls`,
`deltaPipelines.changePipelineAcls`, `apps.changeAppsAcl`, `secrets.putAcl`/`deleteAcl`, `postgres.changeProjectAcl`/
`createRole`, `serving*.change*Acl`. Account-level UC rows have `workspace_id = '0'` — filter with
`workspace_id IN (:ws,'0') AND coalesce(request_params['workspace_id'], workspace_id) IN (:ws, '0')` and keep
the date window narrow (one-day scans of workspace '0' take ~1–2 min on this metastore; 30 days takes >5 min).

Noise filters (agreed 2026-12-09): UC owner changes on the Databricks-managed `system` catalog are excluded (internal
SPs re-own `system.__internal_*` ~25 K times/day; grants on `system.*` are kept); `clusters.create/edit/start` for
Databricks-managed serverless VMs (`kind SERVERLESS_*`) and serverless-pipeline clusters are excluded from
provisioning_events. Model-serving events arrive as service `serverlessRealTimeInference`.

### perm_changes  (serve: yes) — snapshot diffs (scheduled reconciliation)
change_id PK, detected_at, change_type (`ADDED`/`REMOVED`), domain (`uc_grant`, `workspace_acl`, `group_membership`,
`admin`, `entitlement`, `ownership`), principal_key, principal_name, securable_type, securable, privilege,
from_snapshot, to_snapshot, actor (from privilege_events correlation within ±2 h, else null), event_time,
audit_event_id, is_sensitive, is_sandbox, collected_at.

### perm_snapshots  (serve: yes)
snapshot_id PK, collected_at, finished_at, duration_s, counts (JSON: principals, groups, uc_grants, workspace_acls,
findings, …), status (`ok`/`partial`), notes, collected_by.

### unused_grants  (serve: yes)
grant_key, grantee, principal_key, securable_full_name, privilege, last_used_at (system.access.table_lineage /
query history by that principal on that table, 90 days), days_unused, collected_at. Direct TABLE grants only.

### sensitive_tables  (serve: yes)
table_full_name PK, catalog_name, schema_name, table_name, classes (JSON array of class_tag), pii_columns (int),
latest_detected_time, collected_at.

---

## Cost domain

Cost basis vocabulary (the UI shows it on every number):
- **billed** — `system.billing.cost.effective_cost` (after negotiated discounts) — the authoritative number.
- **list** — `system.billing.cost.list_cost`.
- **estimate** — computed by us (forecasts, savings, labour, idle cost); always labelled with its method.
- **allocated** — shared cost spread by a rule (chargeback); always labelled with the rule.
Cloud infrastructure (VM, storage, network): `system.billing.cloud_infra_cost` is EMPTY on this account → shown as
"not available — integration required" (AWS CUR / Azure Cost Management export), never estimated as if billed.

### cost_daily  (serve: yes) — 90 days, grain = day × workspace × sku × resource × identity
usage_date, workspace_id, workspace_name, billing_origin_product, sku_name, usage_unit, is_serverless,
resource_type (`CLUSTER`, `SQL_WAREHOUSE`, `JOB`, `PIPELINE`, `SERVING_ENDPOINT`, `APP`, `NOTEBOOK`, `LAKEBASE`,
`VECTOR_SEARCH`, `AI_GATEWAY`, `OTHER`), resource_id, resource_name, job_id, pipeline_id, warehouse_id, cluster_id,
endpoint_name, app_name, identity (run_as → owned_by → created_by; SP = application id), identity_type,
tag_business_unit, tag_department, tag_team, tag_environment, tag_project, tag_cost_center (from `custom_tags` via the
key map in the job param `tag_keys` JSON; then the app's `pcc.cost_mapping` overlays workspace→BU/env),
usage_quantity, list_cost, billed_cost, discount_cost (= list − billed), collected_at.
Source: `system.billing.cost` joined to `system.billing.usage` on `cost.related_usage_record_id = usage.record_id`
(verify the join live and record the match-rate in `coverage`; unmatched cost rows still count with null metadata).

### cost_hourly  (serve: yes) — last 72 h, near-real-time spend
usage_hour (timestamp: hour start UTC), workspace_id, billing_origin_product, billed_cost, list_cost, collected_at.

### cost_by_query  (serve: yes) — top 5 000 statements by cost, 30 days (`system.billing.attributed_cost` ⋈ `system.query.history`)
statement_id PK, usage_date, workspace_id, warehouse_id, executed_by, statement_type, query_preview (first 300
chars), duration_ms, read_bytes, attributed_list_cost, query_tags (JSON), collected_at. Basis = **list** (attributed
cost is list-priced) — label it.

### job_cost  (serve: yes) — 30 days
job_id, workspace_id, job_name, run_as, creator, compute_kind (`serverless`, `job_cluster`, `all_purpose`), runs,
failed_runs, billed_cost, failed_run_cost (estimate: cost of runs whose result_state ≠ SUCCEEDED), avg_duration_min,
last_run_at, is_sandbox, collected_at.

### cost_anomalies  (serve: yes)
anomaly_id PK (sha1 scope_type|scope_key|usage_date), usage_date, scope_type (`workspace`, `product`, `sku`,
`resource`, `identity`), scope_key, scope_label, actual_cost, expected_cost (trailing 28-day median), mad, z_score
(robust), deviation_pct, severity (critical z≥6 & Δ≥$500 · high z≥4.5 & Δ≥$200 · medium z≥3.5 & Δ≥$50), top_drivers
(JSON: up to 5 child keys with Δ$), detected_at, collected_at. Only billed cost.

### cost_forecast  (serve: yes) — per workspace and per billing_origin_product + total
scope_type, scope_key, forecast_date, actual_cost (null for future), forecast_cost, p10, p90, method
(`dow-seasonal linear trend, 56-day fit`), month_to_date, projected_month_end, collected_at.

### compute_inventory  (serve: yes)
resource_key PK (`<type>:<id>`), resource_type (`CLUSTER`, `SQL_WAREHOUSE`, `SERVING_ENDPOINT`, `INSTANCE_POOL`,
`APP`, `LAKEBASE_PROJECT`), resource_id, resource_name, workspace_id, owner, cluster_source (UI/JOB/API/PIPELINE…),
state (live from API for the collector's workspace; latest `system.compute.*` row otherwise), node_type, driver_node_type,
min_workers, max_workers, autotermination_minutes, auto_stop_mins, warehouse_size, dbr_version, is_gpu, tags (JSON),
created_at, last_state_change_at, billed_cost_30d, is_sandbox, collected_at.

### utilization  (serve: yes) — 7 days
resource_key PK, resource_type, running_hours, avg_cpu_pct, p95_cpu_pct, avg_mem_pct (clusters: system.compute.node_timeline),
query_count (warehouses: system.query.history), idle_running_hours (warehouse up with no query in the hour),
requests (serving: system.serving.endpoint_usage), collected_at.

### optimization_recs  (serve: yes)
rec_id PK (stable sha1), rec_type (`IDLE_CLUSTER`, `NO_AUTOTERMINATION`, `LONG_AUTOTERMINATION`,
`UNDERUTILIZED_CLUSTER`, `IDLE_WAREHOUSE`, `WAREHOUSE_AUTOSTOP_HIGH`, `OVERSIZED_WAREHOUSE`, `ALL_PURPOSE_FOR_JOBS`,
`FAILED_JOB_SPEND`, `IDLE_SERVING_ENDPOINT`, `OLD_RUNTIME`, `UNTAGGED_SPEND`), severity, title, resource_type,
resource_id, resource_name, workspace_id, owner, evidence (JSON), est_monthly_savings (decimal), savings_basis (text,
always an **estimate** with its method), action_type (from `contracts/actions.md`, null = advisory), action_params
(JSON), is_sandbox, first_seen_at, collected_at.

### provisioning_events  (serve: yes) — 30 days, from audit (`clusters.create/edit/start`, `databrickssql.createEndpoint/editEndpoint/startEndpoint`, `serving*.create*`, `apps.create`, `postgres.createProject`)
event_id PK, event_time, workspace_id, actor, action_name, resource_type, resource_id, resource_name, size_label
(node type × workers, warehouse size, …), is_gpu, est_hourly_cost (estimate from list_prices; null if unknown),
is_unusual (GPU, > 8 workers, warehouse ≥ Large, or actor never provisioned before), is_sandbox, collected_at.

### labor_activity  (serve: yes) — admin/operations effort (estimate input)
month, principal_key, principal_name, role (`workspace_admin`, `metastore_admin`, `operator`), active_hours
(distinct 15-minute buckets × 0.25 with admin/ops actions: permissions, cluster/warehouse/job management, SCIM),
action_count, collected_at. The app applies `pcc.rate_card` → labour estimate (basis **estimate**). Support/ticket
effort is NOT available → `coverage` row `itsm` = not_available (integration: ServiceNow/Jira).

### workspaces  (serve: yes)
workspace_id PK, workspace_name, workspace_url, status, is_monitored, is_collector_workspace, billed_cost_30d,
coverage (JSON per source), collected_at. Also one account-estate row per run in `estate_summary`
(workspaces_total, workspaces_with_spend_30d, account_billed_30d) — counts only, no other workspace names.

### list_prices  (serve: yes) — current list price per sku (system.billing.list_prices where price_end_time is null)
sku_name PK, cloud, usage_unit, price_usd, collected_at.

---

## Platform tables

### coverage  (serve: yes) — what is real, partial, missing
source_key PK, domain (`security`/`cost`/`ops`), label, status (`live` · `partial` · `not_available`), detail,
row_count, last_collected_at, integration_required (text or null), docs_url. Minimum rows: `scim_workspace`,
`group_membership_account`, `account_admins`, `uc_grants`, `workspace_acls`, `audit_privilege_events`,
`activity`, `data_classification`, `billing_cost`, `billing_cost_usage_join`, `cloud_infra_cost`,
`attributed_cost`, `node_timeline`, `query_history`, `itsm`, `idp_federation` (Okta/Entra sign-in + MFA logs),
`cloud_iam` (AWS IAM roles behind instance profiles / storage credentials), `notifications` (Slack/email).

### collector_runs  (serve: yes)
run_id PK, job_name, task, started_at, finished_at, status, rows_written (JSON), error, snapshot_id.

### sandbox_resources  (serve: yes) — ownership ledger written by setup (the ONLY live-remediation targets)
resource_key PK (`<type>:<id>`), resource_type (`UC_SCHEMA`, `UC_TABLE`, `SERVICE_PRINCIPAL`, `WORKSPACE_GROUP`,
`SQL_WAREHOUSE`, `JOB`, `CLUSTER`), resource_id, resource_name, created_by, created_at, purpose.

### app_settings  (serve: yes) — small key/value settings written by setup tasks
key PK, value, updated_at, collected_at. Keys: `genie_space_id`, `genie_space_title`.
