# Platform Command Center — Project Documentation

Enterprise Databricks **Cost, Security & Governance Command Center**, built as a Databricks App on Lakebase for a
platform administrator / principal architect. It reads the real telemetry of the workspace it is deployed to; without a
deployment it falls back to a labelled synthetic estate ("Northwind Health (synthetic)").

> One place to understand every dollar spent, every privilege granted, every security exposure, and every
> opportunity for immediate corrective action — without navigating multiple administrative consoles.

## 1. Brief → implementation

The brief asked for an interactive, operationally actionable application (not a static dashboard) with two primary
areas — **Security, Access & Governance (highest priority)** and **Cost Intelligence & Optimization** — and six
qualities. How each is met:

| Quality | Implementation |
|---|---|
| **Visibility** | Real telemetry of the monitored workspaces: principals and nested group memberships (SCIM), every UC privilege + ownership row (metastore-wide information_schema), workspace object ACLs (Permissions API), privileged identities, 90 days of daily cost reconciled to `system.billing.cost` |
| **Traceability** | Permission paths (principal → nested groups → grant → inherited) on every access row; privilege events parsed from the audit log (actor, target, exact privilege, time, source IP); snapshot history + diffs; privilege-change timeline; cost attributed to workspace / product / SKU / resource / identity / job / warehouse / tags |
| **Intelligence** | 18 security rules (admin sprawl, dormant privileged, excessive / broad grants, PII exposure, orphaned identities, least privilege, unused grants, escalation, config risk), SoD engine with editable rules, posture score, compliance control status; cost anomalies (robust z), forecast with p10–p90, budget projection, 12 optimisation rules |
| **Alerting** | Fast-lane poller (every 2 min, leader-elected) on the watch list + audit job (every 30 min) + cost rules; in-app inbox with bell badge; alert detail shows identity, resource, exact privilege, granting actor, timestamp, permission source, risk class and potential impact |
| **Actionability** | ~20 governed remediation actions from findings, alerts, certifications and recommendations; one canonical plan (exact API calls, rollback, CLI, blast radius incl. residual access); approval policy; HMAC one-use token; live on the sandbox, recorded dry-run elsewhere; rollback |
| **Accountability** | Hash-chained audit log of every app action (verify + CSV export), execution log of every API call, logged exports, break-glass post-hoc reviews, certification evidence |

Implementation priority followed the brief: security visibility → privilege monitoring → automated alerts → access
remediation → cost transparency → cost optimisation → predictive intelligence. All seven stages are live.

## 2. Architecture

```
SOURCES (read-only)                COLLECT                         STORE                               APP
system.billing.* / access.* /      setup job (once)                UC gold demo_catalog            FastAPI + React (Databricks App)
compute.* / lakeflow.* / query.*   collect job  (every 4 h)  ───▶  .platform_cc (Delta, row filter,  ─▶ reads: Lakebase pcc_serving →
/ data_classification.*            audit job    (every 30 min)     hist_* snapshots 90 d)               warehouse gold → synthetic fixture
UC information_schema              load_serving (DELETE+COPY,      Lakebase platform-command-center     writes: Lakebase pcc (app-SP owned)
SCIM + Permissions API             one tx per table)          ───▶ pcc_serving (31 tables)           fast-lane poller (2 min)
                                                                   pcc (app store, 28+ tables)        executors: app SP / job / dry-run
                                   Genie space (read-only) over gold                                   Genie proxy (read-only)
```

- **Identities:** collectors run as the deployer (a workspace admin) — in an enterprise this is a dedicated collector
  service principal with account + metastore admin. The app runs as its own service principal with least privilege
  (SELECT on gold, MANAGE only on the sandbox schema, CAN_MANAGE on sandbox compute, CAN_MANAGE_RUN on the collect /
  audit / executor jobs, CAN_VIEW on setup, READ on the confirm-key secret).
- **Never crash:** every read goes through one choke point (`app/backend/core/reader.py`) with three tiers and a
  source pill on every page; reads never answer 5xx; writes fail loudly in the order 400 → 503 → 403 → 409.
- **Row filter on gold:** `demo_catalog` grants `account users` ALL_PRIVILEGES, so every gold table carries the row
  filter `platform_cc.pcc_reader()` (workspace admins + deployer + app SP only).

### Resources (created by the bundle; ids appear on How It Works → Where it runs)
| Resource | Name |
|---|---|
| App | `platform-command-center` (its own service principal) |
| Lakebase | project `platform-command-center` (PG17, 0.5–4 CU), branch production, db databricks_postgres, schemas `pcc_serving` + `pcc` |
| UC | `<catalog>.platform_cc` (gold), `<catalog>.platform_cc_sandbox` (sandbox) |
| Jobs | `platform-command-center-setup` · `-collect` (every 4 h) · `-audit` (every 30 min) · `-executor` (app-triggered) |
| Genie | space "platform-command-center · Cost & Access analytics" (14 gold tables) |
| Warehouse | the `warehouse_id` you pass (CAN_USE only) |
| Secret | scope `platform-command-center`, key `action-confirm-key` (created by scripts/deploy.sh) |
| Sandbox | 3 inert SPs (etl / contractor / reporting bot), group `pcc-sandbox-ops`, a 2X-Small serverless warehouse, a no-op job, 3 synthetic tables |

## 3. Security, Access & Governance

### Data collected (collect job, ~5 min)
- SCIM users / groups (transitive closure with nesting paths, cycle-safe) / service principals with entitlements;
  `admins` membership; metastore owner.
- UC privileges from `system.information_schema.*_privileges` (metastore, catalog, schema, table, volume, external
  location, storage credential, connection, function, credential) incl. inherited rows, plus ownership rows;
  PII sensitivity from `system.data_classification.results`.
- Workspace ACLs via the Permissions API: jobs, Genie spaces, serving endpoints, pipelines, dashboards, apps,
  Lakebase projects, warehouses, secret scopes, directories (/Shared + first level, /Repos first level), cluster
  policies, clusters, token authorization.
- Last activity per principal (audit + query history, 90 days), unused direct grants (table lineage), privilege
  events from the audit log (account-level UC rows included).

### Rule catalogue
| Rule | Severity | What |
|---|---|---|
| SEC-ADM-001 | high | workspace admins > 10 |
| SEC-ADM-002 | high | dormant workspace / metastore admin (≥ 30 d) |
| SEC-ADM-003 | high | service principal is a workspace admin |
| SEC-UC-001 | critical | ALL_PRIVILEGES / MANAGE on a catalog to a broad grantee |
| SEC-UC-002 | critical | PII-classified tables readable by a broad grantee |
| SEC-UC-003 | medium | catalog/schema privilege granted directly to a user |
| SEC-UC-004 | high | sensitive metastore privilege to a user / broad group |
| SEC-UC-005 | high | grant / ownership held by a deactivated or unknown principal |
| SEC-UC-006 | low | direct table grant unused ≥ 90 d |
| SEC-UC-007 | medium | dormant catalog / location / credential owner |
| SEC-WS-001 | high | CAN_MANAGE / owner on a workspace object to a broad grantee |
| SEC-WS-002 | high | broad token-creation permission |
| SEC-ID-001 | medium | service principal idle ≥ 90 d still holding access |
| SEC-ESC-002 | high | principal gained OWNER / MANAGE / CAN_MANAGE in 7 d |
| SEC-SOD-* | per rule | separation-of-duties violations (app-computed, broad groups excluded) |

### Posture score
`score = 100 − Σ_s M_s·(1 − e^(−w_s·n_s/M_s))` with first-finding weights critical 15 / high 6 / medium 2 / low 0.5 and
caps 45 / 30 / 15 / 10; n = open findings (sandbox excluded, SoD included) + ½ × accepted risk. Grades A ≥ 90 … F.

### Compliance
18 controls across SOC 2 (CC6.1/6.2/6.3/6.6/7.2), ISO 27001 (A.5.15/5.16/5.18/8.2/8.15), NIST 800-53
(AC-2/5/6, AU-6/9) and HIPAA (164.308(a)(3)/(a)(4), 164.312(b)), each derived from findings + workflow evidence +
telemetry coverage, with a rationale. `not_assessed` where telemetry is missing — never a fake pass.

## 4. Near-real-time alerts

| Path | Cadence | Identity | Covers |
|---|---|---|---|
| Fast lane (in-app poller, leader-elected via `pg_try_advisory_lock`) | 120 s | app SP | UC permissions of watched securables, workspace ACLs of watched objects, all-SP entitlements, SP members of watched groups |
| Audit job → `privilege_events` → poller | 30 min (+ audit lag) | deployer | UC grants (account-level events), admin / account-admin changes, group membership, ACL changes, identity create / deactivate, tokens |
| Collector snapshot diff → `perm_changes` | 4 h | deployer | everything, incl. user membership of groups |
| Cost rules | each cycle | app | anomalies ≥ high, budget thresholds, projected budget breaches, unusual provisioning |

Alert hygiene: only events inside the 24 h lookback alert; group adds alert only for privileged / watched / sandbox
groups; known automation actors can be listed in `alert_suppressions` (Admin → Policies, audited). 

Fast-lane alerts are later **enriched** with the granting actor / event time / event id from the audit path.
Honest limit: a non-admin SP cannot read SCIM group members, so user membership of `admins` is covered by the
audit job (≤ 30 min) and the snapshot (≤ 4 h); the poller shows such items as `audit_only` with the reason.

## 5. Remediation (contracts/actions.md)

- **Workflow:** draft → pending_approval → approved → executing → executed / failed; rejected / cancelled / expired;
  rollback = a new governed request; submit_for_review → in_review → closed.
- **Plan:** one canonical `plan()` backs the preview and the execution: exact calls, rollback, CLI, blast radius with
  residual access ("still ALL_PRIVILEGES via account users on the catalog").
- **Risk per plan:** one identity on one object = medium; group / broad grantee = high (critical at catalog level);
  granting MANAGE / ALL_PRIVILEGES / OWNER = critical; rollback by the executor = low.
- **Approval policy (admin-editable, floors enforced):** critical/high → second approver; medium → second approver or
  break-glass (≥ 20-char justification, BREAK_GLASS in the audit chain, auto post-hoc review); low → self.
- **Token:** `pcc1.<claims>.<HMAC-SHA256>` over request id + version + plan hash + actor + exp (600 s) + jti; one use
  (partial UNIQUE index); replay returns the recorded result; drift → STALE 409.
- **Scope (sandbox-live):** live only on sandbox ledger objects (`sandbox_resources`);
  everything else is a recorded dry-run labelled "Dry-run — no change made"; hard deny list (admins group, metastore
  owner, account / metastore admins, the app SP, the deployer, the metastore).
- **Executors:** `app_sp` (in-process: UC grants, ACLs, warehouse / job / cluster / serving actions); `privileged_job`
  (break-glass executor job running as the deployer for SCIM identity changes — re-verifies token, state, approvals,
  scope and plan hash, returns JSON; the app records the result).

## 6. Cost Intelligence & Optimization

- **Basis vocabulary on every number:** billed (`system.billing.cost.effective_cost`), list, estimate (forecast,
  savings, labour, idle cost — always with method), allocated (chargeback rule).
- **Reconciliation:** 30-day Σ billed in gold equals Σ effective_cost in `system.billing.cost`; the cost ⋈ usage join
  (`cost.related_usage_record_id = usage.record_id`) matches ≈ 99.9 % of rows (misses = newest hours).
- **Not available (integration required):** cloud infrastructure cost (VM / storage / network) —
  `system.billing.cloud_infra_cost` may be empty → AWS CUR / Azure Cost Management export into UC;
  support / ticket effort → ServiceNow / Jira export; Slack / email notifications → webhook secret.

## 7. Coverage — what you can trust today
| Source | Status |
|---|---|
| SCIM (workspace), UC grants, workspace ACLs, activity, data classification, unused grants, audit privilege events, billing cost (+ usage join), attributed cost, node timeline, query history | live |
| Account-group membership (146 account groups not assigned to the workspace), notifications (in-app only) | partial |
| Account admins, IdP sign-in / MFA (Okta / Entra), cloud IAM behind instance profiles / credentials, cloud infra cost, ITSM effort | not available — integration named in the app |

## 8. Tests and results
| Suite | Result |
|---|---|
| Collector (offline pytest: parsers, rules, closure, diffs, cost models, forecast, recs, registry ↔ contract) | 268 passed |
| Backend (offline pytest incl. real local Postgres for migrations, audit chain, workflow state machine, tokens, alert tuning) | 489 passed, 2 skipped (live-only) |
| Frontend (vitest + RTL, every page, tsc) | 254 passed, typecheck clean |
| Live e2e on a deployed app as the app SP | simulate MANAGE on the sandbox PII table → critical alert within ~2 min → remediate → break-glass → token → live revoke → alert remediated (verified) → token replay returns the recorded result → audit chain verifies |
| Live UI smoke (`tests/ui/live_screens.py`, Playwright) | 24 / 24 pages OK, 0 console errors, served from Lakebase / live APIs |
| Fresh install in a second workspace | `scripts/deploy.sh` first try: every setup task, migrations, poller, demo loop and 24 / 24 pages green |

### Found and fixed during the build
| Issue | Fix |
|---|---|
| UNION ALL over information_schema views took > 29 min on serverless | one query per view + per-catalog split of table_privileges on 16 threads → collect 270 s |
| `__file__` is None on serverless spark_python_task | shared bootstrap + `globals().get("__file__") is None` guard |
| databricks-sdk ≥ 0.81 (protobuf 7) breaks Spark in the same environment | Lakebase REST via the preinstalled SDK's `api_client.do`; psycopg only |
| UC owner changes on `system.__internal_*` (~25 K/day) flooded privilege events | excluded (grants on system.* kept) |
| hist_uc_grants would grow ~540 K rows per snapshot | history keeps direct + ownership rows only (1.59 M derivable rows pruned) |
| SoD GRANT_MANAGER × AUDIT_READER flagged ~3 K principals (`account users` reads `system`) | broad-grantee capabilities excluded; the rule ships disabled (migration 101) |
| Non-admin app SP cannot read SCIM group members | SP-list fallback + `audit_only` mode with reason; audit job covers user membership |
| Re-escalation to an identical state was de-duplicated | dedupe key includes the previous poll time (regression test) |
| Concurrent first imports of `databricks.sdk.service` deadlocked | `preload_sdk()` before any thread |
| The 14-day audit backfill turned historical events into ~4 200 alerts (routine account-wide group adds, offboarding) | 24 h alert lookback, relevance rules (privileged / watched / sandbox groups only; deactivations no alert; admin removal low), one-time audited retirement (`alert.retire`) |
| Databricks clean-room automation SP self-grants MANAGE on clean-room output catalogs  | admin-editable `alert_suppressions` policy (migration 203; admin grants never suppressed); existing ones dismissed with notes |
| Alert inbox listed dismissed alerts by default | inbox defaults to `active` (open → remediating) |
| Job status unreadable by the app SP | `setup-job` CAN_VIEW app resource |

## 9. Runbook
- Full deploy: `export BUNDLE_VAR_catalog=<catalog> BUNDLE_VAR_warehouse_id=<warehouse-id>` then
  `scripts/deploy.sh -t demo -p <profile> --verify-profile <oauth-profile>` (UI → secret → bundle → app → setup job →
  grants → Genie CAN_RUN → verify 200 + RUNNING; app proxies reject PATs, so the verify profile must be OAuth).
  Code only: add `--code-only`. Flip `schedule_pause_status` to UNPAUSED once the collectors are verified.
- Data refresh now: Admin → Jobs → Run now (collect / audit), or `databricks jobs run-now <collect job id>`.
- After a fresh install: list known automation actors in Admin → Policies → `alert_suppressions` and triage the first
  alert backlog.
- Add a monitored workspace: Admin → Monitored workspaces (system-table facts follow on the next collect; SCIM / ACL
  facts need a collector in that workspace — shown in Coverage).
- Delegate roles: Admin → App roles (any email, reason required; the deployer is the bootstrap admin).
- Tests: `scripts/test_backend.sh`, `python3 -m pytest tests/collector`, `cd frontend && npx vitest run`,
  `tests/ui/live_screens.py --url <app>`.
- Cost of running it: collect (≈ 15 min serverless every 4 h) + audit (≈ 2.5 min every 30 min) + Lakebase 0.5–4 CU
  (kept awake by the 2-minute poller) + app compute (MEDIUM).

## 10. Contracts
`contracts/data_contract.md` (tables), `contracts/app_store.md` (Lakebase `pcc`), `contracts/actions.md`
(remediation), `contracts/api.md` (endpoints). Change a contract first, then the code;
`python3 scripts/build_data_model.py` regenerates the ER model (a drift test enforces it).
