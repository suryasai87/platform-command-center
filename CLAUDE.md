# Platform Command Center — project memory

Enterprise Databricks **Cost, Security & Governance Command Center** for a Senior Principal Architect / Platform
Administrator, as a Databricks App on Lakebase. It reads REAL telemetry (system tables, Unity Catalog, SCIM,
Permissions API, audit logs) of the monitored workspaces — it is NOT a static dashboard: every finding, alert and
recommendation can be investigated and remediated through a governed, approval-gated, audited workflow.

Implementation priority (from the brief): Security visibility → Privilege monitoring → Automated alerts → Access
remediation → Cost transparency → Cost optimisation → Predictive intelligence. Security is the highest priority.

## Contracts (single source of truth — read these first)
- `contracts/data_contract.md` — every gold (Delta) + serving (Lakebase `pcc_serving`) table the collector writes.
- `contracts/app_store.md` — the app's own Lakebase schema `pcc` (alerts, requests, approvals, tokens, audit chain…).
- `contracts/actions.md` — remediation action catalogue, workflow states, approval policy, sandbox-live scope.
- `contracts/api.md` — every API endpoint and response shape (backend ↔ frontend).
Change a contract in its file first, then the code. Never fork a private copy.

## Honesty rules (from the brief — enforce in code and copy)
- Label every number with its basis: **billed** (system.billing.cost effective_cost), **list**, **estimate**
  (forecast, savings, labour, idle cost — always with its method), **allocated** (chargeback rule).
- Where telemetry is missing, show "not available — integration required: X" (the `coverage` table), never an
  estimate dressed as fact. Known gaps on this account: cloud_infra_cost empty (no VM/storage/network cost), account
  admins + account-group membership need account-level APIs, IdP (Okta/Entra) logs, cloud IAM, ITSM tickets.
- Unknown ≠ false: `is_account_admin` NULL means unknown; say "unknown".
- Remediation: LIVE only on sandbox ledger objects; everything else is a recorded dry-run labelled
  "Dry-run — no change made". Genie answers questions; it never acts.

## Pages (frontend routes; sidebar order)
`/` Command Center (exec summary: posture, open critical alerts, MTD billed vs budget, top actions)
`/how-it-works` (animated flow + architecture + Where it runs) — FIRST in the sidebar per house rule
Security & Governance: `/security` overview · `/security/alerts` · `/security/access` (user-centric + object-centric
explorer with permission paths) · `/security/privileged` · `/security/findings` · `/security/certifications` ·
`/security/history` (snapshots, diffs, privilege-change timeline) · `/security/compliance`
Cost Intelligence: `/cost` overview · `/cost/explorer` (drill-down) · `/cost/anomalies` (spend + provisioning alerts)
· `/cost/budgets` (budgets + forecast) · `/cost/optimization` · `/cost/chargeback` (showback/chargeback + labour)
Operations: `/remediation` (requests + approvals) · `/audit` (hash-chained audit trail) · `/genie` (Ask Genie)
Platform: `/data-model` (ER explorer) · `/coverage` (integrations & coverage) · `/admin`

## Layout and ownership (parallel build — stay inside your area)
| Path | Owner track |
|---|---|
| `databricks.yml`, `resources/jobs.yml` (structure), `CLAUDE.md`, `contracts/` | lead |
| `src/setup/{setup_uc,grant_app}.py`, `src/collector/common/`, `src/collector/security/`, `tests/collector/security/`, `tests/collector/common/` | collector-security |
| `src/collector/cost/`, `src/setup/genie_space.py`, `tests/collector/cost/` | collector-cost |
| `app/app.py`, `app/backend/core/`, `app/backend/routers/__init__.py`, `app/backend/platform/`, `frontend/` shell + components + build config, `scripts/run_local.sh`, `scripts/test_backend.sh` | foundation (then handed over) |
| `app/backend/security/`, `app/backend/admin/`, `app/backend/platform/` (after foundation) | backend-security |
| `app/backend/alerts/`, `app/backend/remediation/`, `app/backend/certification/`, `app/backend/audit/`, `src/executor/` | backend-workflow |
| `app/backend/cost/`, `app/backend/genie/` | backend-cost |
| `frontend/src/pages/security/**`, `frontend/src/pages/remediation/**`, `frontend/src/pages/audit/**` | frontend-security |
| `frontend/src/pages/{cost,command-center,how-it-works,data-model,coverage,admin,genie}/**` | frontend-cost-platform |
| `resources/app.yml`, `scripts/deploy.sh`, `docs/`, `README.md` | lead |
Tests for a backend package live in `tests/backend/<package>/`. Frontend tests sit next to the page (`*.test.tsx`).

## Workspace
- Deploy to any workspace where you are a workspace admin, Unity Catalog system tables are enabled, and you can create
  schemas in a catalog: `export BUNDLE_VAR_catalog=<catalog> BUNDLE_VAR_warehouse_id=<warehouse-id>` then
  `scripts/deploy.sh -t demo -p <profile> --verify-profile <oauth-profile>` (app proxies reject PATs — the verify
  profile must be OAuth). The app SP gets CAN_USE on the warehouse only; never resize a shared warehouse.
- Account-level system tables span every workspace in the account — show account counts only, never other
  workspaces' names.

## House rules (from the global standards)
- Modern stack: React 19 + Vite + TS + Tailwind v4 HSL tokens + framer-motion + recharts + lucide; FastAPI monolith
  serves the built UI from `app/static` (bundles under `/_app`).
- How It Works first in the sidebar (animated dots flow + Where it runs); ER data-model explorer on `/data-model`.
- Never crash: reads Lakebase `pcc_serving` → warehouse gold → shipped synthetic fixture (labelled), one choke
  point, reads never 5xx, a source pill on every page; writes fail loudly (400 → 503 → 403 → 409).
- Deployer is admin automatically (`PCC_PLATFORM_ADMINS`); admins grant roles to any email in-app; never hard-code
  an email (a test greps shipped code for `suryasai`).
- In-app roles: `platform_admin`, `security_admin`, `finops_admin`, `approver`, `auditor`, `viewer` (default for
  any signed-in workspace user = `viewer`).
- Confirm-before-write boundary for every platform change (agentic-app-patterns write boundary, applied to human
  actions): one canonical plan function, HMAC one-use token, `FOR UPDATE`, partial UNIQUE indexes, idempotent replay.
- npm via `https://registry.npmjs.org/`, pip via `https://pypi.org/simple/`.
- Bind `$DATABRICKS_APP_PORT`; stage the built UI into `app/static` (sync honours .gitignore).

## Traps (inherited — do not rediscover)
- `system.access.audit` UC events are account-level: `workspace_id='0'` with `request_params['workspace_id']`; keep
  windows narrow (1 day ≈ 1–2 min; 30 days > 5 min). Workspace-level filters alone silently return 0 UC rows.
- `system.query.history.executed_by` / audit `user_identity.email` = application id for SPs.
- `system.lakeflow.jobs` / `system.compute.clusters` / `system.compute.warehouses` are SCD — take the latest row per id.
- Serverless job tasks report `sys.exit(0)` as FAILED — exit only on error. Statement Execution `wait_timeout` 5–50 s.
- App SP connects to Lakebase only as a LAKEBASE_OAUTH_V1 identity role (`databricks postgres create-role`); the app
  `postgres` resource auto-creates it on bind. Grants on `pcc_serving` are given by the deployer (owner) in grant_app,
  with `ALTER DEFAULT PRIVILEGES` so reloaded tables keep them.
- psycopg3: every literal `%` must be `%%` once params are passed (even an empty tuple); pool
  `check=ConnectionPool.check_connection` (scale-to-zero drops idle connections).
- Laptop → Lakebase can time out (IP ACL / VPN flaps) — retry; the deployed app is unaffected.
- A brand-new app's FIRST deployment infers its start command; keep `app/app.py` flat (`python app.py`).
- CLI v1.20: `--var` splits on commas — use `BUNDLE_VAR_x=a,b`.

## After a fresh install
- The setup job creates the sandbox ledger (3 inert SPs, group `pcc-sandbox-ops`, a 2X-Small serverless warehouse, a
  no-op job, 3 synthetic tables in `<catalog>.platform_cc_sandbox`) — the ONLY objects the app may change live.
- List known automation actors (e.g. a Databricks clean-room service principal that self-grants MANAGE on clean-room
  output catalogs) in Admin → Policies → `alert_suppressions`, then triage the first alert backlog.
- App-SP limit: SCIM group members are denied to a non-admin SP → `admins` / group watch items run `audit_only`.

## Runbook
- Full: `scripts/deploy.sh -t demo -p <profile> --verify-profile <oauth-profile>`; add `--code-only` for code only.
- Tests: `scripts/test_backend.sh`, `python3 -m pytest tests/collector`, `cd frontend && npx vitest run`,
  `uv run … --with playwright python tests/ui/live_screens.py --url <app>` (24 routes, real-data screenshots).
- Contracts change → `python3 scripts/build_data_model.py` (drift test).
