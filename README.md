# Platform Command Center

**Enterprise Databricks Cost, Security & Governance Command Center** — a Databricks App on Lakebase for a platform
administrator / principal architect. One place to see **who has access to what, at which privilege level, through
which path and why**, every dollar spent, near-real-time privilege and spend alerts, and to **act** — revoke,
suspend, roll back, stop, resize or submit for review — through an approval-gated, signed, audited workflow.

It reads **real telemetry** of the workspace it is deployed to (system tables, Unity Catalog information_schema, SCIM,
the Permissions API, audit logs). Where Databricks telemetry is insufficient it says so and names the integration
required, instead of presenting an estimate as fact. Without a deployment, the app falls back to a labelled
synthetic estate ("Northwind Health (synthetic)"), which is what the screenshots in `docs/screenshots/` show.

- Full documentation: [docs/PROJECT_DOCUMENTATION.md](docs/PROJECT_DOCUMENTATION.md)
- Contracts (source of truth): [contracts/](contracts/)

## What it does

| Area | Highlights |
|---|---|
| **Security & Governance** (highest priority) | Posture score; user-centric **and** object-centric Access Explorer with permission paths (principal → nested groups → grant → inherited) across UC securables and workspace objects; privileged identities (workspace / metastore admins, owners, MANAGE, ALL PRIVILEGES, token admins…); 18 risk rules (admin sprawl, dormant privileged, excessive / broad grants, PII exposure, orphaned identities, least privilege, escalation); SoD engine with admin-editable rules; access certification campaigns; snapshot history, diffs and privilege-change timeline; SOC 2 / ISO 27001 / NIST 800-53 / HIPAA control status |
| **Near-real-time alerts** | In-app fast-lane poller (every 2 min: watched UC objects, workspace ACLs, SP entitlements) + audit job (every 30 min: privilege actions incl. account-level UC events) + snapshot diffs (every 4 h); each alert shows identity, resource, exact privilege, granting actor, timestamp, permission source, risk class and potential impact; 24 h lookback, relevance rules and an admin-editable suppression list keep the inbox actionable |
| **Remediation** | ~20 governed actions (UC revoke/grant/owner, ACL remove/add, identity suspend/reactivate, entitlements, group membership, cluster/warehouse/job/serving cost actions, submit for review); one canonical plan (exact API calls, rollback, CLI, blast radius); approval policy by risk (two-person, break-glass with justification + post-hoc review); HMAC one-use confirm token; `FOR UPDATE` + partial UNIQUE indexes; **live only on an app-owned sandbox**, recorded dry-run everywhere else; rollback |
| **Cost Intelligence** | Billed (effective) vs list cost reconciled to `system.billing.cost`; drill-down by workspace, product, SKU, resource, identity, job, warehouse, cluster, endpoint and tags; anomalies (robust z), forecast with p10–p90, budgets with projected breach, idle / underutilised compute and optimisation recommendations with method-labelled savings estimates; chargeback / showback (direct or proportional allocation); admin labour estimate |
| **Accountability** | Hash-chained, tamper-evident audit trail of every app action with verify + export; every export logged |
| **Ask Genie** | Conversational analytics over the gold tables — read-only; actions always go through Remediation |
| **Platform** | How It Works (animated flow + Where it runs), ER data-model explorer (Architecture → Domains → Entities → Columns, SVG/PNG export), Integrations & Coverage, Admin (in-app role delegation, monitored workspaces, policies, SoD rules, approval policy, watchlist, channels, jobs) |

## Architecture

```
system tables · UC information_schema · SCIM · Permissions API · audit
        │  (read-only)
        ▼
 jobs: setup · collect (every 4 h) · audit (every 30 min) · executor (break-glass, app-triggered)
        │
        ▼
 UC gold  <catalog>.platform_cc  (Delta, row-filtered, hist_* snapshots)  ──▶ Genie space (read-only)
        │  load_serving (DELETE+COPY per table, one transaction)
        ▼
 Lakebase  platform-command-center  ── pcc_serving (collector output)  +  pcc (app store, app-SP owned)
        ▲                                                                 alerts · requests · approvals · tokens
        │                                                                 · certifications · hash-chained audit
 Databricks App (FastAPI + React) ── fast-lane poller (2 min) ── executors: app SP (sandbox live) / job / dry-run
```

## Layout

| Path | What |
|---|---|
| `contracts/` | data contract, app store, actions, API — single source of truth |
| `src/collector/` | collector jobs: `common/` (IO, Lakebase loader, parsers), `security/` (identities, grants, ACLs, rules, diffs, audit events), `cost/` (cost, anomalies, forecast, recs, labour) |
| `src/setup/` | `setup_uc.py` (schemas, row filter, sandbox), `grant_app.py`, `genie_space.py` |
| `src/executor/` | break-glass executor notebook (sandbox identity actions) |
| `app/` | FastAPI monolith: `backend/core` (config, tiers, Lakebase, roles, audit chain, migrations), `security`, `admin`, `alerts`, `remediation`, `certification`, `audit`, `cost`, `genie`, `platform`; `static/` = built UI |
| `frontend/` | React 19 + Vite + Tailwind v4 UI |
| `resources/` | bundle jobs + app |
| `scripts/` | `deploy.sh`, `run_local.sh`, `test_backend.sh` |
| `tests/` | collector + backend tests; frontend tests live next to each page; `tests/ui/live_screens.py` (Playwright) |

## Quick start

Requirements: Databricks CLI ≥ 0.250 with a profile for a workspace where you are a workspace admin (the collector
reads SCIM, workspace ACLs and system tables; the setup job creates a sandbox of three inert service principals, a
group, a 2X-Small serverless warehouse and a no-op job — the ONLY objects the app may change live), Unity Catalog
system tables enabled, a catalog you can create schemas in, and a SQL warehouse.

```bash
export BUNDLE_VAR_catalog=<your-catalog> BUNDLE_VAR_warehouse_id=<warehouse-id>
scripts/deploy.sh -t demo -p <profile> --verify-profile <oauth-profile>   # full: UI → secret → bundle → app → setup → verify
scripts/deploy.sh -t demo -p <profile> --code-only                        # UI + app code only
scripts/test_backend.sh                   # backend tests (offline)
cd frontend && npx vitest run             # UI tests
python3 -m pytest tests/collector         # collector tests (offline)
PCC_FORCE_TIER=synthetic scripts/run_local.sh   # local run on the synthetic estate (http://localhost:8060)
```
