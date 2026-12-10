# `backend.core` — the shared interface every backend track codes against

Foundation track, 2026-12-09. Import from `backend.core.*`; never import the reference app. Tests:
`scripts/test_backend.sh` (offline + local PostgreSQL), `scripts/test_backend.sh tests/backend/core/test_core_live.py -m live`.

## Configuration — `core.config`

```python
get_settings() -> Settings            # frozen; every PCC_* variable is documented in the module docstring
reset_settings() -> None              # tests / after an env change (also drops the workspace client)
workspace_client() -> WorkspaceClient # cached; the app SP on Apps, PCC_PROFILE locally
workspace_host() -> str               # "https://…" or "" — never raises
preload_sdk() -> None                 # app.py calls it before starting threads (concurrent first SDK imports deadlock)
```

`Settings` fields: `app_name, catalog, schema (platform_cc), sandbox_schema (platform_cc_sandbox), serving_schema
(pcc_serving), app_schema (pcc on Apps, pcc_dev locally), warehouse_id, lakebase_project, lakebase_branch (production),
lakebase_endpoint (primary), lakebase_database, platform_admins (deployer first), execution_mode
("sandbox_live" | "dry_run"; unknown → dry_run), allow_mutations, setup_job_id, collect_job_id, audit_job_id,
executor_job_id, genie_space_id, action_confirm_key (secret, repr-hidden), host, workspace_id, force_tier, profile,
local_user, cache_ttl_s (30), synthetic_as_of, version, on_databricks_apps`.
Derived: `deployer`, `kiosk` (= not allow_mutations), `uc_schema`, `uc_table(t)`, `sandbox_prefix`, `endpoint_path`.

## Errors — `core.errors`

```python
AppError(status, detail, code=None, *, extra=None)       # body() → {"detail", "code", **extra}
BadRequest(detail, code=None, *, extra=None)    # 400  (alias ValidationFailed)
Forbidden(...)  # 403 · NotFound(...) # 404 · Conflict(...) # 409 · StoreUnavailable(...) # 503 · KioskMode(...) # 503 "kiosk"
classify_store_error(exc) -> AppError           # psycopg → typed: 23505→409 duplicate, 23xxx→400, 42P01/42501→503 not_provisioned …
```

app.py maps every `AppError` to `{detail, code}` with its status; pydantic validation → 400 `validation`.

## Writes — `core.writes` (order 400 → 503 → 403 → 409)

```python
guard_write(user=None, *, roles=(), exact=False)   # 503 kiosk / schema not ready / circuit open, then 403 role
transaction()  # context manager → psycopg conn in ONE transaction, search_path = pcc, public; errors classified
require_writable() / require_store()
```

Write endpoint pattern: pydantic body (400) → your own 400 checks → `writes.guard_write(user, roles=(...))` →
`with writes.transaction() as conn:` (`SELECT … FOR UPDATE`, 409 on version drift) → `audit.record(..., conn=conn)` →
`reader.invalidate(...)` if cached reads change. Do **not** put `Depends(require_roles(...))` on a write endpoint (it
would answer 403 before 400). `platform_admin` satisfies every role check unless `exact=True`.

## Lakebase — `core.lakebase`

```python
serving_query(sql, params=None, *, also_app=False) -> list[dict]  # READ ONLY txn, search_path = pcc_serving[, pcc], public
app_query(sql, params=None) -> list[dict]                         # one statement on the app schema (search_path = pcc, public)
transaction(timeout=None)                                          # ctx manager; prefer writes.transaction() for governed writes
connection(timeout=None)                                           # raw pooled autocommit connection (breaker-aware)
fetch_all(conn, sql, params=None) -> list[dict] · ping() -> ms · pool() · close_all() · pg_user() · search_path()
```

One pool on the live branch; OAuth credential minted per physical connection (refreshed 5 min before expiry,
`max_lifetime` 50 min), `check=ConnectionPool.check_connection`, local-only `hostaddr` fallback via `dig`. Any outage →
`StoreUnavailable` (503). **psycopg `%` rule:** once params are passed (even `()`), write every literal `%` as `%%`.
Use `psycopg.sql.Identifier` for names; never format user input into SQL.

## Warehouse — `core.warehouse`

```python
query(sql, params=None, timeout_s=50) -> list[dict]   # Statement Execution, wait_timeout ≤ 50 s then poll; typed rows
execute(sql, params=None, timeout_s=120) -> None · ping() -> ms
WarehouseError(message, kind)   # kind: not_configured | not_found | permission | timeout | failed
```

Named parameters only (`:name`; str/int/float/bool/date/datetime/None — expand lists into `:p0, :p1…`).

## Reads — `core.reader` (THE choke point; reads never raise for data problems)

```python
read_table(table, *, columns=None, where=None, order_by=None, limit=None, since=None, until=None) -> ReadResult
aggregate(table, *, group_by, measures={alias: (sum|min|max|count|avg, col | "*")}, where=None, since=None, until=None)
read_sql(key, *, pg_sql, wh_sql, params=None, fixture=None, types=None) -> ReadResult
envelope(result, data=None) -> {"source", "as_of", "degraded_reason", "data"}     # data defaults to result.rows
combine(*results) -> ReadResult            # one source / as_of / reason for a view built from several reads
safe_read(build, empty) -> envelope        # the body of every GET: recompute on synthetic on a bug, else empty()
parallel({name: fn}) · fixture_rows(table) · invalidate(prefix=None) · force_tier(t) · tier_override(t) · tier_status()
ReadResult(rows, source ∈ {lakebase, warehouse, synthetic}, as_of, degraded_reason, table, home); .degraded
```

* Tier order: Lakebase `pcc_serving.<t>` → warehouse `` `catalog`.`schema`.<t> `` → synthetic fixture
  (`backend.data.fixtures`). `hist_*` tables are warehouse-home (not "degraded" there).
* `where={col: value | [values] | None}` (=, IN, IS NULL); `since/until=(col, date|datetime|"YYYY-MM-DD")` inclusive;
  `order_by="col desc, col2"` (NULLS LAST everywhere). Unknown table/column → `ValueError` (programming error).
* Every tier is projected onto `core.catalog` columns and coerced: DATE `YYYY-MM-DD`, TIMESTAMP `…Z`, JSON columns stay
  JSON **text** (decode with `jsonutil.loads`).
* `as_of` = newest `collected_at` of the rows (collector snapshot time), else read time; synthetic = fixture anchor.
* Missing table / permission falls through without tripping the breaker; 2 transient failures open a tier for 30 s.
* `read_sql`: `pg_sql` uses `%(name)s` (+ `%%` rule) and may say `{serving}` / `{app}`; `wh_sql` uses `:name` and `{uc}`;
  `fixture` = rows or a callable (usually built from `reader.fixture_rows(table)`) so synthetic mode answers too.
* TTL cache (`PCC_CACHE_TTL_S`, 30 s): call `reader.invalidate("<table or key prefix>")` after a write that changes it.

## Catalog — `core.catalog`

`tables() -> {name: TableSpec(name, domain, columns{col: SPARK_TYPE}, pk, serve, description)}`, `spec(t)`,
`serving_tables()`, `history_tables()`. Mirrors `contracts/data_contract.md` (+ `estate_summary`, `hist_uc_grants`,
`hist_workspace_acls`); `cost_hourly` uses the collector's `usage_hour`. A test parses the contract and fails on drift.

## Identity & roles — `core.identity`, `core.roles`

```python
get_user(request) -> User(email, display_name, roles: frozenset[str])   # FastAPI dependency; never raises
require_roles(*roles) -> dependency → User | 403 {detail, code: "forbidden", required_roles}
check(user, *roles) · user_for(email) -> User
User.can(*roles)  # any of them; platform_admin passes · User.has(role)  # exact · .is_platform_admin · .anonymous
roles.ROLES = (platform_admin, security_admin, finops_admin, approver, auditor, viewer); roles.GRANTABLE (no viewer)
roles.roles_of(email) -> frozenset · admin_source(email) -> deployer|bootstrap|granted|None · effective_admins()
roles.grant_role(actor, email, role, reason, *, request=None) -> dict
roles.revoke_role(actor, email, role, reason, *, request=None) -> dict
roles.list_grants(include_revoked=False) -> {"bootstrap": [...], "grants": [...], "roles": [{role, label}]}
roles.store_status() -> {ok, error} · roles.invalidate()
```

* Identity: `X-Forwarded-Email` / `X-Forwarded-Preferred-Username` on Apps; `PCC_LOCAL_USER` locally; no header on Apps
  → `anonymous@unknown` with no role. Every identified request upserts `pcc.user_seen` (background, ≤ 1 per 5 min).
* Effective roles = bootstrap (`PCC_PLATFORM_ADMINS` → platform_admin) ∪ active `pcc.app_role_grant` (10 s cache,
  invalidated on grant/revoke) ∪ viewer. Store down → bootstrap admins keep working; grant/revoke → 503.
* Guards: 400 bad email / unknown or non-grantable role / reason < 3 chars → 503 → 403 not a platform_admin (exact) →
  409 `already_granted` · `not_granted` · `bootstrap_admin` · `last_admin`. Every change is audited in the same txn.

## Audit chain — `core.audit`

```python
record(actor, action, subject_type, subject_id, detail=None, *, request=None, conn=None, actor_roles=None) -> seq
verify_chain(since_seq=None) -> {"ok", "checked", "first_bad_seq", "reason", "last_seq", "last_hash", "verified_at"}
recent(limit=100, *, subject_type=None, subject_id=None, actor=None, before_seq=None) -> list[dict]
row_hash(row) -> hex · payload(row) · GENESIS = "0" * 64
```

`hash = sha256(prev_hash || canonical_json({seq, at, actor, actor_roles, action, subject_type, subject_id, detail, ip,
user_agent, prev_hash}))`, inserts serialised by `pg_advisory_xact_lock`, seq taken after the lock, `at` hashed with
microseconds. Pass `conn=` to write inside your transaction (the row rolls back with your change). `actor` = email or
`system:<component>` (system actors carry no roles). Actions are dotted verbs: `role.grant`, `alert.status`,
`request.submit`, `request.approve`, `request.execute`, `export.csv`, `policy.update` … Put `BREAK_GLASS: true` in
`detail` for break-glass approvals. UPDATE / DELETE / TRUNCATE on `audit_log` raise for everyone.

## Migrations — `core.migrations`

Files `app/backend/core/migrations/NNN_name.sql`, numeric order, each in its own transaction, recorded in
`<app_schema>.schema_migrations`. **Ranges: 001–099 foundation · 100–199 backend-security · 200–299 backend-workflow ·
300–399 backend-cost.** Additive + idempotent only; never edit an applied file (add a new number). SQL runs without
params (no `%%`), with `search_path = <app_schema>, public`. Placeholders (text replacement):
`{app_schema}` `{app_schema_literal}` `{serving_schema}` `{catalog_literal}` `{schema_literal}`
`{sandbox_schema_literal}` `{workspace_id_literal}` `{workspace_name_literal}` `{deployer_literal}`.

`001_core.sql` = the COMPLETE `pcc` schema of `contracts/app_store.md`: every table + `version/updated_at` on mutable
ones, partial UNIQUE indexes (`app_role_grant_active_uq`, `remediation_request_active_uq`, `action_token_one_use_uq`),
`approval_request_approver_uq`, `alert_dedupe_key_key`, `alert_open_status_idx`, the audit append-only + no-truncate
triggers, the `approval_sod_check` trigger (approver ≠ requester unless the risk's policy allows self / break-glass;
break-glass reason ≥ 20 chars is a CHECK), `plan_hash` must be 64-hex, role `pcc_collector_reader` (NOLOGIN; USAGE on
the schema + SELECT on `monitored_workspace`, `remediation_request`) and the seeds (approval_policy, 6 sod rules, 7
policy keys incl. `fast_lane_interval_s`=120 and `alert_rules`, rate_card, `in_app` channel, the collector's
workspace, watch items for admins group / all SP entitlements / the catalog / sandbox schema + 3 tables).
`run_all()` · `ensure()` · `state()` · `self_check(names=None)` · `tables()` · `discover()` · `CORE_REQUIRED`.
A package can export `REQUIRED = ["index_or_trigger_name", …]` in its `__init__` — `/api/health` reports any missing.

## Optional packages (mounted by app.py)

`backend.{security,admin,alerts,remediation,certification,audit,cost,genie}.router` must export `router` (APIRouter;
prefix `/api/...` or no prefix → app.py adds `/api`), optionally `ROUTERS` (more routers) and `on_startup()` (called
once, in its own thread, after migrations succeed — e.g. the alerts poller; it must survive store outages itself). A
missing or broken package never stops the app; `/api/health → modules` says why. GET errors never 5xx (labelled empty
envelope); write errors → `{detail, code}`.

## Synthetic tier — `backend.data.fixtures`

`rows(table)`, `has(table)`, `tables()`, `as_of()`, `estate()`, `COMPANY = "Northwind Health (synthetic)"`. Every
`serve: yes` table (+ hist_*) column-for-column; deterministic (fixed seed, anchor `PCC_SYNTHETIC_AS_OF`); fictional
`*.northwind-health.example` identities only. Planted stories are listed in the module docstring.

## Platform endpoints (always 200)

* `GET /api/health` → `{status, app_name, version, execution_mode, kiosk, store: {lakebase: {ok, latency_ms, error,
  checked_at, project, branch, serving_schema, app_schema}, warehouse: {…, warehouse_id, gold}}, sources: {lakebase,
  warehouse, synthetic}, tiers: {breakers, pinned, synthetic}, migrations: {status, error, applied, available, at,
  missing?}, modules: {pkg: {mounted, error?, routes?, on_startup?}}, time}`
* `GET /api/me` → `{email, display_name, roles[], is_platform_admin, admin_source, anonymous, kiosk, execution_mode,
  app_name, version, role_store: {ok, error}}`
* `GET /api/platform/resources` → `{items: [{group, label, url|null, detail}], groups[], workspace_host, note}`

## Shell contracts the frontend already calls (build them in your track)

* `GET /api/alerts/summary` (backend-workflow) → `{open, critical?, high?, by_severity?: {critical, high, medium, low}}`
  (envelope or plain). Polled every 30 s by the bell; 404/empty → no badge.
* `GET /api/search?q=` (backend-security) → `{results: [{kind, id, label, sublabel?, route}]}` (envelope or plain);
  `route` is an app path the UI navigates to. 404 → "Search is not available yet".

## Tests

Put package tests in `tests/backend/<package>/test_<package>_*.py` (unique basenames — pytest runs in prepend mode).
`from conftest import as_user, needs_pg, DEPLOYER, BOOTSTRAP`; fixtures `client`, `workspace`, `fake_warehouse`,
`local_lakebase` (real Postgres with all migrations applied — `.outage()`, `.query()`, `.serving_schema`).
