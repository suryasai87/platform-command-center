"""Additive, idempotent Lakebase migrations for the app-owned schema (``PCC_APP_SCHEMA``, default ``pcc``).

Files: ``app/backend/core/migrations/NNN_<name>.sql`` (``NNN`` = 3 digits), applied in numeric order, each in its
own transaction, recorded in ``<app_schema>.schema_migrations (name, checksum, applied_at)``. Number ranges:

    001–099 foundation (001_core = the complete pcc schema of contracts/app_store.md)
    100–199 backend-security · 200–299 backend-workflow · 300–399 backend-cost

Rules for a migration file:

* additive + idempotent (``CREATE … IF NOT EXISTS``, ``ADD COLUMN IF NOT EXISTS``, ``INSERT … ON CONFLICT DO
  NOTHING``); never edit an applied file — add a new number (a changed checksum is logged, not re-run);
* it runs with ``search_path = <app_schema>, public`` so unqualified names land in the app schema;
* SQL runs WITHOUT parameters: a literal ``%`` needs no escaping, and several statements per file are fine;
* placeholders (plain text replacement, so JSON braces are safe):
  ``{app_schema}`` quoted schema identifier · ``{app_schema_literal}`` the name as an SQL string ·
  ``{serving_schema}`` quoted identifier · ``{catalog_literal}`` · ``{schema_literal}`` (gold) ·
  ``{sandbox_schema_literal}`` · ``{workspace_id_literal}`` · ``{workspace_name_literal}`` · ``{deployer_literal}``
  (literals are ``''`` when unknown).

``run_all()`` runs at startup in a background thread (retried by app.py; a store outage never blocks startup):
it creates the schema, takes a session advisory lock (one runner per schema), applies pending files and returns
the outcome (kept for ``/api/health``). The app service principal runs it on first deploy, so it creates and
**owns** ``pcc``. Local dev must use another schema (``pcc_dev``, see scripts/run_local.sh).

``ensure()`` lets a write retry a failed startup run (at most every 10 s) and raises StoreUnavailable if the schema
still is not ready. ``self_check(names)`` reports missing indexes / constraints / triggers.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from psycopg import sql

from backend.core.config import get_settings
from backend.core.errors import StoreUnavailable, classify_store_error
from backend.core.jsonutil import iso_ts

log = logging.getLogger("pcc.migrations")

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
FILE_RE = re.compile(r"^(\d{3})_([a-z0-9_]+)\.sql$")
RETRY_EVERY_S = 10.0

# Objects the safety rules depend on — /api/health reports any that are missing (tracks extend via REQUIRED).
CORE_REQUIRED = [
    "app_role_grant_active_uq", "audit_log_append_only", "audit_log_no_truncate", "audit_log_hash_uq",
    "remediation_request_active_uq", "approval_request_approver_uq", "approval_sod_check",
    "action_token_one_use_uq", "alert_dedupe_key_key", "alert_open_status_idx", "watch_item_target_uq",
]


@dataclass(frozen=True)
class Migration:
    number: int
    name: str            # file stem, e.g. "001_core" — the key in schema_migrations
    path: Path
    text: str

    @property
    def checksum(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()[:16]


_run_lock = threading.Lock()
_state: dict[str, Any] = {"status": "pending", "applied": [], "skipped": [], "error": None, "at": None,
                          "attempts": 0, "schema": None, "available": []}
_last_attempt = 0.0


def discover(directory: Path | None = None) -> list[Migration]:
    """All migration files in numeric order. Raises ValueError for a bad file name or a duplicate number."""
    d = Path(directory or MIGRATIONS_DIR)
    found: dict[int, Migration] = {}
    for p in sorted(d.glob("*.sql")):
        m = FILE_RE.match(p.name)
        if not m:
            raise ValueError(f"migration file {p.name!r} must be named NNN_lowercase_name.sql")
        n = int(m.group(1))
        if n in found:
            raise ValueError(f"duplicate migration number {n:03d}: {found[n].path.name} and {p.name}")
        found[n] = Migration(n, p.stem, p, p.read_text(encoding="utf-8"))
    return [found[n] for n in sorted(found)]


def _literal(value: str | None) -> str:
    return sql.Literal(value or "").as_string(None)


def placeholders() -> dict[str, str]:
    s = get_settings()
    return {
        "{app_schema_literal}": _literal(s.app_schema),
        "{app_schema}": sql.Identifier(s.app_schema).as_string(None),
        "{serving_schema}": sql.Identifier(s.serving_schema).as_string(None),
        "{catalog_literal}": _literal(s.catalog),
        "{schema_literal}": _literal(s.schema),
        "{sandbox_schema_literal}": _literal(s.sandbox_schema),
        "{workspace_id_literal}": _literal(s.workspace_id),
        "{workspace_name_literal}": _literal(_workspace_name()),
        "{deployer_literal}": _literal(s.deployer),
    }


def _workspace_name() -> str:
    host = get_settings().host
    return host.split("//", 1)[-1].split(".", 1)[0] if host else ""


def render(text: str) -> str:
    """Replace the placeholders (longest key first so ``{app_schema_literal}`` wins over ``{app_schema}``)."""
    out = text
    for key, value in sorted(placeholders().items(), key=lambda kv: -len(kv[0])):
        out = out.replace(key, value)
    return out


def _lock_key(schema: str) -> int:
    return int(hashlib.sha256(f"pcc-migrations:{schema}".encode()).hexdigest()[:15], 16)


def run_all(directory: Path | None = None) -> dict:
    """Apply pending migrations. Never raises: the outcome is returned and kept for /api/health."""
    global _last_attempt
    from backend.core import lakebase

    with _run_lock:
        _last_attempt = time.time()
        schema = get_settings().app_schema
        applied: list[str] = []
        skipped: list[str] = []
        _state["attempts"] += 1
        try:
            items = discover(directory)
            _state["available"] = [m.name for m in items]
            lakebase._check_ident(schema)  # noqa: SLF001 — refuse odd schema names before any DDL
            ident = sql.Identifier(schema)
            with lakebase.connection() as conn:
                conn.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(ident))
                conn.execute(sql.SQL("CREATE TABLE IF NOT EXISTS {}.schema_migrations (name TEXT PRIMARY KEY, "
                                     "checksum TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())").format(ident))
                key = _lock_key(schema)
                conn.execute("SELECT pg_advisory_lock(%s)", (key,))
                try:
                    done = {r[0]: r[1] for r in conn.execute(
                        sql.SQL("SELECT name, checksum FROM {}.schema_migrations").format(ident)).fetchall()}
                    for m in items:
                        if m.name in done:
                            if done[m.name] != m.checksum:
                                log.warning("migration %s changed since it was applied (add a new file instead)", m.name)
                            skipped.append(m.name)
                            continue
                        with conn.transaction():
                            conn.execute(sql.SQL("SET LOCAL search_path TO {}, public").format(ident))
                            conn.execute(render(m.text))
                            conn.execute(sql.SQL("INSERT INTO {}.schema_migrations (name, checksum) VALUES (%s, %s) "
                                                 "ON CONFLICT (name) DO NOTHING").format(ident), (m.name, m.checksum))
                        applied.append(m.name)
                        log.info("migration applied: %s", m.name)
                finally:
                    conn.execute("SELECT pg_advisory_unlock(%s)", (key,))
            _state.update(status="ok", applied=applied, skipped=skipped, error=None, schema=schema, at=_now())
            _seed_runtime()
        except Exception as exc:  # noqa: BLE001 — startup must never crash on a store outage
            err = classify_store_error(exc) if not isinstance(exc, ValueError) else StoreUnavailable(str(exc), code="bad_migration")
            log.warning("migrations failed: %s", err.detail)
            _state.update(status="failed", applied=applied, skipped=skipped, error=err.detail, schema=schema, at=_now())
        return dict(_state)


def _seed_runtime() -> None:
    """Best effort after a successful run: make sure the collector's own workspace is in ``monitored_workspace``
    when its id was not known at render time (resolved through the SDK)."""
    from backend.core import lakebase
    from backend.core.config import workspace_client

    if get_settings().workspace_id:
        return
    try:
        rows = lakebase.app_query("SELECT count(*) AS n FROM monitored_workspace")
        if rows and int(rows[0]["n"]) > 0:
            return
        wid = str(workspace_client().get_workspace_id())
        lakebase.app_query(
            "INSERT INTO monitored_workspace (workspace_id, workspace_name, added_by, enabled, note) "
            "VALUES (%s, %s, 'system', true, 'the collector''s own workspace (seeded at first start)') "
            "ON CONFLICT (workspace_id) DO NOTHING", (wid, _workspace_name() or None))
    except Exception as exc:  # noqa: BLE001
        log.info("runtime seed skipped: %s", exc)


def _now() -> str:
    return iso_ts(dt.datetime.now(dt.timezone.utc))


def state() -> dict:
    return dict(_state)


def reset_state() -> None:
    """Tests: forget previous runs."""
    global _last_attempt
    _last_attempt = 0.0
    _state.update(status="pending", applied=[], skipped=[], error=None, at=None, attempts=0, schema=None, available=[])


def ensure() -> None:
    """Writes call this first: retry a failed/pending run at most every 10 s; raise if still not applied."""
    if _state["status"] == "ok":
        return
    if time.time() - _last_attempt >= RETRY_EVERY_S:
        run_all()
    if _state["status"] != "ok":
        raise StoreUnavailable(f"the app's Lakebase schema is not ready: {_state['error'] or 'migrations pending'}",
                               code="not_provisioned")


def self_check(required: list[str] | None = None) -> list[str]:
    """Names (indexes, constraints, triggers) in the app schema that are missing. Raises StoreUnavailable."""
    from backend.core import lakebase

    names = list(required if required is not None else CORE_REQUIRED)
    if not names:
        return []
    schema = get_settings().app_schema
    with lakebase.connection() as conn:
        rows = conn.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = %(s)s "
            "UNION SELECT c.conname FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = %(s)s "
            "UNION SELECT t.tgname FROM pg_trigger t JOIN pg_class r ON r.oid = t.tgrelid "
            "JOIN pg_namespace n ON n.oid = r.relnamespace WHERE n.nspname = %(s)s AND NOT t.tgisinternal",
            {"s": schema}).fetchall()
    present = {r[0] for r in rows}
    return [n for n in names if n not in present]


def tables() -> list[str]:
    """Tables currently in the app schema (raises StoreUnavailable)."""
    from backend.core import lakebase

    rows = lakebase.app_query("SELECT tablename FROM pg_tables WHERE schemaname = %s ORDER BY tablename",
                              (get_settings().app_schema,))
    return [r["tablename"] for r in rows]
