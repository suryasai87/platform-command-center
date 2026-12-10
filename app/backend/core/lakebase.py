"""Lakebase (autoscale Postgres) — one connection pool on the live branch of ``PCC_LAKEBASE_PROJECT``.

Two schemas in one database:

* ``pcc_serving`` (``PCC_SERVING_SCHEMA``) — loaded by the collector; the app only READS it (``serving_query``).
* ``pcc`` (``PCC_APP_SCHEMA``) — owned by the app service principal, created by ``core.migrations``; the app's
  own state (alerts, requests, approvals, tokens, audit chain …). Writes go through ``transaction()``.

Connection details:

* Host: ``GET /api/2.0/postgres/projects/{p}/branches/{b}/endpoints/{e}`` → ``status.hosts.host`` (``PGHOST``,
  injected by the app's ``postgres`` resource, is the fallback; ``PCC_LAKEBASE_HOST`` pins it).
* Password: a short-lived OAuth credential, ``POST /api/2.0/postgres/credentials {"endpoint": …}``, minted per
  physical connection from a cache refreshed 5 min before expiry; ``max_lifetime`` 50 min keeps every pooled
  connection under the ~1 h credential TTL.
* Role: ``PGUSER`` → ``DATABRICKS_CLIENT_ID`` (the app SP — a LAKEBASE_OAUTH_V1 identity role) →
  ``PCC_LAKEBASE_USER`` → the CLI user locally.
* ``check=ConnectionPool.check_connection``: a scaled-to-zero endpoint drops idle connections.
* macOS resolvers sometimes fail on Lakebase's long host names → locally only, ``hostaddr`` is pinned via ``dig``
  (TLS still uses ``host`` for SNI).

psycopg rule: once params are passed (even an empty tuple / dict) every literal ``%`` in the SQL must be written
``%%`` (``LIKE 'a%%'``). Without params the SQL is sent as-is. Prefer ``psycopg.sql.Identifier`` for names.

Every failure to reach the store raises ``StoreUnavailable`` (503); statement errors are classified by
``errors.classify_store_error`` (duplicate → 409, constraint → 400, missing table/permission → 503 not_provisioned).
"""
from __future__ import annotations

import calendar
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from typing import Any, Iterator

import psycopg
from psycopg import sql as psql
from psycopg_pool import ConnectionPool

from backend.core.breakers import BREAKERS
from backend.core.config import get_settings, workspace_client
from backend.core.errors import AppError, StoreUnavailable, classify_store_error
from backend.core.jsonutil import parse_ts

log = logging.getLogger("pcc.lakebase")

_TOKEN_CUSHION_S = 300          # refresh a credential 5 min before it expires
_DEFAULT_TOKEN_TTL_S = 3300
_MAX_LIFETIME_S = 3000          # < 50 min: never pool_recycle=3600 (== the token TTL)
_CONNECT_TIMEOUT_S = 8
_POOL_TIMEOUT_S = 10.0
_PLAIN_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class _Store:
    """Endpoint resolution, credential cache and the connection pool of the live branch."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._host: str | None = None
        self._hostaddr: str | None = None
        self._token: str | None = None
        self._token_exp = 0.0
        self._pool: ConnectionPool | None = None

    @property
    def endpoint(self) -> str:
        s = get_settings()
        if not s.lakebase_project:
            raise StoreUnavailable("PCC_LAKEBASE_PROJECT is not configured", code="not_configured")
        return s.endpoint_path

    @property
    def host(self) -> str:
        with self._lock:
            if self._host is None:
                pinned = os.environ.get("PCC_LAKEBASE_HOST")
                if pinned:
                    self._host = pinned
                else:
                    try:
                        res = workspace_client().api_client.do("GET", f"/api/2.0/postgres/{self.endpoint}")
                        self._host = res["status"]["hosts"]["host"]  # type: ignore[index]
                    except AppError:
                        raise
                    except Exception:
                        if os.environ.get("PGHOST"):
                            self._host = os.environ["PGHOST"]
                        else:
                            raise
                self._hostaddr = _fallback_hostaddr(self._host)  # type: ignore[arg-type]
            return self._host  # type: ignore[return-value]

    def token(self) -> str:
        with self._lock:
            if self._token is None or time.time() > self._token_exp - _TOKEN_CUSHION_S:
                res = workspace_client().api_client.do(
                    "POST", "/api/2.0/postgres/credentials", body={"endpoint": self.endpoint},
                    headers={"Accept": "application/json", "Content-Type": "application/json"})
                if not isinstance(res, dict) or not res.get("token"):
                    raise StoreUnavailable(f"Lakebase did not return a credential for {self.endpoint}")
                exp = parse_ts(res.get("expiration_time") or res.get("expire_time"))
                self._token_exp = float(calendar.timegm(exp.timetuple())) if exp else time.time() + _DEFAULT_TOKEN_TTL_S
                self._token = str(res["token"])
            return self._token

    def conninfo(self) -> str:
        s = get_settings()
        parts = {
            "host": self.host, "port": os.environ.get("PGPORT", "5432"), "dbname": s.lakebase_database,
            "user": pg_user(), "sslmode": "require", "connect_timeout": str(_CONNECT_TIMEOUT_S),
            "application_name": s.app_name[:60], "options": f"-c search_path={search_path()}",
        }
        if self._hostaddr:
            parts["hostaddr"] = self._hostaddr
        return psycopg.conninfo.make_conninfo(**parts)

    def pool(self) -> ConnectionPool:
        with self._lock:
            if self._pool is None:
                store = self

                class _TokenConnection(psycopg.Connection):  # type: ignore[type-arg]
                    """Mints (or reuses) a valid OAuth credential for every new physical connection."""

                    @classmethod
                    def connect(cls, conninfo: str = "", **kwargs: Any):  # type: ignore[override]
                        kwargs["password"] = store.token()
                        return super().connect(conninfo, **kwargs)

                self._pool = ConnectionPool(
                    self.conninfo(), connection_class=_TokenConnection, kwargs={"autocommit": True},
                    min_size=1, max_size=10, max_lifetime=_MAX_LIFETIME_S, max_idle=300, timeout=_POOL_TIMEOUT_S,
                    check=ConnectionPool.check_connection, name="pcc-lakebase", open=True, reconnect_timeout=60)
            return self._pool

    def close(self) -> None:
        with self._lock:
            pool, self._pool = self._pool, None
            self._token, self._token_exp, self._host, self._hostaddr = None, 0.0, None, None
        if pool is not None:
            try:
                pool.close(timeout=2)
            except Exception:  # noqa: BLE001 — closing a dead pool must never fail a request
                log.debug("pool close failed", exc_info=True)


_store = _Store()


def _fallback_hostaddr(host: str) -> str | None:
    """Locally only: resolve with ``dig`` when the system resolver fails on Lakebase's long host names."""
    if get_settings().on_databricks_apps:
        return None
    try:
        socket.getaddrinfo(host, 5432)
        return None
    except OSError:
        pass
    dig = shutil.which("dig")
    if not dig:
        return None
    try:
        out = subprocess.run([dig, "+short", host], capture_output=True, text=True, timeout=5).stdout.split()
    except (OSError, subprocess.SubprocessError):
        return None
    for line in out:
        if line.count(".") == 3 and all(p.isdigit() for p in line.split(".")):
            return line
    return None


def pg_user() -> str:
    for var in ("PGUSER", "DATABRICKS_CLIENT_ID", "PCC_LAKEBASE_USER"):
        if os.environ.get(var):
            return os.environ[var]
    return workspace_client().current_user.me().user_name or ""


def _check_ident(*names: str) -> None:
    bad = [n for n in names if not _PLAIN_IDENT.match(n or "")]
    if bad:
        raise StoreUnavailable(f"invalid Postgres schema name(s) {bad} — use lowercase identifiers", code="not_configured")


def search_path() -> str:
    """Default ``search_path`` of pooled connections: ``<app_schema>,<serving_schema>,public``."""
    s = get_settings()
    _check_ident(s.app_schema, s.serving_schema)
    return f"{s.app_schema},{s.serving_schema},public"


# ---------------------------------------------------------------------------------------------- public API

def pool() -> ConnectionPool:
    """The (cached) connection pool of the live branch. Raises StoreUnavailable when it cannot be built."""
    try:
        return _store.pool()
    except AppError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise StoreUnavailable(f"Lakebase unavailable: {type(exc).__name__}: {str(exc)[:200]}") from exc


@contextmanager
def connection(timeout: float | None = None) -> Iterator[psycopg.Connection]:
    """A pooled autocommit connection (``with conn.transaction():`` for writes — or use ``transaction()``).

    Raises StoreUnavailable when no connection can be obtained — immediately while the circuit breaker is open
    (2 failed acquisitions → 30 s), so a dead store never stalls every request for the pool timeout. Errors
    raised by the caller's statements propagate unchanged."""
    breaker = BREAKERS["lakebase"]
    if breaker.is_open():
        err = StoreUnavailable(f"Lakebase unavailable (circuit open after repeated failures: "
                               f"{breaker.last_error or 'unavailable'})", code="circuit_open")
        err.breaker_counted = True  # type: ignore[attr-defined]
        raise err
    try:
        p = pool()
        conn = p.getconn(timeout=timeout or _POOL_TIMEOUT_S)
    except Exception as exc:  # noqa: BLE001
        err = exc if isinstance(exc, AppError) else StoreUnavailable(
            f"Lakebase unavailable: {type(exc).__name__}: {str(exc)[:200]}")
        if not (isinstance(err, AppError) and err.code == "not_configured"):
            breaker.fail(err.detail if isinstance(err, AppError) else str(err))
            err.breaker_counted = True  # type: ignore[attr-defined]
        if err is exc:
            raise
        raise err from exc
    breaker.ok()
    try:
        yield conn
    finally:
        try:
            p.putconn(conn)
        except Exception:  # noqa: BLE001 — returning to a closed pool closes the connection
            log.debug("putconn failed", exc_info=True)


def fetch_all(conn: psycopg.Connection, query: Any, params: Any = None) -> list[dict]:
    """Run a statement and return dict rows (empty list for statements without a result)."""
    with conn.cursor() as cur:
        cur.execute(query, params)
        if cur.description is None:
            return []
        cols = [d.name for d in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]


def _local_path(*schemas: str) -> psql.Composed:
    _check_ident(*schemas)
    return psql.SQL("SET LOCAL search_path TO {}, public").format(psql.SQL(", ").join(psql.Identifier(s) for s in schemas))


def serving_query(query: Any, params: Any = None, *, also_app: bool = False) -> list[dict]:
    """Read-only statement against the serving schema (``search_path = pcc_serving[, pcc], public``, inside a
    ``READ ONLY`` transaction). Raises StoreUnavailable / classified errors."""
    s = get_settings()
    schemas = (s.serving_schema, s.app_schema) if also_app else (s.serving_schema,)
    try:
        with connection() as conn:
            with conn.transaction():
                conn.execute(psql.SQL("SET TRANSACTION READ ONLY; ") + _local_path(*schemas))
                return fetch_all(conn, query, params)
    except AppError:
        raise
    except psycopg.Error as exc:
        raise classify_store_error(exc) from exc


def app_query(query: Any, params: Any = None) -> list[dict]:
    """One statement against the app schema (``search_path = pcc, public``), autocommit. For a multi-statement
    write use ``transaction()``. Raises StoreUnavailable / classified errors."""
    s = get_settings()
    try:
        with connection() as conn:
            with conn.transaction():
                conn.execute(_local_path(s.app_schema))
                return fetch_all(conn, query, params)
    except AppError:
        raise
    except psycopg.Error as exc:
        raise classify_store_error(exc) from exc


@contextmanager
def transaction(timeout: float | None = None) -> Iterator[psycopg.Connection]:
    """One Lakebase transaction on the app schema (``search_path = pcc, public``). Commits on success, rolls
    back on any exception; psycopg errors are re-raised as typed AppErrors (``classify_store_error``).
    Governed writes should use ``core.writes.transaction()`` (adds the kiosk / migrations checks)."""
    s = get_settings()
    try:
        with connection(timeout) as conn:
            with conn.transaction():
                conn.execute(_local_path(s.app_schema))
                yield conn
    except AppError:
        raise
    except psycopg.Error as exc:
        raise classify_store_error(exc) from exc


def ping() -> float:
    """Round-trip ``SELECT 1``; returns latency in ms (raises StoreUnavailable)."""
    t0 = time.perf_counter()
    with connection() as conn:
        conn.execute("SELECT 1")
    return (time.perf_counter() - t0) * 1000.0


def close_all() -> None:
    _store.close()
