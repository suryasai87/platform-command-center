"""Backend test fixtures (offline) — shared by every backend package's tests (``tests/backend/<package>/``).

* Nothing touches the network: the warehouse and the workspace client are replaced by fakes, and the Lakebase tier
  either fails like an outage (default) or is pointed at a throwaway **local PostgreSQL** cluster (``initdb`` in a
  temp dir, unix socket only — ``local_lakebase`` fixture) so migrations, the audit-chain triggers, partial UNIQUE
  indexes and role grants run against real Postgres semantics. Tests that need it skip when no PostgreSQL binaries
  are installed (``PCC_TEST_PG_BIN`` or ``initdb`` on PATH / Homebrew).
* ``-m live`` tests hit the real workspace and are skipped unless selected.

Fixtures: ``workspace`` (the fake WorkspaceClient; records REST calls), ``fake_warehouse`` (answer warehouse SQL
from a function), ``local_lakebase`` (real Postgres + migrations applied; ``.outage()``, ``.query()``,
``.serving_schema``), ``client`` (FastAPI TestClient of ``app.create_app()``), helper ``as_user(email)`` → headers.

    scripts/test_backend.sh            # or: uv run --no-project --python 3.11 --with-requirements app/requirements.txt \
                                       #       --with pytest --with httpx python -m pytest tests/backend -q
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "app"))

DEPLOYER = "deployer@example.com"
BOOTSTRAP = "bootstrap.admin@example.com"
BASE_ENV = {
    "PCC_APP_NAME": "pcc-test", "PCC_CATALOG": "test_catalog", "PCC_SCHEMA": "platform_cc",
    "PCC_SANDBOX_SCHEMA": "platform_cc_sandbox", "PCC_SERVING_SCHEMA": "pcc_serving", "PCC_WAREHOUSE_ID": "wh-test",
    "PCC_LAKEBASE_PROJECT": "pcc-test", "PCC_APP_SCHEMA": "pcc_test", "PCC_PLATFORM_ADMINS": f"{DEPLOYER},{BOOTSTRAP}",
    "PCC_LOCAL_USER": DEPLOYER, "PCC_SETUP_JOB_ID": "111", "PCC_COLLECT_JOB_ID": "222", "PCC_AUDIT_JOB_ID": "333",
    "PCC_EXECUTOR_JOB_ID": "444", "PCC_SKIP_MIGRATIONS": "1", "PCC_CACHE_TTL_S": "0", "PCC_WARMUP": "false",
    "PCC_ALLOW_MUTATIONS": "true", "PCC_EXECUTION_MODE": "sandbox_live", "DATABRICKS_HOST": "https://example.cloud.databricks.com",
    "PCC_WORKSPACE_ID": "1234567890123456", "PCC_ACTION_CONFIRM_KEY": "test-confirm-key-not-a-secret",
}
_CLEARED = ("DATABRICKS_APP_PORT", "DATABRICKS_APP_NAME", "DATABRICKS_CLIENT_ID", "DATABRICKS_CLIENT_SECRET", "PGUSER",
            "PGHOST", "DATABRICKS_WORKSPACE_ID", "DATABRICKS_WAREHOUSE_ID", "PGDATABASE")


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "live: hits the real workspace (warehouse + Lakebase); run with -m live")
    config.addinivalue_line("markers", "pg: needs local PostgreSQL binaries")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if "live" in (config.option.markexpr or ""):
        return
    skip = pytest.mark.skip(reason="live test — run with -m live")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest):
    if "live" in request.keywords:
        yield
        return
    for k in list(os.environ):
        if k.startswith("PCC_") or k in _CLEARED or k == "DATABRICKS_HOST":
            monkeypatch.delenv(k, raising=False)
    for k, v in BASE_ENV.items():
        monkeypatch.setenv(k, v)
    from backend.core import config, identity, migrations, reader, roles

    config.reset_settings()
    reader.reset()
    reader.force_tier(None)
    roles.invalidate()
    identity.reset_seen()
    migrations.reset_state()
    global _FAKE
    _FAKE = _fail_remote(monkeypatch)
    yield
    reader.force_tier(None)
    reader.reset()
    roles.invalidate()
    migrations.reset_state()
    config.reset_settings()


class FakeApiClient:
    """Records REST calls; answers job run-now / runs get; everything else raises like an unreachable API."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.handlers: dict[tuple[str, str], Callable[[Any], Any]] = {}

    def do(self, method: str, path: str = "", body: Any = None, query: Any = None, headers: Any = None, **_: Any):
        self.calls.append((method, path, body if body is not None else query))
        handler = self.handlers.get((method, path))
        if handler is not None:
            return handler(body if body is not None else query)
        if path == "/api/2.2/jobs/run-now":
            return {"run_id": 9001 + len(self.calls), "number_in_job": 1}
        raise ConnectionError(f"offline test: {method} {path}")


class FakeWorkspace:
    def __init__(self) -> None:
        from types import SimpleNamespace

        self.api_client = FakeApiClient()
        self.config = SimpleNamespace(host="https://example.cloud.databricks.com")
        self.current_user = SimpleNamespace(me=lambda: SimpleNamespace(user_name=DEPLOYER))

    def get_workspace_id(self) -> int:
        return 1234567890123456


def _fail_remote(monkeypatch: pytest.MonkeyPatch) -> FakeWorkspace:
    """Default: no network. The Lakebase pool and the warehouse raise like an outage; the workspace client is fake."""
    from backend.core import config, lakebase, warehouse
    from backend.core.errors import StoreUnavailable

    fake = FakeWorkspace()
    monkeypatch.setattr(config, "workspace_client", lambda: fake)
    for mod_name in ("backend.core.lakebase", "backend.core.migrations"):
        mod = sys.modules.get(mod_name) or __import__(mod_name, fromlist=["x"])
        if hasattr(mod, "workspace_client"):
            monkeypatch.setattr(mod, "workspace_client", lambda: fake)

    def no_pool():
        raise StoreUnavailable("Lakebase unavailable: OperationalError: connection refused (test)")

    monkeypatch.setattr(lakebase, "pool", no_pool)

    def no_wh(sql: str, params: dict | None = None, timeout_s: int = 50):
        raise warehouse.WarehouseError("warehouse unreachable (test)", kind="failed")

    monkeypatch.setattr(warehouse, "query", no_wh)
    return fake


_FAKE: FakeWorkspace | None = None


@pytest.fixture
def workspace() -> FakeWorkspace:
    """The fake workspace client installed for this test (records REST calls)."""
    assert _FAKE is not None
    return _FAKE


@pytest.fixture
def fake_warehouse(monkeypatch: pytest.MonkeyPatch):
    """``fake_warehouse(fn)`` — answer every warehouse statement with ``fn(sql, params) -> rows`` (records calls)."""
    from backend.core import warehouse

    calls: list[tuple[str, dict | None]] = []

    def install(fn: Callable[[str, dict | None], list[dict]]):
        def query(sql: str, params: dict | None = None, timeout_s: int = 50):
            calls.append((sql, params))
            return fn(sql, params)

        monkeypatch.setattr(warehouse, "query", query)
        return calls

    return install


# ---------------------------------------------------------------------------------------------- local Postgres

def _pg_bin() -> Path | None:
    which = shutil.which("initdb")
    for cand in (os.environ.get("PCC_TEST_PG_BIN"), which and str(Path(which).parent),
                 "/opt/homebrew/opt/postgresql@17/bin", "/opt/homebrew/opt/postgresql@16/bin",
                 "/opt/homebrew/opt/postgresql@15/bin", "/usr/local/opt/postgresql@15/bin",
                 "/usr/lib/postgresql/17/bin", "/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/15/bin"):
        if cand and (Path(cand) / "initdb").exists() and (Path(cand) / "postgres").exists():
            return Path(cand)
    return None


PG_BIN = _pg_bin()
needs_pg = pytest.mark.skipif(PG_BIN is None, reason="no local PostgreSQL binaries (set PCC_TEST_PG_BIN)")


@pytest.fixture(scope="session")
def pg_server():
    if PG_BIN is None:
        pytest.skip("no local PostgreSQL binaries")
    base = Path(tempfile.mkdtemp(prefix="pcc-pg-"))
    data, sock = base / "data", base / "sock"
    sock.mkdir()
    subprocess.run([str(PG_BIN / "initdb"), "-D", str(data), "-U", "postgres", "-A", "trust", "--no-sync", "-E", "UTF8"],
                   check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    proc = subprocess.Popen([str(PG_BIN / "postgres"), "-D", str(data), "-k", str(sock), "-p", str(port),
                             "-c", "listen_addresses=", "-c", "fsync=off", "-c", "max_connections=80"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    import psycopg

    conninfo = f"host={sock} port={port} user=postgres dbname=postgres"
    for _ in range(150):
        try:
            psycopg.connect(conninfo, connect_timeout=1).close()
            break
        except psycopg.OperationalError:
            time.sleep(0.1)
    else:
        proc.terminate()
        pytest.skip("local PostgreSQL did not start")
    yield conninfo
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def local_lakebase(pg_server: str, monkeypatch: pytest.MonkeyPatch):
    """Point core.lakebase at the local cluster with fresh app + serving schemas; run the shipped migrations."""
    from psycopg_pool import ConnectionPool

    from backend.core import config, lakebase, migrations, roles
    from backend.core.breakers import BREAKERS

    suffix = uuid.uuid4().hex[:8]
    schema, serving = f"pcc_t_{suffix}", f"pcc_srv_{suffix}"
    monkeypatch.setenv("PCC_APP_SCHEMA", schema)
    monkeypatch.setenv("PCC_SERVING_SCHEMA", serving)
    config.reset_settings()
    pools: list[ConnectionPool] = []
    state = {"down": False}

    def local_pool():
        if state["down"]:
            from backend.core.errors import StoreUnavailable

            raise StoreUnavailable("Lakebase unavailable: OperationalError (test outage)")
        if not pools:
            pools.append(ConnectionPool(pg_server, kwargs={"autocommit": True}, min_size=0, max_size=8, timeout=5, open=True))
        return pools[0]

    monkeypatch.setattr(lakebase, "pool", local_pool)
    migrations.reset_state()
    result = migrations.run_all()
    assert result["status"] == "ok", result
    roles.invalidate()

    import psycopg

    class Handle:
        conninfo = pg_server
        app_schema = schema
        serving_schema = serving
        migration_result = result

        @staticmethod
        def outage(down: bool = True) -> None:
            state["down"] = down
            for b in BREAKERS.values():
                b.reset()
            roles.invalidate()

        @staticmethod
        def query(sql: Any, params: Any = None) -> list[tuple]:
            with psycopg.connect(pg_server, autocommit=True) as c:
                cur = c.execute(sql, params)
                return cur.fetchall() if cur.description else []

    yield Handle
    for p in pools:
        p.close()
    with psycopg.connect(pg_server, autocommit=True) as c:
        c.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
        c.execute(f'DROP SCHEMA IF EXISTS "{serving}" CASCADE')
    migrations.reset_state()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    import app as app_module

    return TestClient(app_module.create_app())


def as_user(email: str) -> dict[str, str]:
    return {"X-Forwarded-Email": email}
