"""App-side plan context: the ownership ledger, the hard-deny inputs and the read-only live-state reader.

* Ledger = ``sandbox_resources`` through the read choke point (Lakebase → warehouse); a synthetic answer is never a
  ledger (``scope.Ledger.from_rows`` refuses it → every target is dry-run).
* Protected principals (hard deny list, besides the ``admins`` group): the metastore owner, the app's own service
  principal, the deployer and every principal the collector flagged as account / metastore admin.
* ``api_get`` = read-only GET through the app's workspace client (the app SP on Apps, the CLI profile locally).
Cached for 30 s (``refresh()`` after a ledger change).
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any

from backend.core import config, reader
from backend.core.config import get_settings
from backend.remediation.planner import PlanContext
from backend.remediation.scope import Ledger, ScopeContext, protected_set

log = logging.getLogger("pcc.remediation.context")
TTL_S = 30.0

_lock = threading.Lock()
_cache: dict[str, Any] = {"at": 0.0, "ledger": None, "protected": None, "app_sp": None}


def api_get(path: str, query: dict | None = None) -> Any:
    return config.workspace_client().api_client.do("GET", path, query=query)


def app_sp_id() -> str | None:
    """The app's service principal application id (``DATABRICKS_CLIENT_ID`` on Apps; the Apps API locally)."""
    if os.environ.get("DATABRICKS_CLIENT_ID"):
        return os.environ["DATABRICKS_CLIENT_ID"]
    with _lock:
        if _cache["app_sp"] is not None:
            return _cache["app_sp"] or None
    sp = ""
    try:
        res = api_get(f"/api/2.0/apps/{get_settings().app_name}")
        sp = str((res or {}).get("service_principal_client_id") or "")
    except Exception as exc:  # noqa: BLE001
        log.info("app SP lookup failed: %s", exc)
    with _lock:
        _cache["app_sp"] = sp
    return sp or None


def _ledger() -> Ledger:
    try:
        res = reader.read_table("sandbox_resources")
    except Exception as exc:  # noqa: BLE001
        return Ledger((), "none", f"{type(exc).__name__}: {exc}")
    return Ledger.from_rows(res.rows, res.source, res.degraded_reason)


def _protected() -> frozenset[str]:
    s = get_settings()
    names: list[Any] = [s.deployer, app_sp_id()]
    try:
        ms = api_get("/api/2.1/unity-catalog/metastore_summary")
        names.append((ms or {}).get("owner"))
    except Exception as exc:  # noqa: BLE001
        log.info("metastore owner lookup failed: %s", exc)
    try:
        res = reader.read_sql(
            "remediation.protected_principals",
            pg_sql="SELECT name, application_id FROM {serving}.principals WHERE is_account_admin IS TRUE OR is_metastore_admin IS TRUE",
            wh_sql=None)
        if res.source != "synthetic":
            for r in res.rows:
                names += [r.get("name"), r.get("application_id")]
    except Exception as exc:  # noqa: BLE001
        log.info("admin principals lookup failed: %s", exc)
    return protected_set(*names)


def scope_context(*, fresh: bool = False) -> ScopeContext:
    s = get_settings()
    with _lock:
        hit = (not fresh) and (time.time() - _cache["at"] < TTL_S) and _cache["ledger"] is not None
        if hit:
            ledger, protected = _cache["ledger"], _cache["protected"]
    if not hit:
        ledger, protected = _ledger(), _protected()
        with _lock:
            _cache.update(at=time.time(), ledger=ledger, protected=protected)
    return ScopeContext(execution_mode=s.execution_mode, catalog=s.catalog, sandbox_schema=s.sandbox_schema,
                        ledger=ledger, protected_principals=protected)


def plan_context(*, with_facts: bool = True, rollback_of: dict | None = None, fresh: bool = False) -> PlanContext:
    from backend.remediation.facts import ServingFacts

    return PlanContext(scope=scope_context(fresh=fresh), api_get=api_get,
                       facts=ServingFacts() if with_facts else None, rollback_of=rollback_of)


def refresh() -> None:
    with _lock:
        _cache.update(at=0.0)
