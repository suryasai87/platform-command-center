"""Data sensitivity of a securable for alert severity (``data_sensitivity`` in the alert rules).

1. ``system.data_classification`` results — the ``sensitive_tables`` set (Lakebase → warehouse; never synthetic),
   loaded once and cached 10 min — authoritative.
2. Otherwise, for a TABLE and only when an ``api_get`` is given (fast-lane / sandbox objects), a column-name heuristic
   over the Unity Catalog table schema (``GET /api/2.1/unity-catalog/tables/{name}``): ``ssn*``, ``dob`` /
   ``date_of_birth``, ``email``, ``phone``, ``mrn``, ``address`` … → ``pii`` with basis "column names (heuristic)".
The evidence always carries the basis. Unknown stays unknown (None) — never "not sensitive" by assumption.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any, Callable

from backend.core import reader

log = logging.getLogger("pcc.alerts.sensitivity")
PII_COLUMN = re.compile(r"(^|_)(ssn|ssn_last4|social_security|dob|date_of_birth|birth_date|birthdate|email|e_mail|phone|"
                        r"mobile|mrn|medical_record|patient_name|first_name|last_name|full_name|address|street|zip|"
                        r"postal_code|passport|driver_license|national_id|tax_id)($|_)", re.IGNORECASE)
TTL_S = 600.0
_lock = threading.Lock()
_cache: dict[str, tuple[float, dict | None]] = {}
_tables: dict[str, Any] = {"at": 0.0, "names": None, "source": None}


def pii_tables() -> tuple[set[str] | None, str | None]:
    """Classified tables (lower-cased full names) + the tier they came from; (None, None) when unavailable."""
    with _lock:
        if time.time() - _tables["at"] < TTL_S:
            return _tables["names"], _tables["source"]
    names, source = None, None
    try:
        res = reader.read_table("sensitive_tables", columns=["table_full_name"])
        if res.source != "synthetic":
            names, source = {str(r.get("table_full_name") or "").lower() for r in res.rows}, res.source
    except Exception as exc:  # noqa: BLE001
        log.info("sensitive_tables read failed: %s", exc)
    with _lock:
        _tables.update(at=time.time(), names=names, source=source)
    return names, source


def classify(securable_type: str | None, securable: str | None, api_get: Callable[..., Any] | None) -> dict | None:
    if not securable:
        return None
    st, name = (securable_type or "").upper(), securable.lower()
    key = f"{st}:{name}:{api_get is not None}"
    with _lock:
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < TTL_S:
            return hit[1]
    out = None
    names, source = pii_tables()
    if names is not None:
        if st == "TABLE" and name in names:
            out = {"data_sensitivity": "pii", "basis": f"system.data_classification (sensitive_tables, {source})"}
        elif st in ("SCHEMA", "CATALOG"):
            under = sorted(n for n in names if n.startswith(name + "."))[:5]
            if under:
                out = {"data_sensitivity": "pii", "basis": f"system.data_classification (sensitive_tables, {source})",
                       "tables": under}
    if out is None and st == "TABLE" and api_get is not None:
        try:
            t = api_get(f"/api/2.1/unity-catalog/tables/{securable}") or {}
            cols = [str(c.get("name") or "") for c in t.get("columns") or []]
            hits = [c for c in cols if PII_COLUMN.search(c)]
            if hits:
                out = {"data_sensitivity": "pii", "basis": "column names (heuristic — no data-classification result yet)",
                       "columns": hits[:12]}
        except Exception as exc:  # noqa: BLE001
            log.info("table schema lookup failed for %s: %s", securable, exc)
    with _lock:
        _cache[key] = (time.time(), out)
    return out


def reset() -> None:
    with _lock:
        _cache.clear()
        _tables.update(at=0.0, names=None, source=None)
