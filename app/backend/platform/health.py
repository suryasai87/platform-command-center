"""Health probes. Every function here answers fast and never raises.

Probes run in a background thread and are cached (30 s lakebase, 60 s warehouse): ``/api/health`` waits at most
~2 s for a first result and otherwise reports the last known state, so a hung store never hangs the health check.
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import logging
import threading
import time
from typing import Any, Callable

from backend.core import lakebase, migrations, reader, warehouse
from backend.core.config import get_settings
from backend.core.jsonutil import iso_ts

log = logging.getLogger("pcc.health")
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="pcc-probe")


class Probe:
    def __init__(self, name: str, fn: Callable[[], float], ttl_s: float = 30.0) -> None:
        self.name, self.fn, self.ttl_s = name, fn, ttl_s
        self._lock = threading.Lock()
        self._at = 0.0
        self._value: dict[str, Any] = {"ok": None, "latency_ms": None, "error": None, "checked_at": None}
        self._future: concurrent.futures.Future | None = None

    def _run(self) -> dict[str, Any]:
        try:
            ms = self.fn()
            v: dict[str, Any] = {"ok": True, "latency_ms": round(ms, 1), "error": None}
        except Exception as exc:  # noqa: BLE001
            v = {"ok": False, "latency_ms": None,
                 "error": f"{type(exc).__name__}: {' '.join(str(getattr(exc, 'detail', exc)).split())[:200]}"}
        v["checked_at"] = iso_ts(dt.datetime.now(dt.timezone.utc))
        with self._lock:
            self._value, self._at = v, time.time()
        return v

    def get(self, wait_s: float = 2.0) -> dict[str, Any]:
        with self._lock:
            fresh = time.time() - self._at < self.ttl_s
            running = self._future is not None and not self._future.done()
            if not fresh and not running:
                self._future = _pool.submit(self._run)
            fut = self._future
        if not fresh and fut is not None and wait_s > 0:
            try:
                return dict(fut.result(timeout=wait_s))
            except Exception:  # noqa: BLE001 — timeout: answer with the last known state
                pass
        with self._lock:
            return dict(self._value)

    def reset(self) -> None:
        with self._lock:
            self._at = 0.0
            self._value = {"ok": None, "latency_ms": None, "error": None, "checked_at": None}


def _lb_ping() -> float:
    return lakebase.ping()


def _wh_ping() -> float:
    if not get_settings().warehouse_id:
        raise RuntimeError("PCC_WAREHOUSE_ID not configured")
    return warehouse.ping()


PROBES = {"lakebase": Probe("lakebase", _lb_ping), "warehouse": Probe("warehouse", _wh_ping, ttl_s=60.0)}


def required_objects(mounted: dict[str, Any] | None = None) -> list[str]:
    """Indexes / constraints / triggers the safety rules depend on: core + every mounted package's
    ``backend.<pkg>.REQUIRED`` list (optional)."""
    names = list(migrations.CORE_REQUIRED)
    for pkg, status in (mounted or {}).items():
        if not (status or {}).get("mounted"):
            continue
        try:
            names += list(getattr(__import__(f"backend.{pkg}", fromlist=["REQUIRED"]), "REQUIRED", []) or [])
        except Exception:  # noqa: BLE001 — optional package absent / broken
            continue
    return list(dict.fromkeys(names))


def health(mounted: dict[str, Any] | None = None) -> dict[str, Any]:
    s = get_settings()
    lb, wh = PROBES["lakebase"].get(), PROBES["warehouse"].get(wait_s=1.0)
    mig = migrations.state()
    out: dict[str, Any] = {
        "status": "ok",
        "app_name": s.app_name,
        "version": s.version,
        "execution_mode": s.execution_mode,
        "kiosk": s.kiosk,
        "store": {
            "lakebase": {**lb, "project": s.lakebase_project, "branch": s.lakebase_branch,
                         "serving_schema": s.serving_schema, "app_schema": s.app_schema},
            "warehouse": {**wh, "warehouse_id": s.warehouse_id or None, "gold": f"{s.catalog}.{s.schema}" if s.catalog else None},
        },
        "sources": {"lakebase": bool(lb.get("ok")), "warehouse": bool(wh.get("ok")), "synthetic": True},
        "tiers": reader.tier_status(),
        "migrations": {"status": mig.get("status"), "error": mig.get("error"), "applied": mig.get("applied"),
                       "available": mig.get("available"), "at": mig.get("at")},
        "modules": mounted or {},
        "time": iso_ts(dt.datetime.now(dt.timezone.utc)),
    }
    if mig.get("status") == "ok" and lb.get("ok"):
        try:
            fut = _pool.submit(migrations.self_check, required_objects(mounted))
            out["migrations"]["missing"] = fut.result(timeout=2.0)
        except Exception as exc:  # noqa: BLE001
            out["migrations"]["missing_error"] = type(exc).__name__
    return out
