"""``/api/health`` · ``/api/me`` · ``/api/platform/resources`` — none of them ever fails (always 200)."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends

from backend.core import roles
from backend.core.config import get_settings
from backend.core.identity import User, get_user
from backend.platform import health as health_mod
from backend.platform import resources

log = logging.getLogger("pcc.platform")
router = APIRouter(prefix="/api", tags=["platform"])
MODULES: dict[str, Any] = {}          # filled by app.py: {package: {"mounted": bool, "error"?: str, "routers"?: [...]}}


@router.get("/health")
def health() -> dict:
    """Store / warehouse / tier status, migrations and mounted modules."""
    try:
        return health_mod.health(mounted=MODULES)
    except Exception as exc:  # noqa: BLE001 — health always answers 200
        s = get_settings()
        return {"status": "ok", "app_name": s.app_name, "version": s.version,
                "sources": {"lakebase": False, "warehouse": False, "synthetic": True}, "modules": MODULES,
                "error": type(exc).__name__}


@router.get("/me")
def me(user: User = Depends(get_user)) -> dict:
    """The signed-in user: ``{email, display_name, roles, is_platform_admin, admin_source, …}``."""
    s = get_settings()
    try:
        source = roles.admin_source(user.email)
        store = roles.store_status()
    except Exception:  # noqa: BLE001
        source, store = None, {"ok": False, "error": "unavailable"}
    return {"email": user.email, "display_name": user.display_name, "roles": sorted(user.roles),
            "is_platform_admin": user.is_platform_admin, "admin_source": source, "anonymous": user.anonymous,
            "kiosk": s.kiosk, "execution_mode": s.execution_mode, "app_name": s.app_name, "version": s.version,
            "role_store": store}


@router.get("/platform/resources")
def platform_resources() -> dict:
    """Where it runs: ``{items: [{group, label, url, detail}], groups, workspace_host, note}``."""
    try:
        return resources.items()
    except Exception as exc:  # noqa: BLE001 — never fails the page
        log.warning("platform resources failed: %s", exc)
        return {"items": [], "groups": [], "workspace_host": None, "degraded_reason": type(exc).__name__}


# ---------------------------------------------------------------------------------------------- backend-security additions
# Search, coverage, the ER data model and the executive security overview. Modules are imported lazily so a problem in
# one of them can never take /api/health, /api/me or /api/platform/resources down with it; every read is an envelope
# and never answers 5xx (reader.safe_read).

def _safe(build_path: str, empty_path: str):
    import importlib

    from backend.core import reader

    mod_name, _, fn = build_path.rpartition(".")
    emod, _, efn = empty_path.rpartition(".")
    try:
        build = getattr(importlib.import_module(mod_name), fn)
        empty = getattr(importlib.import_module(emod), efn)
    except Exception as exc:  # noqa: BLE001 — a broken module degrades to a labelled empty payload
        log.warning("%s unavailable: %s", build_path, exc)
        return {"source": "synthetic", "as_of": None, "degraded_reason": f"{mod_name} unavailable ({type(exc).__name__})",
                "data": None}
    return reader.safe_read(build, empty)


def _module(name: str, empty: dict) -> tuple[Any, dict | None]:
    """(module, None) — or (None, a labelled empty envelope) when the module cannot be imported."""
    import importlib

    try:
        return importlib.import_module(name), None
    except Exception as exc:  # noqa: BLE001
        log.warning("%s unavailable: %s", name, exc)
        return None, {"source": "synthetic", "as_of": None, "data": empty,
                      "degraded_reason": f"{name} unavailable ({type(exc).__name__}: {str(exc)[:160]})"}


@router.get("/search")
def search(q: str = "", user: User = Depends(get_user)) -> dict:
    """``{results: [{kind, id, label, sublabel, route}]}`` (≤ 25, ranked) — principals, groups, securables, findings,
    alerts, requests, compute resources and jobs."""
    from backend.core import reader
    from backend.core.identity import check

    check(user)
    mod, failed = _module("backend.platform.search", {"results": [], "q": q})
    if failed is not None:
        return failed
    return reader.safe_read(lambda: mod.search(q), lambda: {"results": [], "q": q})


@router.get("/coverage")
def coverage(domain: str | None = None, user: User = Depends(get_user)) -> dict:
    """Coverage rows of every domain + ``summary: {live, partial, not_available}``."""
    from backend.core import reader
    from backend.core.identity import check

    check(user)
    mod, failed = _module("backend.platform.coverage", {"items": [], "summary": {}})
    if failed is not None:
        return failed
    return reader.safe_read(lambda: mod.coverage(domain), mod.empty)


@router.get("/data-model")
def data_model(user: User = Depends(get_user)) -> dict:
    """The ER explorer model: schemas → tables → columns (types, PK, comments), domains, relationships, architecture."""
    from backend.core.identity import check

    check(user)
    return _safe("backend.platform.data_model.data_model", "backend.platform.data_model.empty")


@router.get("/overview/security")
def overview_security(user: User = Depends(get_user)) -> dict:
    """Executive security summary (posture score + grade, open alerts, findings, admins, privileged, SoD …)."""
    from backend.core.identity import check

    check(user)
    return _safe("backend.security.overview.executive", "backend.security.overview.empty")
