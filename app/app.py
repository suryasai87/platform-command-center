"""Platform Command Center — FastAPI monolith (Databricks Apps entry point: ``python app.py``).

* ``/api/*``   core routers (``backend.routers.CORE_ROUTERS``, always) + the OPTIONAL packages
               ``backend.{security,admin,alerts,remediation,certification,audit,cost,genie}.router`` — each mounted
               only if it imports cleanly, so the app starts and serves every core page with any package missing or
               broken (``/api/health`` → ``modules`` says which). A package may export ``router`` (APIRouter),
               ``ROUTERS`` (more APIRouters) and ``on_startup()`` (called once in its own thread after the app
               schema migrations succeed — e.g. the alerts poller).
* ``/``        the built React UI from ``app/static`` (hashed bundles under ``/_app``; SPA fallback registered AFTER
               every API route, so client routes survive a refresh); without a build ``/`` answers a short notice.
* errors       ``core.errors.AppError`` → ``{detail, code}`` with its status; request validation → 400; unknown
               ``/api/*`` → 404 JSON; an unexpected error on a GET ``/api/*`` → 200 with a labelled empty envelope
               (reads never 5xx); on a write → 500 ``{detail, code: "internal"}``.
* startup      Lakebase migrations run in a background thread with retries; a store outage never blocks startup.
* port         ``$DATABRICKS_APP_PORT`` on Apps (else the proxy answers 502); ``PCC_PORT`` locally (default 8060).
"""
from __future__ import annotations

import importlib
import logging
import os
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from fastapi import APIRouter, FastAPI, Request  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse  # noqa: E402
from fastapi.staticfiles import StaticFiles  # noqa: E402
from starlette.exceptions import HTTPException as StarletteHTTPException  # noqa: E402

from backend.core import migrations  # noqa: E402
from backend.core.config import get_settings, preload_sdk  # noqa: E402
from backend.core.errors import AppError  # noqa: E402
from backend.platform import router as platform_router  # noqa: E402
from backend.routers import CORE_ROUTERS  # noqa: E402

logging.basicConfig(level=os.environ.get("PCC_LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("pcc.app")
STATIC_DIR = APP_DIR / "static"
OPTIONAL_PACKAGES = ("security", "admin", "alerts", "remediation", "certification", "audit", "cost", "genie")
MIGRATION_RETRY_S = (0, 15, 60, 180)
MIGRATION_RETRY_FOREVER_S = 300

_startup_hooks: list[tuple[str, Any]] = []
_hooks_started = threading.Event()


def _run_startup_hooks() -> None:
    """Call every mounted package's ``on_startup()`` once, each in its own daemon thread."""
    if _hooks_started.is_set():
        return
    _hooks_started.set()
    for name, hook in _startup_hooks:
        def run(n: str = name, h: Any = hook) -> None:
            try:
                h()
            except Exception:  # noqa: BLE001 — a failing hook must never take the app down
                log.warning("on_startup of %s failed", n, exc_info=True)
        threading.Thread(target=run, name=f"pcc-startup-{name}", daemon=True).start()


def _migrate_in_background() -> None:
    def run() -> None:
        delays = list(MIGRATION_RETRY_S)
        attempt = 0
        while True:
            delay = delays[attempt] if attempt < len(delays) else MIGRATION_RETRY_FOREVER_S
            if delay:
                time.sleep(delay)
            attempt += 1
            if migrations.run_all().get("status") == "ok":
                _run_startup_hooks()
                return

    threading.Thread(target=run, name="pcc-migrations", daemon=True).start()


def _warm_up_in_background() -> None:
    """Open the Lakebase pool and wake the warehouse probe once, so the first page view is not the slow one."""
    def run() -> None:
        try:
            from backend.platform import health

            health.PROBES["lakebase"].get(wait_s=0)
            health.PROBES["warehouse"].get(wait_s=0)
        except Exception:  # noqa: BLE001 — best effort only
            log.info("warm-up failed", exc_info=True)

    threading.Thread(target=run, name="pcc-warmup", daemon=True).start()


@asynccontextmanager
async def lifespan(_: FastAPI):
    preload_sdk()     # before any thread: concurrent first imports of databricks.sdk.service.* can deadlock
    if os.environ.get("PCC_SKIP_MIGRATIONS", "").lower() not in ("1", "true"):
        _migrate_in_background()
    if os.environ.get("PCC_WARMUP", "true").lower() not in ("0", "false"):
        _warm_up_in_background()
    yield
    try:
        from backend.core import lakebase

        lakebase.close_all()
    except Exception:  # noqa: BLE001
        log.debug("pool shutdown failed", exc_info=True)


def _include_optional(app: FastAPI, package: str) -> dict[str, Any]:
    """Import ``backend.<package>.router`` and mount its APIRouter(s) under /api. Never raises."""
    module_name = f"backend.{package}.router"
    try:
        mod = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        missing = exc.name or ""
        if missing in (f"backend.{package}", module_name):
            return {"mounted": False, "error": "not installed"}
        log.warning("%s not mounted: %s", module_name, exc)
        return {"mounted": False, "error": f"ModuleNotFoundError: {str(exc)[:200]}"}
    except Exception as exc:  # noqa: BLE001 — a broken optional package must not stop the app
        log.warning("%s not mounted: %s: %s", module_name, type(exc).__name__, exc)
        return {"mounted": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}"}
    routers: list[APIRouter] = []
    main = getattr(mod, "router", None)
    if isinstance(main, APIRouter):
        routers.append(main)
    routers += [r for r in (getattr(mod, "ROUTERS", None) or []) if isinstance(r, APIRouter) and r is not main]
    if not routers:
        return {"mounted": False, "error": f"{module_name} has no APIRouter `router`"}
    paths = 0
    for r in routers:
        route_paths = [getattr(route, "path", "") for route in r.routes]
        prefix = "" if (r.prefix.startswith("/api") or all(p.startswith("/api") for p in route_paths if p)) else "/api"
        app.include_router(r, prefix=prefix)
        paths += len(route_paths)
    hook = getattr(mod, "on_startup", None)
    if not callable(hook):
        try:
            hook = getattr(importlib.import_module(f"backend.{package}"), "on_startup", None)
        except Exception:  # noqa: BLE001
            hook = None
    if callable(hook):
        _startup_hooks.append((package, hook))
    return {"mounted": True, "routes": paths, "on_startup": callable(hook)}


def create_app() -> FastAPI:
    settings = get_settings()
    _startup_hooks.clear()
    _hooks_started.clear()
    app = FastAPI(title="Platform Command Center", version=settings.version, lifespan=lifespan,
                  docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")

    @app.exception_handler(AppError)
    async def _app_error(_: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(exc.body(), status_code=exc.status)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        parts = []
        for e in exc.errors()[:5]:
            loc = ".".join(str(x) for x in e.get("loc", []) if x not in ("body", "query", "path"))
            parts.append(f"{loc}: {e.get('msg')}" if loc else str(e.get("msg")))
        return JSONResponse({"detail": "; ".join(parts) or "invalid request", "code": "validation"}, status_code=400)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, f"http_{exc.status_code}")
        return JSONResponse({"detail": str(exc.detail), "code": code}, status_code=exc.status_code)

    @app.exception_handler(Exception)
    async def _unexpected(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        if request.method == "GET" and request.url.path.startswith("/api/"):
            # reads never 5xx: answer an empty, labelled payload
            return JSONResponse({"source": "synthetic", "as_of": None, "data": None,
                                 "degraded_reason": f"unexpected error ({type(exc).__name__})"}, status_code=200)
        return JSONResponse({"detail": f"unexpected error ({type(exc).__name__})", "code": "internal"}, status_code=500)

    for r in CORE_ROUTERS:
        app.include_router(r)
    modules = {pkg: _include_optional(app, pkg) for pkg in OPTIONAL_PACKAGES}
    platform_router.MODULES.clear()
    platform_router.MODULES.update(modules)

    if (STATIC_DIR / "_app").is_dir():
        app.mount("/_app", StaticFiles(directory=STATIC_DIR / "_app"), name="ui-bundles")

    @app.api_route("/api", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    @app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], include_in_schema=False)
    def _api_not_found(rest: str = "") -> JSONResponse:
        return JSONResponse({"detail": f"no API route /api/{rest}", "code": "not_found"}, status_code=404)

    @app.get("/{full_path:path}", include_in_schema=False)
    def _spa(full_path: str):
        root = STATIC_DIR.resolve()
        if full_path:
            candidate = (root / full_path).resolve()
            if candidate.is_file() and root in candidate.parents:
                return FileResponse(candidate)
        index = root / "index.html"
        if index.is_file():
            return FileResponse(index, headers={"Cache-Control": "no-cache"})
        return HTMLResponse("<!doctype html><title>Platform Command Center</title>"
                            "<body style='font-family:system-ui;padding:2rem'><h1>Platform Command Center</h1>"
                            "<p>The API is running (<a href='/api/health'>/api/health</a>, "
                            "<a href='/api/docs'>/api/docs</a>). The web UI has not been built into "
                            "<code>app/static</code> for this deployment yet.</p></body>")

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn

    port = int(os.environ.get("DATABRICKS_APP_PORT") or os.environ.get("PCC_PORT") or "8060")
    uvicorn.run(app, host="0.0.0.0", port=port, workers=1,
                log_level=os.environ.get("PCC_LOG_LEVEL", "info").lower(), proxy_headers=True, forwarded_allow_ips="*")
