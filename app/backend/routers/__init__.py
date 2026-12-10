"""HTTP API (``/api/*``). ``CORE_ROUTERS`` are always mounted by app.py, before any optional package router.

Optional packages (mounted by app.py only if they import cleanly; each exposes ``router`` — an APIRouter whose
paths start with ``/api`` or that gets the ``/api`` prefix — and optionally ``ROUTERS`` (more routers) and
``on_startup()``): ``backend.security``, ``backend.admin``, ``backend.alerts``, ``backend.remediation``,
``backend.certification``, ``backend.audit``, ``backend.cost``, ``backend.genie``.
"""
from __future__ import annotations

from backend.platform.router import router as platform_router

CORE_ROUTERS = [platform_router]
