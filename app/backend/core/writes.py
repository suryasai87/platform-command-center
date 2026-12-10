"""Governed-write helpers shared by every track — they fix the error order 400 → 503 → 403 → 409.

Usage in a write endpoint::

    class Body(BaseModel):                      # 400: pydantic validation (app.py maps it to {detail, code})
        reason: str

    @router.post("/alerts/{alert_id}/ack")
    def ack(alert_id: str, body: Body, request: Request, user: User = Depends(get_user)) -> dict:
        if len(body.reason.strip()) < 3:
            raise BadRequest("reason is required", code="reason_required")         # 400
        writes.guard_write(user, roles=("security_admin",))                         # 503 kiosk/store, then 403
        with writes.transaction() as conn:                                          # 503 if the store fails
            row = conn.execute("SELECT version FROM alert WHERE alert_id = %s FOR UPDATE", (alert_id,)).fetchone()
            if row is None: raise NotFound(...)
            if row[0] != body.version: raise Conflict("changed since you loaded it", code="stale")   # 409
            ...
            audit.record(user.email, "alert.ack", "alert", alert_id, {...}, request=request, conn=conn)
        reader.invalidate()   # if the change affects cached reads

Do NOT use ``Depends(require_roles(...))`` on write endpoints — a dependency runs before the body is validated,
so it would answer 403 before 400. Any database error inside ``transaction()`` is mapped by
``errors.classify_store_error`` (never a bare 500).
"""
from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator, Sequence

import psycopg

from backend.core import lakebase, migrations
from backend.core.breakers import BREAKERS
from backend.core.config import get_settings
from backend.core.errors import Forbidden, KioskMode, StoreUnavailable


def require_writable() -> None:
    """503 ``kiosk`` when ``PCC_ALLOW_MUTATIONS=false``."""
    if get_settings().kiosk:
        raise KioskMode("this deployment is read-only (kiosk mode: PCC_ALLOW_MUTATIONS=false)")


def require_store() -> None:
    """503 when the app schema is not ready (migrations retried at most every 10 s) or the store's circuit is open."""
    migrations.ensure()
    breaker = BREAKERS["lakebase"]
    if breaker.is_open():
        raise StoreUnavailable(f"Lakebase unavailable (circuit open: {breaker.last_error or 'unavailable'}) — "
                               "nothing was saved, retry shortly", code="circuit_open")


def guard_write(user=None, *, roles: Sequence[str] = (), exact: bool = False) -> None:
    """The 503 → 403 part of every write: kiosk, store, then role (``user`` = ``identity.User``).

    ``roles``: the user must hold one of them (``platform_admin`` passes unless ``exact=True``); empty = any
    signed-in user. Call it AFTER validating the body (400) and BEFORE checking conflicts (409)."""
    require_writable()
    require_store()
    if user is None:
        return
    if getattr(user, "anonymous", False):
        raise Forbidden("sign-in required", code="forbidden", extra={"required_roles": list(roles)})
    if roles:
        have = getattr(user, "roles", frozenset())
        ok = bool(set(have).intersection(roles)) if exact else user.can(*roles)
        if not ok:
            raise Forbidden(f"this action requires the {' or '.join(roles)} role", code="forbidden",
                            extra={"required_roles": list(roles)})


@contextmanager
def transaction() -> Iterator[psycopg.Connection]:
    """One Lakebase transaction on the app schema for a governed write (kiosk + schema checked first)."""
    require_writable()
    migrations.ensure()
    with lakebase.transaction() as conn:
        yield conn
