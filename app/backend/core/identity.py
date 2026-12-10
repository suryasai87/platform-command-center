"""Who is calling.

On Databricks Apps the proxy authenticates the user and injects ``X-Forwarded-Email`` (and
``X-Forwarded-Preferred-Username``). Locally there is no proxy: ``PCC_LOCAL_USER`` (set by ``scripts/run_local.sh``
from ``databricks current-user me``) is used. On Apps a request without the header is anonymous — never the app
service principal — and holds no role at all.

FastAPI usage::

    from backend.core.identity import User, get_user, require_roles

    @router.get("/security/overview")
    def overview(user: User = Depends(get_user)) -> dict: ...

    @router.get("/audit/log")
    def audit_log(user: User = Depends(require_roles("auditor", "security_admin"))) -> dict: ...

``require_roles`` is for role-gated READS (403 before anything else). Write endpoints must keep the 400 → 503 →
403 → 409 order: validate the body (pydantic → 400), then ``core.writes.guard_write(user, roles=(...))``.

Every identified request records ``pcc.user_seen`` (best effort, at most once per 5 min per user and process,
off the request thread) — it feeds the "add role" picker.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Callable

from fastapi import Request

from backend.core.config import get_settings
from backend.core.errors import Forbidden

log = logging.getLogger("pcc.identity")

EMAIL_RE = re.compile(r"^[^@\s\"'<>\\,;]+@[^@\s\"'<>\\,;]+\.[^@\s\"'<>\\,;]+$")
ANONYMOUS = "anonymous@unknown"


@dataclass(frozen=True)
class User:
    email: str
    display_name: str | None = None
    roles: frozenset[str] = field(default_factory=frozenset)

    @property
    def anonymous(self) -> bool:
        return self.email == ANONYMOUS

    @property
    def is_platform_admin(self) -> bool:
        return "platform_admin" in self.roles

    def has(self, role: str) -> bool:
        """Exact role membership (no implication)."""
        return role in self.roles

    def can(self, *roles: str) -> bool:
        """Holds any of ``roles`` — ``platform_admin`` satisfies every check."""
        return self.is_platform_admin or bool(self.roles.intersection(roles))


def normalise_email(value: str | None) -> str:
    return (value or "").strip().strip('"').lower()


def is_email(value: str | None) -> bool:
    return bool(value) and bool(EMAIL_RE.match(value or ""))


def _identity_from_headers(request: Request) -> tuple[str, str | None]:
    get = request.headers.get
    email = normalise_email(get("x-forwarded-email"))
    preferred = (get("x-forwarded-preferred-username") or "").strip()
    if not email and is_email(normalise_email(preferred)):
        email = normalise_email(preferred)
    if not email:
        s = get_settings()
        email = s.local_user if (s.local_user and not s.on_databricks_apps) else ANONYMOUS
    display = preferred if preferred and normalise_email(preferred) != email else None
    return email, display


def user_for(email: str, display_name: str | None = None) -> User:
    """A User with its effective roles (``core.roles.roles_of``)."""
    from backend.core import roles

    return User(email=email, display_name=display_name, roles=roles.roles_of(email))


def get_user(request: Request) -> User:
    """FastAPI dependency: the calling user with effective roles. Never raises (store down → bootstrap roles)."""
    cached = getattr(request.state, "pcc_user", None)
    if isinstance(cached, User):
        return cached
    email, display = _identity_from_headers(request)
    user = user_for(email, display)
    request.state.pcc_user = user
    if not user.anonymous:
        note_seen(user.email, user.display_name)
    return user


def require_roles(*roles: str) -> Callable[[Request], User]:
    """FastAPI dependency factory → the User, or 403 ``{detail, code: "forbidden", required_roles}`` unless they
    hold one of ``roles`` (``platform_admin`` always passes; no roles given = any signed-in user)."""
    wanted = tuple(roles)

    def dependency(request: Request) -> User:
        user = get_user(request)
        check(user, *wanted)
        return user

    dependency.__name__ = f"require_roles_{'_'.join(wanted) or 'signed_in'}"
    return dependency


def check(user: User, *roles: str) -> None:
    """Raise Forbidden unless ``user`` holds one of ``roles`` (or is platform_admin; none given = signed in)."""
    if user.anonymous:
        raise Forbidden("sign-in required", code="forbidden", extra={"required_roles": list(roles)})
    if roles and not user.can(*roles):
        raise Forbidden(f"this requires the {' or '.join(roles)} role", code="forbidden",
                        extra={"required_roles": list(roles)})


# ---------------------------------------------------------------------------------------------- user_seen

SEEN_EVERY_S = 300.0
_seen: dict[str, float] = {}
_seen_lock = threading.Lock()
_seen_pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="pcc-user-seen")


def note_seen(email: str, display_name: str | None) -> None:
    """Queue an upsert of ``pcc.user_seen`` (throttled; skipped while the store or schema is not ready)."""
    now = time.time()
    with _seen_lock:
        if now - _seen.get(email, 0.0) < SEEN_EVERY_S:
            return
        _seen[email] = now
    try:
        _seen_pool.submit(_record_seen, email, display_name)
    except RuntimeError:  # interpreter shutting down
        pass


def _record_seen(email: str, display_name: str | None) -> None:
    from backend.core import lakebase, migrations
    from backend.core.breakers import BREAKERS

    if migrations.state().get("status") != "ok" or BREAKERS["lakebase"].is_open():
        return
    try:
        lakebase.app_query(
            "INSERT INTO user_seen (email, display_name, first_seen_at, last_seen_at) VALUES (%s, %s, now(), now()) "
            "ON CONFLICT (email) DO UPDATE SET last_seen_at = now(), "
            "display_name = coalesce(EXCLUDED.display_name, user_seen.display_name)",
            (email, display_name))
    except Exception as exc:  # noqa: BLE001 — best effort only
        log.debug("user_seen upsert failed: %s", exc)


def reset_seen() -> None:
    """Tests: forget the throttle."""
    with _seen_lock:
        _seen.clear()
