"""In-app roles.

``platform_admin`` · ``security_admin`` · ``finops_admin`` · ``approver`` · ``auditor`` · ``viewer``

Effective roles of an email = bootstrap admins (``PCC_PLATFORM_ADMINS`` → ``platform_admin``; the bundle sets
``<deployer>,<var.platform_admins>`` so the deployer is always an admin; never revocable in-app) ∪ active rows of
``pcc.app_role_grant`` ∪ ``viewer`` (any signed-in user). The grant map is cached for 10 s and invalidated on every
grant / revoke, so a grant works on the grantee's next click. While the store is down, bootstrap admins still work
(reads), and grant / revoke answer 503.

``platform_admin`` satisfies every ``require_roles`` / ``User.can`` check; ``User.has`` is exact.

Grant / revoke guards (checked in the 400 → 503 → 403 → 409 order):

* 400 — invalid email, unknown or non-grantable role (``viewer`` is implicit), missing reason
* 503 — kiosk mode, store / schema unavailable
* 403 — the actor is not a ``platform_admin``
* 409 — already granted / not granted / bootstrap admins cannot be revoked in-app / the last ``platform_admin``
  cannot be removed

Every change writes the audit chain in the same transaction. Any email domain is allowed.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any

from psycopg import sql

from backend.core.config import get_settings
from backend.core.errors import BadRequest, Conflict

log = logging.getLogger("pcc.roles")

ROLES: tuple[str, ...] = ("platform_admin", "security_admin", "finops_admin", "approver", "auditor", "viewer")
GRANTABLE: tuple[str, ...] = ROLES[:-1]
ROLE_LABELS: dict[str, str] = {
    "platform_admin": "Platform admin — everything, incl. roles and configuration",
    "security_admin": "Security admin — triage security alerts and findings, request access remediation",
    "finops_admin": "FinOps admin — budgets, cost mappings, rate card, cost remediation requests",
    "approver": "Approver — approve / reject remediation requests raised by someone else",
    "auditor": "Auditor — read the audit chain, exports and evidence",
    "viewer": "Viewer — read-only (every signed-in workspace user)",
}
ROLES_TTL_S = 10.0
MIN_REASON = 3

_lock = threading.Lock()
_cache: dict[str, Any] = {"at": 0.0, "grants": {}, "ok": False, "error": None}


def bootstrap_admins() -> tuple[str, ...]:
    return get_settings().platform_admins


def deployer() -> str | None:
    return get_settings().deployer


def _load_grants() -> dict[str, set[str]]:
    from backend.core import lakebase

    rows = lakebase.app_query("SELECT lower(email) AS email, role FROM app_role_grant WHERE revoked_at IS NULL")
    out: dict[str, set[str]] = {}
    for r in rows:
        out.setdefault(str(r["email"]), set()).add(str(r["role"]))
    return out


def grants() -> dict[str, set[str]]:
    """Active grants ``{email: {roles}}`` (TTL-cached; ``{}`` while the store is unreachable)."""
    with _lock:
        if time.time() - _cache["at"] < ROLES_TTL_S:
            return {k: set(v) for k, v in _cache["grants"].items()}
    try:
        loaded, ok, err = _load_grants(), True, None
    except Exception as exc:  # noqa: BLE001 — store down: bootstrap admins still work
        loaded, ok, err = {}, False, f"{type(exc).__name__}: {str(getattr(exc, 'detail', exc))[:200]}"
        log.info("role store unavailable: %s", err)
    with _lock:
        _cache.update(at=time.time(), grants=loaded, ok=ok, error=err)
    return {k: set(v) for k, v in loaded.items()}


def store_status() -> dict:
    grants()
    with _lock:
        return {"ok": bool(_cache["ok"]), "error": _cache["error"]}


def invalidate() -> None:
    with _lock:
        _cache.update(at=0.0)


def roles_of(email: str) -> frozenset[str]:
    """Effective roles of an email (anonymous / empty → no roles)."""
    from backend.core.identity import ANONYMOUS

    e = (email or "").strip().lower()
    if not e or e == ANONYMOUS:
        return frozenset()
    out = set(grants().get(e, set())) | {"viewer"}
    if e in bootstrap_admins():
        out.add("platform_admin")
    return frozenset(out)


def admin_source(email: str) -> str | None:
    """``deployer`` · ``bootstrap`` · ``granted`` · None — why this email is a platform_admin."""
    e = (email or "").strip().lower()
    if e and e == deployer():
        return "deployer"
    if e in bootstrap_admins():
        return "bootstrap"
    if "platform_admin" in grants().get(e, set()):
        return "granted"
    return None


def effective_admins() -> set[str]:
    return set(bootstrap_admins()) | {e for e, r in grants().items() if "platform_admin" in r}


# ---------------------------------------------------------------------------------------------- grant / revoke

def _validate(email: str, role: str, reason: str) -> tuple[str, str, str]:
    from backend.core.identity import is_email, normalise_email

    e = normalise_email(email)
    if not is_email(e):
        raise BadRequest(f"not a valid email address: {email!r}", code="invalid_email")
    r = (role or "").strip().lower()
    if r not in ROLES:
        raise BadRequest(f"unknown role {role!r} (one of {', '.join(GRANTABLE)})", code="invalid_role")
    if r not in GRANTABLE:
        raise BadRequest("viewer is implicit for every signed-in user and cannot be granted", code="invalid_role")
    why = " ".join((reason or "").split())
    if len(why) < MIN_REASON:
        raise BadRequest("a reason is required for every role change", code="reason_required")
    return e, r, why


def _actor_email(actor: Any) -> str:
    return str(getattr(actor, "email", actor) or "").strip().lower()


def _t(name: str) -> sql.Composed:
    return sql.SQL("{}.{}").format(sql.Identifier(get_settings().app_schema), sql.Identifier(name))


def grant_role(actor: Any, email: str, role: str, reason: str, *, request: Any = None) -> dict:
    """Grant ``role`` to ``email`` (actor must be platform_admin). Returns the grant row. See module docstring."""
    from backend.core import audit, writes
    from backend.core.identity import user_for

    e, r, why = _validate(email, role, reason)
    who = _actor_email(actor)
    writes.guard_write(user_for(who), roles=("platform_admin",), exact=True)
    if r == "platform_admin" and e in bootstrap_admins():
        raise Conflict(f"{e} is already a bootstrap platform admin (PCC_PLATFORM_ADMINS)", code="already_granted")
    with writes.transaction() as conn:
        existing = conn.execute(
            sql.SQL("SELECT grant_id FROM {} WHERE lower(email) = %s AND role = %s AND revoked_at IS NULL FOR UPDATE")
            .format(_t("app_role_grant")), (e, r)).fetchone()
        if existing:
            raise Conflict(f"{e} already holds {r}", code="already_granted")
        row = conn.execute(
            sql.SQL("INSERT INTO {} (email, role, granted_by, reason) VALUES (%s, %s, %s, %s) "
                    "RETURNING grant_id, email, role, granted_by, granted_at, reason").format(_t("app_role_grant")),
            (e, r, who, why)).fetchone()
        audit.record(who, "role.grant", "role", f"{e}:{r}", {"email": e, "role": r, "reason": why},
                     request=request, conn=conn)
    invalidate()
    cols = ("grant_id", "email", "role", "granted_by", "granted_at", "reason")
    from backend.core.jsonutil import clean

    return clean(dict(zip(cols, row)))


def revoke_role(actor: Any, email: str, role: str, reason: str, *, request: Any = None) -> dict:
    """Revoke an active grant (actor must be platform_admin). Bootstrap admins and the last platform_admin cannot
    be removed (409). Returns the revoked grant row."""
    from backend.core import audit, writes
    from backend.core.identity import user_for
    from backend.core.jsonutil import clean

    e, r, why = _validate(email, role, reason)
    who = _actor_email(actor)
    writes.guard_write(user_for(who), roles=("platform_admin",), exact=True)
    if r == "platform_admin" and e in bootstrap_admins():
        raise Conflict(f"{e} is a bootstrap platform admin (PCC_PLATFORM_ADMINS) — change the deployment to remove it",
                       code="bootstrap_admin")
    with writes.transaction() as conn:
        if r == "platform_admin":
            # serialise concurrent admin removals so two revokes cannot both pass the last-admin check
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('pcc.platform_admin'))")
        row = conn.execute(
            sql.SQL("SELECT grant_id FROM {} WHERE lower(email) = %s AND role = %s AND revoked_at IS NULL FOR UPDATE")
            .format(_t("app_role_grant")), (e, r)).fetchone()
        if not row:
            raise Conflict(f"{e} does not hold {r}", code="not_granted")
        if r == "platform_admin":
            others = {x[0] for x in conn.execute(
                sql.SQL("SELECT DISTINCT lower(email) FROM {} WHERE role = 'platform_admin' AND revoked_at IS NULL "
                        "AND lower(email) <> %s").format(_t("app_role_grant")), (e,)).fetchall()}
            if not (others | set(bootstrap_admins())) - {e}:
                raise Conflict("the last platform_admin cannot be removed", code="last_admin")
        out = conn.execute(
            sql.SQL("UPDATE {} SET revoked_by = %s, revoked_at = now(), revoke_reason = %s, version = version + 1, "
                    "updated_at = now() WHERE grant_id = %s "
                    "RETURNING grant_id, email, role, granted_by, granted_at, revoked_by, revoked_at, revoke_reason")
            .format(_t("app_role_grant")), (who, why, row[0])).fetchone()
        audit.record(who, "role.revoke", "role", f"{e}:{r}", {"email": e, "role": r, "reason": why},
                     request=request, conn=conn)
    invalidate()
    cols = ("grant_id", "email", "role", "granted_by", "granted_at", "revoked_by", "revoked_at", "revoke_reason")
    return clean(dict(zip(cols, out)))


def list_grants(include_revoked: bool = False) -> dict:
    """Admin view: bootstrap admins (non-revocable) + grant rows (raises StoreUnavailable while the store is down)."""
    from backend.core import lakebase

    where = "" if include_revoked else " WHERE revoked_at IS NULL"
    rows = lakebase.app_query(
        "SELECT grant_id, email, role, granted_by, granted_at, reason, revoked_by, revoked_at, revoke_reason "
        f"FROM app_role_grant{where} ORDER BY granted_at DESC")
    from backend.core.jsonutil import clean

    boot = [{"email": e, "role": "platform_admin", "source": "deployer" if i == 0 else "bootstrap", "revocable": False}
            for i, e in enumerate(bootstrap_admins())]
    return {"bootstrap": boot, "grants": clean(rows), "roles": [{"role": r, "label": ROLE_LABELS[r]} for r in ROLES]}
