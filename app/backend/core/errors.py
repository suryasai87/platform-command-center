"""Typed application errors — raise these from any track; ``app.py`` maps them to ``{"detail", "code"}``.

Write endpoints check in this order so a client always sees the most fundamental problem first::

    400 BadRequest  →  503 StoreUnavailable / KioskMode  →  403 Forbidden  →  409 Conflict  →  2xx

(see ``core.writes.guard_write``). Reads never raise these for data problems — they degrade to the next tier
instead — except ``Forbidden`` on role-gated views and ``NotFound`` for an unknown id.

``AppError(status, detail, code)`` is the generic form; the subclasses fix the status::

    raise BadRequest("reason is required", code="reason_required")
    raise Conflict("request changed since the preview", code="stale", extra={"version": 7})
"""
from __future__ import annotations

from typing import Any


class AppError(Exception):
    status: int = 500
    code: str = "error"

    def __init__(self, status: int, detail: str, code: str | None = None, *, extra: dict[str, Any] | None = None) -> None:
        super().__init__(detail)
        self.status = int(status)
        self.detail = detail
        if code:
            self.code = code
        self.extra: dict[str, Any] = dict(extra or {})

    def body(self) -> dict[str, Any]:
        return {"detail": self.detail, "code": self.code, **self.extra}

    def __repr__(self) -> str:  # pragma: no cover — debugging aid
        return f"{type(self).__name__}({self.status}, {self.detail!r}, code={self.code!r})"


class _Fixed(AppError):
    """An AppError whose status is fixed by the class: ``BadRequest(detail, code=None, extra=None)``."""

    status = 500

    def __init__(self, detail: str, code: str | None = None, *, extra: dict[str, Any] | None = None) -> None:
        super().__init__(type(self).status, detail, code, extra=extra)


class BadRequest(_Fixed):
    status = 400
    code = "validation"


ValidationFailed = BadRequest     # alias (same class)


class Forbidden(_Fixed):
    status = 403
    code = "forbidden"


class NotFound(_Fixed):
    status = 404
    code = "not_found"


class Conflict(_Fixed):
    status = 409
    code = "conflict"


class StoreUnavailable(_Fixed):
    status = 503
    code = "store_unavailable"


class KioskMode(StoreUnavailable):
    """``PCC_ALLOW_MUTATIONS=false`` — this deployment is read-only."""

    code = "kiosk"


# SQLSTATEs meaning "the store is reachable but not provisioned for us" — the setup job / first deploy fixes them.
NOT_PROVISIONED_SQLSTATES = {"42P01", "42501", "3F000", "3D000", "42703", "42883"}
RETRYABLE_SQLSTATES = {"40001", "40P01", "55P03"}


def sqlstate_of(exc: BaseException) -> str | None:
    state = getattr(exc, "sqlstate", None)
    if state:
        return str(state)
    diag = getattr(exc, "diag", None)
    return getattr(diag, "sqlstate", None) if diag is not None else None


def classify_store_error(exc: BaseException, what: str = "Lakebase") -> AppError:
    """Map a psycopg / pool exception raised during a governed write to the right typed error."""
    if isinstance(exc, AppError):
        return exc
    state = sqlstate_of(exc)
    msg = f"{type(exc).__name__}: {' '.join(str(exc).split())[:240]}"
    if state in NOT_PROVISIONED_SQLSTATES:
        return StoreUnavailable(f"{what} is not provisioned for the app ({state}) — redeploy / run the setup job. {msg}",
                                code="not_provisioned")
    if state == "23505":
        return Conflict(f"duplicate record: {msg}", code="duplicate")
    if state in RETRYABLE_SQLSTATES:
        return Conflict(f"concurrent update, please retry: {msg}", code="retry")
    if state == "57014":
        return StoreUnavailable(f"{what} statement timed out: {msg}", code="timeout")
    if state and state.startswith("23"):
        return BadRequest(f"record rejected by a constraint: {msg}", code="constraint")
    if state and state.startswith("22"):
        return BadRequest(f"invalid value: {msg}", code="invalid_value")
    return StoreUnavailable(f"{what} unavailable: {msg}")
