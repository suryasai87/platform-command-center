"""``pcc.cost_mapping`` (workspace → business unit / environment, tag aliases) and ``pcc.rate_card`` (labour rates).

Both are FinOps-editable (``[fin]`` = finops_admin or platform_admin), versioned and audited in the same
transaction. Reads never fail: the explorer simply runs without the overlay and says so.
"""
from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from backend.core import audit, writes
from backend.core.errors import BadRequest, Conflict
from backend.core.jsonutil import clean
from backend.cost import store
from backend.cost.dims import TAG_DIMS, Mappings, split_alias_key

FIN = ("finops_admin",)
KINDS = {
    "workspace_bu": "workspace id → business unit (fills business_unit where a resource has no business-unit tag)",
    "workspace_env": "workspace id → environment (fills environment where a resource has no environment tag)",
    "tag_alias": "raw tag value → canonical value; key '<dimension>:<raw>' (dimension one of "
                 + ", ".join(TAG_DIMS) + ") or a bare '<raw>' for every tag dimension; case-insensitive",
}
_ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{1,40}$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


# ---------------------------------------------------------------------------------------------- reads

MAPPING_COLS = ("mapping_id", "kind", "key", "value", "updated_by", "version", "updated_at")


def mapping_rows() -> store.AppRead:
    read = store.state_part("cost_mapping")
    read.rows = sorted(({k: r.get(k) for k in MAPPING_COLS} for r in read.rows), key=lambda r: (r["kind"], r["key"]))
    return read


def current() -> tuple[Mappings, store.AppRead]:
    """The overlay to apply now (empty + a note when the store is unreachable)."""
    read = mapping_rows()
    return Mappings.from_rows(read.rows), read


def rate_rows() -> store.AppRead:
    return store.CACHE.get("rate_card", lambda: store.app_read(
        "rate_card", "SELECT role, hourly_rate_usd, currency, source_note, updated_by, version, updated_at "
                     "FROM rate_card ORDER BY role"))


def list_mappings() -> dict:
    read = mapping_rows()
    src = "lakebase" if read.ok else "synthetic"
    return {"source": src, "as_of": None, "degraded_reason": read.note,
            "data": {"items": read.rows, "total": len(read.rows), "kinds": KINDS}}


def list_rate_cards() -> dict:
    read = rate_rows()
    src = "lakebase" if read.ok else "synthetic"
    return {"source": src, "as_of": None, "degraded_reason": read.note,
            "data": {"items": read.rows, "total": len(read.rows), "basis": "estimate",
                     "note": "Hourly rates are estimate inputs for the labour view (labor_activity hours × rate)."}}


# ---------------------------------------------------------------------------------------------- writes

class MappingItem(BaseModel):
    kind: str
    key: str = Field(min_length=1, max_length=200)
    value: str | None = Field(default=None, max_length=200)
    delete: bool = False


class MappingsBody(BaseModel):
    items: list[MappingItem] = Field(max_length=1000)
    reason: str = Field(max_length=1000)


class RateCardBody(BaseModel):
    hourly_rate_usd: float
    currency: str = "USD"
    source_note: str | None = Field(default=None, max_length=500)
    version: int | None = None
    reason: str = Field(max_length=1000)


def _reason(text: str) -> str:
    text = (text or "").strip()
    if len(text) < 3:
        raise BadRequest("a reason (≥ 3 characters) is required", code="reason_required")
    return text


def _validate_item(item: MappingItem) -> tuple[str, str, str | None, bool]:
    kind, key = item.kind, item.key.strip()
    if kind not in KINDS:
        raise BadRequest(f"unknown mapping kind {kind!r} — one of {', '.join(KINDS)}", code="bad_kind")
    if not key:
        raise BadRequest("mapping key is required", code="bad_key")
    if kind in ("workspace_bu", "workspace_env") and not key.isdigit():
        raise BadRequest(f"{kind} keys are workspace ids (digits), got {key!r}", code="bad_key")
    if kind == "tag_alias":
        scope, raw = split_alias_key(key)
        if not raw.strip():
            raise BadRequest("tag_alias key needs a raw tag value", code="bad_key")
    value = (item.value or "").strip() or None
    if not item.delete and not value:
        raise BadRequest(f"mapping {kind}:{key} needs a value (or delete: true)", code="bad_value")
    return kind, key, value, item.delete


def put_mappings(body: MappingsBody, user: Any, request: Any = None) -> dict:
    reason = _reason(body.reason)
    if not body.items:
        raise BadRequest("items must not be empty", code="empty")
    items = [_validate_item(i) for i in body.items]
    seen: set[tuple[str, str]] = set()
    for kind, key, _, _ in items:
        if (kind, key) in seen:
            raise BadRequest(f"duplicate mapping {kind}:{key} in the request", code="duplicate_item")
        seen.add((kind, key))
    writes.guard_write(user, roles=FIN)
    upserted, deleted = [], []
    with writes.transaction() as conn:
        for kind, key, value, delete in items:
            if delete:
                cur = conn.execute("DELETE FROM cost_mapping WHERE kind = %s AND key = %s RETURNING value", (kind, key))
                row = cur.fetchone()
                if row is not None:
                    deleted.append({"kind": kind, "key": key, "previous": row[0]})
                continue
            prev = conn.execute("SELECT value FROM cost_mapping WHERE kind = %s AND key = %s FOR UPDATE",
                                (kind, key)).fetchone()
            conn.execute(
                "INSERT INTO cost_mapping (kind, key, value, updated_by) VALUES (%s, %s, %s, %s) "
                "ON CONFLICT (kind, key) DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, "
                "version = cost_mapping.version + 1, updated_at = now()", (kind, key, value, user.email))
            upserted.append({"kind": kind, "key": key, "value": value, "previous": prev[0] if prev else None})
        audit.record(user.email, "cost_mapping.update", "cost_mapping", "pcc.cost_mapping",
                     {"reason": reason, "upserted": upserted[:200], "deleted": deleted[:200],
                      "counts": {"upserted": len(upserted), "deleted": len(deleted)}}, request=request, conn=conn)
        rows = [dict(zip(("mapping_id", "kind", "key", "value", "updated_by", "version", "updated_at"), r)) for r in
                conn.execute("SELECT mapping_id, kind, key, value, updated_by, version, updated_at FROM cost_mapping "
                             "ORDER BY kind, key").fetchall()]
    store.invalidate()
    return {"items": clean(rows), "total": len(rows), "upserted": len(upserted), "deleted": len(deleted)}


def put_rate_card(role: str, body: RateCardBody, user: Any, request: Any = None) -> dict:
    reason = _reason(body.reason)
    role = (role or "").strip().lower()
    if not _ROLE_RE.match(role):
        raise BadRequest("role must be a lowercase identifier (e.g. workspace_admin)", code="bad_role")
    if not (0 <= float(body.hourly_rate_usd) <= 10000):
        raise BadRequest("hourly_rate_usd must be between 0 and 10000", code="bad_rate")
    currency = (body.currency or "USD").strip().upper()
    if not _CURRENCY_RE.match(currency):
        raise BadRequest("currency must be a 3-letter ISO code", code="bad_currency")
    writes.guard_write(user, roles=FIN)
    with writes.transaction() as conn:
        prev = conn.execute("SELECT hourly_rate_usd, currency, source_note, version FROM rate_card WHERE role = %s "
                            "FOR UPDATE", (role,)).fetchone()
        if prev is not None and body.version is not None and int(prev[3]) != int(body.version):
            raise Conflict(f"rate card {role} changed since you loaded it (version {prev[3]}, you sent "
                           f"{body.version})", code="stale", extra={"version": int(prev[3])})
        if prev is None and body.version not in (None, 0):
            raise Conflict(f"rate card {role} does not exist (version {body.version} sent)", code="stale")
        row = conn.execute(
            "INSERT INTO rate_card (role, hourly_rate_usd, currency, source_note, updated_by) VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (role) DO UPDATE SET hourly_rate_usd = EXCLUDED.hourly_rate_usd, currency = EXCLUDED.currency, "
            "source_note = EXCLUDED.source_note, updated_by = EXCLUDED.updated_by, version = rate_card.version + 1, "
            "updated_at = now() RETURNING role, hourly_rate_usd, currency, source_note, updated_by, version, updated_at",
            (role, round(float(body.hourly_rate_usd), 2), currency, body.source_note, user.email)).fetchone()
        out = dict(zip(("role", "hourly_rate_usd", "currency", "source_note", "updated_by", "version", "updated_at"), row))
        audit.record(user.email, "rate_card.update", "rate_card", role,
                     {"reason": reason, "before": clean(dict(zip(("hourly_rate_usd", "currency", "source_note",
                                                                   "version"), prev))) if prev else None,
                      "after": clean({k: out[k] for k in ("hourly_rate_usd", "currency", "source_note", "version")})},
                     request=request, conn=conn)
    store.invalidate()
    return clean(out)
