"""Optimisation recommendations — collector ``optimization_recs`` ⋈ the app's workflow overlay ``pcc.rec_state``.

``est_monthly_savings`` is an **estimate** with its method in ``savings_basis``; NULL means *not quantified* (shown
as such, never as $0, and never added into a total). The overlay status defaults to ``open``; FinOps
(``[fin]``) changes it through ``POST /api/cost/optimization/{rec_id}/state`` (versioned, audited).
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from backend.core import audit, reader, writes
from backend.core.errors import BadRequest, Conflict, NotFound
from backend.core.jsonutil import clean
from backend.core.reader import ReadResult
from backend.cost import store
from backend.cost.basis import REC_COLUMNS, money, rnd
from backend.cost.common import (
    clamp_limit,
    clamp_offset,
    decode_json,
    facets,
    page,
    severity_key,
    text_match,
    with_notes,
)

FIN = ("finops_admin",)
STATUSES = ("open", "accepted_risk", "in_review", "remediating", "remediated", "false_positive", "dismissed")
ACTIVE_STATUSES = ("open", "in_review", "remediating")      # still worth money → counted in savings potential
STATE_COLS = ("rec_id", "status", "note", "updated_by", "updated_at", "request_id", "version")
SAVINGS_METHOD = ("Σ est_monthly_savings of recommendations still open / in review / remediating — each an estimate "
                  "with its own method (savings_basis); recommendations without a quantified saving are counted, "
                  "not added")


def read_states(rec_ids: list[str] | None = None) -> store.AppRead:
    read = store.state_part("rec_state")
    if rec_ids is not None:
        wanted = set(rec_ids)
        read.rows = [r for r in read.rows if r.get("rec_id") in wanted]
    return read


def default_state() -> dict:
    return {"status": "open", "note": None, "updated_by": None, "updated_at": None, "request_id": None, "version": 0}


def overlay(recs: list[dict], states: store.AppRead) -> list[dict]:
    by_id = {s["rec_id"]: s for s in states.rows}
    out = []
    for r in recs:
        item = dict(r)
        st = by_id.get(r["rec_id"])
        item["state"] = {k: st.get(k) for k in STATE_COLS if k != "rec_id"} if st else default_state()
        item["savings_quantified"] = r.get("est_monthly_savings") is not None
        out.append(item)
    return out


def load(rec_ids: list[str] | None = None) -> tuple[list[dict], ReadResult, store.AppRead]:
    """Recs ⋈ rec_state — both reads in one parallel stage."""
    where = {"rec_id": rec_ids} if rec_ids else None
    got = reader.parallel({"recs": lambda: reader.read_table("optimization_recs", where=where),
                           "states": lambda: read_states(rec_ids)})
    res, states = got["recs"], got["states"]
    recs = decode_json([dict(r) for r in res.rows], "evidence", "action_params")
    return overlay(recs, states), res, states


def savings_summary(items: list[dict]) -> dict:
    active = [r for r in items if (r.get("state") or {}).get("status", "open") in ACTIVE_STATUSES]
    quantified = [r for r in active if r.get("est_monthly_savings") is not None]
    return {"total_est_monthly_savings": money(sum(float(r["est_monthly_savings"]) for r in quantified), "estimate",
                                               SAVINGS_METHOD),
            "quantified": len(quantified), "not_quantified": len(active) - len(quantified), "active": len(active)}


def top(items: list[dict], n: int = 5) -> list[dict]:
    active = [r for r in items if (r.get("state") or {}).get("status", "open") in ACTIVE_STATUSES]
    active.sort(key=lambda r: (r.get("est_monthly_savings") is None, -(r.get("est_monthly_savings") or 0.0),
                               severity_key(r.get("severity")), r.get("rec_id") or ""))
    return active[:n]


def view(*, rec_type: str | None, severity: str | None, status: str | None, q: str | None, limit: int | None,
         offset: int | None, workspace_id: str | None = None, resource_type: str | None = None) -> tuple[dict, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    if status and status not in STATUSES:
        raise BadRequest(f"status must be one of {', '.join(STATUSES)}", code="bad_status")
    items, res, states = load()
    every = items
    rows = [r for r in items
            if (not rec_type or r.get("rec_type") == rec_type) and (not severity or r.get("severity") == severity)
            and (not status or r["state"]["status"] == status)
            and (not workspace_id or r.get("workspace_id") == workspace_id)
            and (not resource_type or r.get("resource_type") == resource_type)
            and text_match(r, q, ("title", "resource_name", "resource_id", "owner", "rec_type"))]
    rows.sort(key=lambda r: (severity_key(r.get("severity")), r.get("est_monthly_savings") is None,
                             -(r.get("est_monthly_savings") or 0.0), r.get("rec_id") or ""))
    summary = savings_summary(every)
    data = {"items": page(rows, limit, offset), "total": len(rows),
            "facets": {**facets(every, "rec_type", "severity", "resource_type"),
                       "status": facets([r["state"] for r in every], "status")["status"]},
            "total_est_monthly_savings": summary["total_est_monthly_savings"]["amount"],
            "savings": summary, "column_basis": dict(REC_COLUMNS),
            "store": {"ok": states.ok, "error": states.error}}
    return data, with_notes(res, store.notes(states))


# ---------------------------------------------------------------------------------------------- write

class RecStateBody(BaseModel):
    status: str
    note: str | None = Field(default=None, max_length=2000)
    version: int | None = None
    request_id: str | None = Field(default=None, max_length=64)


def set_state(rec_id: str, body: RecStateBody, user: Any, request: Any = None) -> dict:
    if body.status not in STATUSES:
        raise BadRequest(f"status must be one of {', '.join(STATUSES)}", code="bad_status")
    note = (body.note or "").strip() or None
    if body.status != "open" and (note is None or len(note) < 3):
        raise BadRequest("a note (≥ 3 characters) is required for any status other than open", code="note_required")
    writes.guard_write(user, roles=FIN)
    rec = reader.read_table("optimization_recs", columns=["rec_id", "rec_type", "title", "resource_type", "resource_id",
                                                          "est_monthly_savings"], where={"rec_id": rec_id}, limit=1)
    if not rec.rows:
        raise NotFound(f"recommendation {rec_id} not found", code="not_found")
    with writes.transaction() as conn:
        prev = conn.execute(f"SELECT {', '.join(STATE_COLS)} FROM rec_state WHERE rec_id = %s FOR UPDATE",
                            (rec_id,)).fetchone()
        before = dict(zip(STATE_COLS, prev)) if prev else None
        if body.version is not None and int(before["version"] if before else 0) != int(body.version):
            raise Conflict(f"recommendation state changed since you loaded it (version "
                           f"{before['version'] if before else 0}, you sent {body.version})", code="stale",
                           extra={"version": int(before["version"]) if before else 0})
        row = conn.execute(
            "INSERT INTO rec_state (rec_id, status, note, updated_by, request_id) VALUES (%s, %s, %s, %s, %s) "
            "ON CONFLICT (rec_id) DO UPDATE SET status = EXCLUDED.status, note = EXCLUDED.note, "
            "updated_by = EXCLUDED.updated_by, request_id = coalesce(EXCLUDED.request_id, rec_state.request_id), "
            "updated_at = now(), version = rec_state.version + 1 RETURNING " + ", ".join(STATE_COLS),
            (rec_id, body.status, note, user.email, body.request_id)).fetchone()
        after = dict(zip(STATE_COLS, row))
        audit.record(user.email, "recommendation.state", "recommendation", rec_id,
                     {"before": clean({k: before[k] for k in ("status", "note", "version")}) if before else None,
                      "after": clean({k: after[k] for k in ("status", "note", "version")}),
                      "rec": clean({**rec.rows[0], "est_monthly_savings": rnd(rec.rows[0].get("est_monthly_savings"))})},
                     request=request, conn=conn)
    store.invalidate()
    return clean(after)
