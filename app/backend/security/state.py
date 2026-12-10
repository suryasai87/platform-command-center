"""``pcc.finding_state`` — the app's workflow overlay on collector findings (the collector rows are never changed).

Effective status of a finding = its ``finding_state.status``, or ``open`` when there is no row. An ``accepted_risk``
whose ``expires_at`` has passed reads as ``open`` again (``expired: true``) — accepted risk is time-boxed.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from backend.core import lakebase
from backend.core.jsonutil import clean, parse_ts

log = logging.getLogger("pcc.security.state")

STATUSES = ("open", "accepted_risk", "in_review", "remediating", "remediated", "false_positive")
SETTABLE = ("open", "accepted_risk", "false_positive", "in_review")          # POST …/state (workflow sets the rest)
ACTIVE = ("open", "in_review", "remediating")                                 # default list filter: still open
COLUMNS = ("finding_id", "status", "note", "updated_by", "updated_at", "request_id", "expires_at", "version")


def default_state() -> dict:
    return {"status": "open", "note": None, "updated_by": None, "updated_at": None, "request_id": None,
            "expires_at": None, "version": 0, "expired": False}


def _effective(row: dict, now: dt.datetime) -> dict:
    st = {k: row.get(k) for k in COLUMNS if k != "finding_id"}
    st["expired"] = False
    exp = parse_ts(row.get("expires_at"))
    if st.get("status") == "accepted_risk" and exp is not None and exp < now.replace(tzinfo=None):
        st["expired"] = True
        st["status"] = "open"
    return clean(st)


def load_states(ids: list[str] | None = None) -> tuple[dict[str, dict], str | None]:
    """``{finding_id: effective state}`` (all rows, or only ``ids``) + a note when the app store is unavailable."""
    now = dt.datetime.now(dt.timezone.utc)
    try:
        if ids is not None:
            if not ids:
                return {}, None
            rows = lakebase.app_query(f"SELECT {', '.join(COLUMNS)} FROM finding_state WHERE finding_id = ANY(%s)",
                                      (list(ids),))
        else:
            rows = lakebase.app_query(f"SELECT {', '.join(COLUMNS)} FROM finding_state")
    except Exception as exc:  # noqa: BLE001 — reads degrade: every finding shows as open
        why = str(getattr(exc, "detail", exc))[:160]
        log.info("finding_state unavailable: %s", why)
        return {}, f"finding workflow state unavailable ({why}) — every finding shown as open"
    return {r["finding_id"]: _effective(r, now) for r in rows}, None


def state_of(states: dict[str, dict], finding_id: str) -> dict:
    return dict(states.get(finding_id) or default_state())


def ids_with(states: dict[str, dict], statuses: set[str]) -> list[str]:
    return sorted(fid for fid, st in states.items() if st.get("status") in statuses)


def status_filter(states: dict[str, dict], wanted: set[str]) -> tuple[str, list[str]]:
    """How to express "effective status ∈ wanted" as an id condition: ``("exclude", ids)`` when open findings are
    wanted (rows without state are open), else ``("include", ids)``."""
    if "open" in wanted:
        return "exclude", ids_with(states, set(STATUSES) - wanted)
    return "include", ids_with(states, wanted)


def attach(rows: list[dict], states: dict[str, dict]) -> list[dict]:
    for r in rows:
        r["state"] = state_of(states, str(r.get("finding_id")))
    return rows


def parse_statuses(value: str | None) -> set[str] | None:
    """``status`` query param → wanted set (None = every status). Default (empty) = still open (ACTIVE);
    ``active`` = the same alias; ``all`` = no filter; else a comma list of statuses."""
    v = (value or "").strip().lower()
    if not v or v == "active":
        return set(ACTIVE)
    if v == "all":
        return None
    out = {s.strip() for s in v.split(",") if s.strip()}
    return {s for s in out if s in STATUSES} or set(ACTIVE)


def upsert(conn: Any, finding_id: str, status: str, note: str | None, actor: str, expires_at: Any,
           expected_version: int | None) -> tuple[dict, dict | None]:
    """Write the state inside the caller's transaction (``SELECT … FOR UPDATE`` first). Returns (new, previous)."""
    from backend.core.errors import Conflict

    prev = conn.execute("SELECT finding_id, status, note, updated_by, updated_at, request_id, expires_at, version "
                        "FROM finding_state WHERE finding_id = %s FOR UPDATE", (finding_id,)).fetchone()
    prev_row = dict(zip(COLUMNS, prev)) if prev else None
    cur_version = int(prev_row["version"]) if prev_row else 0
    if expected_version is not None and int(expected_version) != cur_version:
        raise Conflict("the finding's state changed since you loaded it — reload and retry", code="stale",
                       extra={"version": cur_version})
    if prev_row and prev_row["status"] == "remediating" and status != "remediating":
        raise Conflict("a remediation request is in progress for this finding — finish or cancel it first",
                       code="remediating", extra={"request_id": prev_row.get("request_id")})
    if prev_row:
        row = conn.execute(
            "UPDATE finding_state SET status = %s, note = %s, updated_by = %s, updated_at = now(), expires_at = %s, "
            "version = version + 1 WHERE finding_id = %s RETURNING " + ", ".join(COLUMNS),
            (status, note, actor, expires_at, finding_id)).fetchone()
    else:
        row = conn.execute(
            "INSERT INTO finding_state (finding_id, status, note, updated_by, expires_at) VALUES (%s, %s, %s, %s, %s) "
            "RETURNING " + ", ".join(COLUMNS), (finding_id, status, note, actor, expires_at)).fetchone()
    return clean(dict(zip(COLUMNS, row))), clean(prev_row) if prev_row else None
