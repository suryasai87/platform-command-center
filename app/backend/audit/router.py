"""``/api/audit`` · ``/api/audit/verify`` · ``/api/audit/export`` (contracts/api.md → Audit)."""
from __future__ import annotations

import csv
import datetime as dt
import io
import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from psycopg.types.json import Jsonb

from backend.core import audit, lakebase, writes
from backend.core.errors import BadRequest
from backend.core.identity import User, get_user, require_roles
from backend.core.jsonutil import clean, parse_ts
from backend.remediation.envelope import app_read

router = APIRouter(prefix="/api/audit", tags=["audit"])
AUDIT_ROLES = ("auditor",)
COLS = ("seq", "at", "actor", "actor_roles", "action", "subject_type", "subject_id", "detail", "ip", "user_agent",
        "prev_hash", "hash")
EXPORT_MAX = 100_000


def _filters(*, user: User, actor: str | None, action: str | None, subject_type: str | None, subject_id: str | None,
             since: str | None, until: str | None) -> tuple[str, list[Any], dict]:
    clauses, params = [], []
    applied: dict[str, Any] = {}
    if not user.can(*AUDIT_ROLES):
        actor = user.email.lower()                  # viewers see their own entries only
        applied["own_entries_only"] = True
    for col, val in (("actor", actor), ("subject_type", subject_type), ("subject_id", subject_id)):
        if val:
            clauses.append(f"{col} = %s")
            params.append(val.lower() if col == "actor" and "@" in val else val)
            applied[col] = val
    if action:
        if action.endswith("*") or action.endswith("."):
            clauses.append("action LIKE %s")
            params.append(action.rstrip("*").replace("%", "") + "%")
        else:
            clauses.append("action = %s")
            params.append(action)
        applied["action"] = action
    for col, val, op in (("at", since, ">="), ("at", until, "<=")):
        if val:
            ts = parse_ts(val)
            if ts is None:
                raise BadRequest(f"invalid timestamp {val!r}", code="validation")
            clauses.append(f"at {op} %s")
            params.append(ts.replace(tzinfo=dt.timezone.utc))
            applied["since" if op == ">=" else "until"] = val
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params, applied


@router.get("")
def list_audit(actor: str | None = None, action: str | None = None, subject_type: str | None = None,
               subject_id: str | None = None, since: str | None = None, until: str | None = None,
               limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
               user: User = Depends(get_user)) -> dict:
    def build() -> dict:
        where, params, applied = _filters(user=user, actor=actor, action=action, subject_type=subject_type,
                                          subject_id=subject_id, since=since, until=until)
        rows = lakebase.app_query(f"SELECT {', '.join(COLS)} FROM audit_log{where} ORDER BY seq DESC LIMIT %s OFFSET %s",
                                  (*params, limit, offset))
        total = lakebase.app_query(f"SELECT count(*) AS n FROM audit_log{where}", tuple(params) or None)
        facets = lakebase.app_query(f"SELECT split_part(action, '.', 1) AS k, count(*) AS n FROM audit_log{where} "
                                    "GROUP BY 1 ORDER BY 2 DESC LIMIT 30", tuple(params) or None)
        return {"items": rows, "total": int(total[0]["n"]) if total else 0, "filters": applied,
                "facets": {"action": {r["k"]: int(r["n"]) for r in facets}}}

    return app_read(build, lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/verify")
def verify(user: User = Depends(require_roles(*AUDIT_ROLES))) -> dict:
    def build() -> dict:
        r = audit.verify_chain()
        return {"ok": r["ok"], "checked": r["checked"], "first_bad_seq": r["first_bad_seq"], "reason": r["reason"],
                "head_seq": r["last_seq"], "head_hash": r["last_hash"], "verified_at": r["verified_at"]}

    return app_read(build, lambda: {"ok": None, "checked": 0, "first_bad_seq": None, "head_hash": None,
                                    "verified_at": None})


@router.get("/export")
def export(request: Request, format: str = "csv", actor: str | None = None, action: str | None = None,
           subject_type: str | None = None, subject_id: str | None = None, since: str | None = None,
           until: str | None = None, user: User = Depends(require_roles(*AUDIT_ROLES))) -> StreamingResponse:
    if format != "csv":
        raise BadRequest("only format=csv is supported", code="validation")
    where, params, applied = _filters(user=user, actor=actor, action=action, subject_type=subject_type,
                                      subject_id=subject_id, since=since, until=until)
    writes.guard_write(user)          # an export is evidence: it must be logged, so the store must be writable
    with writes.transaction() as conn:
        rows = lakebase.fetch_all(conn, f"SELECT {', '.join(COLS)} FROM audit_log{where} ORDER BY seq LIMIT %s",
                                  (*params, EXPORT_MAX))
        log_row = lakebase.fetch_all(conn, "INSERT INTO export_log (actor, kind, filters, row_count) VALUES (%s, %s, %s, %s) "
                                           "RETURNING export_id", (user.email.lower(), "audit_csv", Jsonb(clean(applied)), len(rows)))
        audit.record(user.email, "export.csv", "export", log_row[0]["export_id"],
                     {"kind": "audit_csv", "filters": applied, "row_count": len(rows)}, request=request, conn=conn)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLS)
    for r in clean(rows):
        w.writerow([json.dumps(r[c], sort_keys=True) if isinstance(r.get(c), (dict, list)) else r.get(c) for c in COLS])
    name = f"audit-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.csv"
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="{name}"',
                                      "X-Export-Id": log_row[0]["export_id"], "X-Row-Count": str(len(rows))})
