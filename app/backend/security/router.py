"""``/api/security/*`` — security visibility (contracts/api.md → Security).

Every GET needs a signed-in user (viewer), returns the read envelope and never answers 5xx (``reader.safe_read``).
The one write, ``POST /findings/{id}/state``, follows 400 → 503 → 403 → 404 → 409 and is audited in its transaction.
"""
from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict

from backend.core import audit, reader, writes
from backend.core.errors import BadRequest, Conflict, NotFound
from backend.core.identity import User, get_user, require_roles
from backend.security import (access, compliance, findings, history, overview, principals, state)
from backend.security.common import securable_route, with_notes

router = APIRouter(prefix="/api/security", tags=["security"])
signed_in = require_roles()


@router.get("/overview")
def security_overview(_: User = Depends(signed_in)) -> dict:
    return reader.safe_read(overview.security_page, overview.empty_page)


@router.get("/principals")
def list_principals(q: Optional[str] = None, type: Optional[str] = None, tier: Optional[str] = None,
                    active: Optional[bool] = None, admin: Optional[bool] = None,
                    dormant_days_gte: Optional[int] = Query(None, ge=0, le=100000), source: Optional[str] = None,
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                    sort: Optional[str] = None, _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: principals.list_principals(q=q, type=type, tier=tier, active=active, admin=admin,
                                           dormant_days_gte=dormant_days_gte, source=source, limit=limit,
                                           offset=offset, sort=sort),
        lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/principals/{principal_key:path}/access")
def principal_access(principal_key: str, securable_type: Optional[str] = None, privilege: Optional[str] = None,
                     q: Optional[str] = None, via: Optional[str] = None, domain: Optional[str] = None,
                     limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), sort: Optional[str] = None,
                     _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: access.effective_access(principal_key, securable_type=securable_type, privilege=privilege, q=q,
                                        via=via, domain=domain, limit=limit, offset=offset, sort=sort),
        access.empty_access)


@router.get("/principals/{principal_key:path}")
def principal_detail(principal_key: str, _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: principals.detail(principal_key), principals.empty_detail)


@router.get("/securables")
def list_securables(q: Optional[str] = None, type: Optional[str] = None, domain: Optional[str] = None,
                    limit: int = Query(100, ge=1, le=500), _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: access.securables(q=q, type=type, domain=domain, limit=limit),
                            lambda: {"items": [], "total": 0})


@router.get("/securables/access")
def securable_access(type: str = Query(..., min_length=1, max_length=64), name: str = Query(..., min_length=1, max_length=1024),
                     _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: access.object_access(type, name), access.empty_object)


@router.get("/privileged")
def list_privileged(kind: Optional[str] = None, dormant: Optional[bool] = None, q: Optional[str] = None,
                    sandbox: Optional[bool] = None, principal_type: Optional[str] = None,
                    limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), sort: Optional[str] = None,
                    _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: principals.list_privileged(kind=kind, dormant=dormant, q=q, sandbox=sandbox,
                                           principal_type=principal_type, limit=limit, offset=offset, sort=sort),
        lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/findings")
def list_findings(category: Optional[str] = None, severity: Optional[str] = None, status: Optional[str] = None,
                  rule_id: Optional[str] = None, q: Optional[str] = None, sandbox: Optional[bool] = None,
                  limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), sort: Optional[str] = None,
                  _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: findings.list_findings(category=category, severity=severity, status=status, rule_id=rule_id, q=q,
                                       sandbox=sandbox, limit=limit, offset=offset, sort=sort),
        lambda: {"items": [], "total": 0, "facets": {}})


def _finding_detail(finding_id: str) -> tuple[dict, reader.ReadResult]:
    row, res = findings.find(finding_id)
    if row is None:
        raise NotFound(f"finding {finding_id!r} not found", code="finding_not_found", extra={"source": res.source})
    states, st_note = state.load_states([finding_id])
    out = reader.parallel({
        "principal": lambda: reader.read_table("principals", where={"principal_key": row["principal_key"]}, limit=1)
        if row.get("principal_key") else None,
        "alerts": lambda: reader.read_sql(
            "sec.finding.alerts",
            pg_sql="SELECT alert_id, category, rule_id, severity, title, identity, resource_type, resource, privilege, "
                   "status, detected_at, request_id FROM alert WHERE evidence ->> 'finding_id' = %(f)s OR "
                   "(identity IS NOT NULL AND lower(identity) = lower(%(n)s) AND resource IS NOT DISTINCT FROM %(s)s) "
                   "ORDER BY detected_at DESC LIMIT 20",
            wh_sql=None, params={"f": finding_id, "n": row.get("principal_name") or "", "s": row.get("securable")},
            fixture=[]),
        "requests": lambda: reader.read_sql(
            "sec.finding.requests",
            pg_sql="SELECT request_id, action_type, risk, mode, status, requested_by, requested_at, executed_at "
                   "FROM remediation_request WHERE origin_type = 'finding' AND origin_id = %(f)s "
                   "ORDER BY requested_at DESC LIMIT 20",
            wh_sql=None, params={"f": finding_id}, fixture=[]),
    })
    p_res = out["principal"]
    principal = p_res.rows[0] if (p_res is not None and p_res.rows and
                                  not (p_res.source == "synthetic" and res.source != "synthetic")) else None
    related = {
        "principal": principals.decode_principal(principal) if principal else None,
        "principal_url": f"/api/security/principals/{row['principal_key']}" if row.get("principal_key") else None,
        "securable_access_url": securable_route(row["securable_type"], row["securable"])
        if row.get("securable_type") and row.get("securable") else None,
        "alerts": out["alerts"].rows if out["alerts"].source == "lakebase" else [],
        "requests": out["requests"].rows if out["requests"].source == "lakebase" else [],
    }
    st = state.state_of(states, finding_id)
    notes = [st_note]
    if out["alerts"].source != "lakebase":
        notes.append("related alerts / requests unavailable (app store)")
    return {"finding": {**row, "state": st}, "state": st, "related": related}, with_notes(res, *notes)


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: str, _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: _finding_detail(finding_id),
                            lambda: {"finding": None, "state": state.default_state(), "related": {}})


class FindingStateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    note: Optional[str] = None
    expires_at: Optional[str] = None
    version: Optional[int] = None


@router.post("/findings/{finding_id}/state")
def set_finding_state(finding_id: str, body: FindingStateBody, request: Request,
                      user: User = Depends(get_user)) -> dict:
    status = (body.status or "").strip().lower()
    if status not in state.SETTABLE:
        raise BadRequest(f"status must be one of {', '.join(state.SETTABLE)} (remediating / remediated are set by the "
                         "remediation workflow)", code="invalid_status")
    note = " ".join((body.note or "").split()) or None
    if status != "open" and (note is None or len(note) < 3):
        raise BadRequest("a note (the reason) is required for every non-open status", code="note_required")
    if note and len(note) > 2000:
        raise BadRequest("note is limited to 2 000 characters", code="note_too_long")
    if len(finding_id) > 128:
        raise BadRequest("invalid finding id", code="invalid_id")
    expires = findings.validate_expiry(status, body.expires_at)
    writes.guard_write(user, roles=("security_admin",))
    row, res = findings.find(finding_id)
    if row is None:
        raise NotFound(f"finding {finding_id!r} not found", code="finding_not_found")
    if res.source == "synthetic" and reader.pinned_tier() != "synthetic":
        raise Conflict("this finding comes from the synthetic fallback estate (live telemetry unavailable) — governance "
                       "decisions are only recorded on real findings", code="synthetic_finding")
    with writes.transaction() as conn:
        new, prev = state.upsert(conn, finding_id, status, note, user.email, expires, body.version)
        audit.record(user.email, "finding.state", "finding", finding_id,
                     {"from": (prev or {}).get("status", "open"), "to": status, "note": note,
                      "expires_at": new.get("expires_at"), "rule_id": row.get("rule_id"),
                      "severity": row.get("severity"), "principal_key": row.get("principal_key"),
                      "securable": row.get("securable"), "finding_source": row.get("source")},
                     request=request, conn=conn)
    reader.invalidate("sec.")
    return {**new, "expired": False}


@router.get("/sod")
def list_sod(group_by: Optional[str] = None, top: int = Query(20, ge=1, le=100), _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: principals.list_sod(group_by, top),
                            lambda: {"items": [], "total": 0, "facets": {}, "rules": []})


@router.get("/history/snapshots")
def history_snapshots(limit: int = Query(100, ge=1, le=1000), _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(lambda: history.snapshots(limit), lambda: {"items": [], "total": 0})


@router.get("/history/changes")
def history_changes(principal: Optional[str] = None, securable: Optional[str] = None, domain: Optional[str] = None,
                    sensitive: Optional[bool] = None, since: Optional[str] = None, until: Optional[str] = None,
                    kind: Optional[str] = None, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                    _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: history.changes(principal=principal, securable=securable, domain=domain, sensitive=sensitive,
                                since=since, until=until, kind=kind, limit=limit, offset=offset),
        lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/history/diff")
def history_diff(from_snapshot: Optional[str] = None, to_snapshot: Optional[str] = None, domain: Optional[str] = None,
                 include_inherited: bool = False, _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: history.diff(from_snapshot=from_snapshot, to_snapshot=to_snapshot, domain=domain,
                             include_inherited=include_inherited),
        lambda: {"added": 0, "removed": 0, "items": []})


@router.get("/events")
def list_events(since: Optional[str] = None, until: Optional[str] = None, change_kind: Optional[str] = None,
                sensitive: Optional[bool] = None, actor: Optional[str] = None, q: Optional[str] = None,
                sandbox: Optional[bool] = None, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                _: User = Depends(signed_in)) -> dict:
    return reader.safe_read(
        lambda: history.events(since=since, until=until, change_kind=change_kind, sensitive=sensitive, actor=actor,
                               q=q, sandbox=sandbox, limit=limit, offset=offset),
        lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/compliance")
def get_compliance(_: User = Depends(signed_in)) -> dict:
    return reader.safe_read(compliance.evaluate, compliance.empty)
