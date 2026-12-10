"""``/api/alerts/*`` (contracts/api.md → Alerts). GETs never 5xx; writes keep 400 → 503 → 403 → 409."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.core import audit, lakebase, writes
from backend.core.errors import BadRequest, Conflict, NotFound
from backend.core.identity import User, get_user, is_email, normalise_email
from backend.core.jsonutil import clean
from backend.alerts import poller as poller_mod
from backend.alerts import simulate as sim
from backend.alerts import store
from backend.remediation import catalogue as cat
from backend.remediation import context
from backend.remediation.envelope import app_read
from backend.remediation.planner import target_of
from backend.remediation.scope import scope_check

log = logging.getLogger("pcc.alerts.router")
router = APIRouter(prefix="/api/alerts", tags=["alerts"])
USER_STATUSES = ("open", "acknowledged", "in_review", "dismissed", "false_positive")


def on_startup() -> None:
    """Start the leader-elected poller (app.py calls this once after the migrations succeeded)."""
    poller_mod.start()


def _roles(category: str) -> tuple[str, ...]:
    return ("finops_admin",) if category == "cost" else ("security_admin",)


# ---------------------------------------------------------------------------------------------- reads

@router.get("/summary")
def summary() -> dict:
    def build() -> dict:
        out = store.summary()
        st = poller_mod.POLLER.status()
        out["poller"] = {k: st.get(k) for k in ("status", "last_run_at", "last_ok_at", "interval_s", "leader")}
        return out

    return app_read(build, lambda: {"open": 0, "critical": 0, "high": 0,
                                    "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0}, "latest_at": None,
                                    "poller": {"status": "unknown"}})


@router.get("")
def list_alerts(category: str | None = None, severity: str | None = None, status: str | None = None,
                source: str | None = None, q: str | None = None, since: str | None = None, sandbox: bool | None = None,
                limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), sort: str | None = None) -> dict:
    return app_read(lambda: store.list_alerts(category=category, severity=severity, status=status, source=source, q=q,
                                              since=since, sandbox=sandbox, limit=limit, offset=offset, sort=sort),
                    lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/poller")
def poller_status() -> dict:
    def build() -> dict:
        st = poller_mod.POLLER.status()
        items = lakebase.app_query(
            "SELECT w.watch_id, w.kind, w.target_type, w.target, w.label, w.enabled, s.polled_at, s.error, s.fingerprint, "
            "coalesce(s.mode, 'fast_lane') AS mode, s.coverage, s.mode_reason AS reason, s.primary_denied_at "
            "FROM watch_item w LEFT JOIN fast_lane_state s ON s.watch_id = w.watch_id ORDER BY w.kind, w.target")
        for it in items:
            it["status"] = ("error" if it.get("error") else "not_polled" if it.get("polled_at") is None
                            else "audit_only" if it["mode"] == "audit_only"
                            else "partial" if it.get("coverage") == "service_principals" else "ok")
        st["watch_items"] = clean(items)
        return st

    return app_read(build, lambda: {"status": "unknown", "watch_items": [], "last_diffs": []})


def _suggested(alert: dict) -> list[dict]:
    rt, res, who, priv = str(alert.get("resource_type") or "").upper(), alert.get("resource") or "", alert.get("identity") or "", alert.get("privilege") or ""
    out: list[dict] = []
    privs = [p.strip() for p in priv.split(",") if p.strip()]
    if alert.get("category") == "security":
        if rt in cat.UC_SECURABLE_TYPES and privs and who:
            out.append(("uc_revoke", {"securable_type": rt, "securable_full_name": res, "principal": who,
                                      "privileges": privs}, f"Revoke {priv} on {res} from {who}"))
        elif "/" in res and privs and who and rt not in ("GROUP", "ENTITLEMENT"):
            otype, _, oid = res.rpartition("/")
            out.append(("ws_acl_remove", {"object_type": otype, "object_id": oid, "principal": who,
                                          "permission_level": privs[0]}, f"Remove {privs[0]} on {res} from {who}"))
        elif rt == "ENTITLEMENT" and who:
            key = f"SP:{who}" if cat.principal_type_of(who) == "SERVICE_PRINCIPAL" else f"USER:{who}"
            out.append(("entitlement_remove", {"principal_key": key, "entitlement": res}, f"Remove {res} from {who}"))
        elif rt == "GROUP" and who:
            member = (alert.get("evidence") or {}).get("diff", {}).get("principal") or who
            kind = cat.principal_type_of(member)
            if kind in ("SERVICE_PRINCIPAL", "USER"):
                key = f"SP:{member}" if kind == "SERVICE_PRINCIPAL" else f"USER:{member}"
                out.append(("group_member_remove", {"group": res, "principal_key": key}, f"Remove {member} from {res}"))
    else:
        if rt == "CLUSTER" and res:
            out.append(("cluster_terminate", {"cluster_id": res}, f"Terminate cluster {res}"))
        elif rt in ("SQL_WAREHOUSE", "WAREHOUSE") and res:
            out.append(("warehouse_stop", {"warehouse_id": res}, f"Stop warehouse {res}"))
    out.append(("submit_for_review", {"subject": alert["alert_id"], "subject_type": "alert",
                                      "queue": "finops" if alert.get("category") == "cost" else "security"},
                "Submit for review (no change)"))
    sc = None
    result = []
    for action_type, params, label in out:
        mode, reason = "dry_run", "not evaluated"
        try:
            p = cat.validate_params(action_type, params)
            sc = sc or context.scope_context()
            v = scope_check(target_of(action_type, p), sc)
            mode, reason, params = v.mode, v.reason, p
        except Exception as exc:  # noqa: BLE001 — a suggestion never breaks the detail view
            reason = f"not plannable: {exc}"
        result.append({"action_type": action_type, "params": params, "label": label, "mode": mode,
                       "scope_reason": reason, "default_risk": cat.spec(action_type).default_risk})
    return result


@router.get("/{alert_id}")
def alert_detail(alert_id: str) -> dict:
    def build() -> dict:
        a = store.get_alert(alert_id)
        if a is None:
            raise NotFound(f"no alert {alert_id}")
        req = None
        if a.get("request_id"):
            rows = lakebase.app_query("SELECT request_id, action_type, status, mode, risk, requested_by, requested_at, "
                                      "executed_at, result, stale FROM remediation_request WHERE request_id = %s",
                                      (a["request_id"],))
            req = rows[0] if rows else None
        related: dict[str, Any] = {"privilege_events": [], "perm_changes": []}
        try:
            related["privilege_events"] = lakebase.serving_query(
                "SELECT event_id, event_time, actor, action_name, change_kind, privileges_added, privileges_removed "
                "FROM privilege_events WHERE lower(target_principal) = lower(%s) AND securable = %s "
                "ORDER BY event_time DESC LIMIT 20", (a.get("identity") or "", a.get("resource") or ""))
        except Exception as exc:  # noqa: BLE001
            related["privilege_events_error"] = str(getattr(exc, "detail", exc))[:200]
        try:
            related["perm_changes"] = lakebase.serving_query(
                "SELECT change_id, detected_at, change_type, domain, privilege, actor, event_time FROM perm_changes "
                "WHERE lower(principal_name) = lower(%s) AND securable = %s ORDER BY detected_at DESC LIMIT 20",
                (a.get("identity") or "", a.get("resource") or ""))
        except Exception as exc:  # noqa: BLE001
            related["perm_changes_error"] = str(getattr(exc, "detail", exc))[:200]
        pkey = store.principal_key(a.get("identity"), a.get("identity_type")) or ""
        related["principal_url"] = f"/security/access?principal={pkey}"
        related["securable_url"] = (f"/security/access?securable_type={a.get('resource_type') or ''}&name={a.get('resource') or ''}")
        return {"alert": store.with_keys(a), "events": store.events(alert_id), "request": req, "related": related,
                "suggested_actions": _suggested(clean(a))}

    return app_read(build, lambda: {"alert": None, "events": [], "request": None, "related": {}, "suggested_actions": []})


# ---------------------------------------------------------------------------------------------- writes

class StatusBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str
    note: str | None = Field(default=None, max_length=4000)
    version: int | None = None


class CommentBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(max_length=4000)


class AssignBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str | None = Field(default=None, max_length=300)


class RemediateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_type: str
    params: dict = Field(default_factory=dict)
    reason: str = Field(max_length=4000)


class SimulateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario: str


def _locked(conn: Any, alert_id: str) -> dict:
    rows = lakebase.fetch_all(conn, f"SELECT {', '.join(store.ALERT_COLS)} FROM alert WHERE alert_id = %s FOR UPDATE",
                              (alert_id,))
    if not rows:
        raise NotFound(f"no alert {alert_id}")
    return rows[0]


def _category(alert_id: str) -> str:
    rows = lakebase.app_query("SELECT category FROM alert WHERE alert_id = %s", (alert_id,))
    if not rows:
        raise NotFound(f"no alert {alert_id}")
    return rows[0]["category"]


@router.post("/simulate")
def simulate(body: SimulateBody, request: Request, user: User = Depends(get_user)) -> dict:
    return sim.simulate(body.scenario, user, request=request)


@router.post("/poller/run")
def poller_run(request: Request, user: User = Depends(get_user)) -> dict:
    writes.guard_write(user, roles=("security_admin",))
    out = poller_mod.run_now()
    audit.record(user.email, "alert.poller_run", "poller", poller_mod.NAME,
                 {"duration_ms": out.get("duration_ms"), "alerts_created": out.get("alerts_created")}, request=request)
    return out


@router.post("/{alert_id}/status")
def set_status(alert_id: str, body: StatusBody, request: Request, user: User = Depends(get_user)) -> dict:
    st = body.status.strip().lower()
    if st not in USER_STATUSES:
        raise BadRequest(f"status must be one of {', '.join(USER_STATUSES)} (remediating / remediated are set by the "
                         "remediation workflow)", code="invalid_status")
    note = " ".join((body.note or "").split())
    if st in ("dismissed", "false_positive") and len(note) < 3:
        raise BadRequest("a note is required to dismiss an alert or mark it a false positive", code="note_required")
    writes.guard_write(user)
    writes.guard_write(user, roles=_roles(_category(alert_id)))
    with writes.transaction() as conn:
        a = _locked(conn, alert_id)
        if body.version is not None and int(body.version) != int(a["version"]):
            raise Conflict("the alert changed since you loaded it", code="stale", extra={"version": a["version"]})
        if a["status"] == "remediating" and a.get("request_id"):
            raise Conflict("the alert has an active remediation request — finish or cancel it first", code="remediating",
                           extra={"request_id": a["request_id"]})
        if a["status"] == st:
            raise Conflict(f"the alert is already {st}", code="no_change")
        conn.execute("UPDATE alert SET status = %s, version = version + 1, updated_at = now() WHERE alert_id = %s",
                     (st, alert_id))
        store.add_event(conn, alert_id, user.email, "status", {"from": a["status"], "to": st, "note": note or None})
        audit.record(user.email, "alert.status", "alert", alert_id, {"from": a["status"], "to": st, "note": note or None},
                     request=request, conn=conn)
        row = _locked(conn, alert_id)
    return store.with_keys(row)


@router.post("/{alert_id}/comment")
def comment(alert_id: str, body: CommentBody, request: Request, user: User = Depends(get_user)) -> dict:
    text = " ".join(body.text.split())
    if len(text) < 2:
        raise BadRequest("comment text is required", code="validation")
    writes.guard_write(user)
    writes.guard_write(user, roles=_roles(_category(alert_id)))
    with writes.transaction() as conn:
        _locked(conn, alert_id)
        store.add_event(conn, alert_id, user.email, "comment", {"text": text})
        audit.record(user.email, "alert.comment", "alert", alert_id, {"text": text}, request=request, conn=conn)
        row = _locked(conn, alert_id)
    return store.with_keys(row)


@router.post("/{alert_id}/assign")
def assign(alert_id: str, body: AssignBody, request: Request, user: User = Depends(get_user)) -> dict:
    email = normalise_email(body.email) or None
    if email and not is_email(email):
        raise BadRequest(f"not a valid email address: {body.email!r}", code="invalid_email")
    writes.guard_write(user)
    writes.guard_write(user, roles=_roles(_category(alert_id)))
    with writes.transaction() as conn:
        a = _locked(conn, alert_id)
        conn.execute("UPDATE alert SET assignee = %s, version = version + 1, updated_at = now() WHERE alert_id = %s",
                     (email, alert_id))
        store.add_event(conn, alert_id, user.email, "status", {"assignee": email, "from_assignee": a.get("assignee")})
        audit.record(user.email, "alert.assign", "alert", alert_id, {"assignee": email, "previous": a.get("assignee")},
                     request=request, conn=conn)
        row = _locked(conn, alert_id)
    return store.with_keys(row)


@router.post("/{alert_id}/remediate")
def remediate(alert_id: str, body: RemediateBody, request: Request, user: User = Depends(get_user)) -> dict:
    from backend.remediation import service

    try:
        cat.validate_params(body.action_type, body.params)
    except cat.ParamError as exc:
        raise BadRequest(str(exc), code="invalid_params") from exc
    writes.guard_write(user)
    category = _category(alert_id)
    writes.guard_write(user, roles=_roles(category))
    cur = lakebase.app_query("SELECT a.request_id, r.status FROM alert a LEFT JOIN remediation_request r "
                             "ON r.request_id = a.request_id WHERE a.alert_id = %s", (alert_id,))
    if cur and cur[0].get("request_id") and cur[0].get("status") in ("draft", "pending_approval", "approved", "executing"):
        raise Conflict("the alert already has an active remediation request", code="active_request_exists",
                       extra={"request_id": cur[0]["request_id"]})

    def link(conn: Any, req: dict) -> None:
        a = _locked(conn, alert_id)
        new_status = "in_review" if req["status"] == "in_review" else "remediating"
        conn.execute("UPDATE alert SET request_id = %s, status = %s, version = version + 1, updated_at = now() "
                     "WHERE alert_id = %s", (req["request_id"], new_status, alert_id))
        store.add_event(conn, alert_id, user.email, "linked_request",
                        {"request_id": req["request_id"], "action_type": req["action_type"], "mode": req["mode"],
                         "from": a["status"], "to": new_status})

    return service.create_request(user, origin_type="alert", origin_id=alert_id, action_type=body.action_type,
                                  params=body.params, reason=body.reason, request=request, on_created=link)
