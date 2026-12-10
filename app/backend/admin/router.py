"""``/api/admin/*`` — roles, user picker, policy, approval policy, SoD rules, monitored workspaces, watch list,
notification channels and job status / run-now (contracts/api.md → Admin).

Reads: role-gated reads use ``require_roles`` (403 first); every GET answers the envelope and never 5xx. Writes:
pydantic body (400) → own validation (400) → ``writes.guard_write`` (503 kiosk / store → 403 role) → one transaction
(404 / 409) with the audit row inside it → the written object.
"""
from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Body, Depends, Query, Request
from pydantic import BaseModel, ConfigDict

from backend.admin import jobs, settings as cfg, users
from backend.core import reader, roles
from backend.core.config import get_settings
from backend.core.errors import AppError
from backend.core.identity import User, get_user, require_roles
from backend.core.jsonutil import clean
from backend.security.sod import CAPABILITIES

router = APIRouter(prefix="/api/admin", tags=["admin"])
signed_in = require_roles()
admin_only = require_roles("platform_admin")


def _env(rows: Any, res: reader.ReadResult, extra: dict | None = None) -> dict:
    data = {"items": rows, "total": len(rows), **(extra or {})}
    return reader.envelope(res, data)


def _live(data: dict, reason: str | None = None) -> dict:
    from backend.core.jsonutil import iso_ts
    import datetime as dt

    return {"source": "live", "as_of": iso_ts(dt.datetime.now(dt.timezone.utc)), "degraded_reason": reason,
            "data": clean(data)}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------------------------------------- roles

class RoleBody(_Strict):
    email: str = ""
    role: str = ""
    reason: str = ""


@router.get("/roles")
def list_roles(_: User = Depends(admin_only)) -> dict:
    s = get_settings()
    boot = list(s.platform_admins)
    try:
        g = roles.list_grants()
        grants, reason = g["grants"], None
        catalogue = g["roles"]
    except AppError as exc:
        grants, reason = [], f"role store unavailable ({exc.detail}) — bootstrap admins only"
        catalogue = [{"role": r, "label": roles.ROLE_LABELS[r]} for r in roles.ROLES]
    items = [{"email": e, "role": "platform_admin", "source": "bootstrap", "granted_by": None, "granted_at": None,
              "reason": "deployer (first PCC_PLATFORM_ADMINS entry)" if i == 0 else "PCC_PLATFORM_ADMINS bootstrap",
              "removable": False, "is_deployer": i == 0, "grant_id": None} for i, e in enumerate(boot)]
    admins = [x for x in grants if x.get("role") == "platform_admin"]
    for x in grants:
        last_admin = x.get("role") == "platform_admin" and not boot and len(admins) <= 1
        items.append({"email": x.get("email"), "role": x.get("role"), "source": "granted",
                      "granted_by": x.get("granted_by"), "granted_at": x.get("granted_at"), "reason": x.get("reason"),
                      "removable": not last_admin, "is_deployer": False, "grant_id": x.get("grant_id")})
    return _live({"items": items, "total": len(items), "roles": catalogue,
                  "grantable": list(roles.GRANTABLE)}, reason)


@router.post("/roles")
def grant_role(body: RoleBody, request: Request, user: User = Depends(get_user)) -> dict:
    return roles.grant_role(user, body.email, body.role, body.reason, request=request)


@router.delete("/roles")
def revoke_role(request: Request, body: RoleBody = Body(...), user: User = Depends(get_user)) -> dict:
    return roles.revoke_role(user, body.email, body.role, body.reason, request=request)


@router.get("/users")
def user_picker(q: str = "", _: User = Depends(admin_only)) -> dict:
    try:
        data, reason = users.search(q)
    except Exception as exc:  # noqa: BLE001 — the picker never 500s
        data, reason = {"items": [], "total": 0, "q": q}, f"user search unavailable ({type(exc).__name__})"
    return _live(data, reason)


# ---------------------------------------------------------------------------------------------- policy

class PolicyBody(_Strict):
    value: Any = None
    version: Optional[int] = None
    reason: str = ""


@router.get("/policy")
def list_policy(_: User = Depends(admin_only)) -> dict:
    rows, res = cfg.app_rows(f"SELECT {cfg.POLICY_COLS} FROM policy ORDER BY key")
    return _env(rows, res, {"validated_keys": sorted(cfg.POLICY_VALIDATORS)})


@router.put("/policy/{key}")
def put_policy(key: str, body: PolicyBody, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.update_policy(user, key, body.value, body.version, body.reason, request)


class ApprovalBody(_Strict):
    approvals_required: Any = None
    allow_break_glass: Any = None
    allow_self: Any = None
    version: Optional[int] = None
    reason: str = ""


@router.get("/approval-policy")
def list_approval_policy(_: User = Depends(signed_in)) -> dict:
    rows, res = cfg.app_rows(f"SELECT {cfg.AP_COLS} FROM approval_policy ORDER BY CASE risk WHEN 'critical' THEN 0 "
                             "WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END")
    return _env(rows, res, {"floors": {"critical": "≥ 1 approver, no self-approval, no break-glass",
                                       "high": "≥ 1 approver, no self-approval"}})


@router.put("/approval-policy/{risk}")
def put_approval_policy(risk: str, body: ApprovalBody, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.update_approval_policy(user, risk, body.approvals_required, body.allow_break_glass, body.allow_self,
                                      body.version, body.reason, request)


# ---------------------------------------------------------------------------------------------- SoD rules

class SodCreate(_Strict):
    rule_id: Optional[str] = None
    name: str = ""
    capability_a: str = ""
    capability_b: str = ""
    severity: str = ""
    enabled: bool = True
    description: Optional[str] = None
    reason: str = ""


class SodUpdate(_Strict):
    name: Optional[str] = None
    capability_a: Optional[str] = None
    capability_b: Optional[str] = None
    severity: Optional[str] = None
    enabled: Optional[bool] = None
    description: Optional[str] = None
    version: Optional[int] = None
    reason: str = ""


@router.get("/sod-rules")
def list_sod_rules(_: User = Depends(signed_in)) -> dict:
    rows, res = cfg.app_rows(f"SELECT {cfg.SOD_COLS} FROM sod_rule ORDER BY rule_id")
    return _env(rows, res, {"capabilities": list(CAPABILITIES)})


@router.post("/sod-rules")
def create_sod_rule(body: SodCreate, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.create_sod_rule(user, body.model_dump(), request)


@router.put("/sod-rules/{rule_id}")
def update_sod_rule(rule_id: str, body: SodUpdate, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.update_sod_rule(user, rule_id, body.model_dump(exclude_unset=True), request)


# ---------------------------------------------------------------------------------------------- monitored workspaces

class WorkspaceBody(_Strict):
    workspace_id: Any = None
    note: Optional[str] = None
    reason: Optional[str] = None


class ReasonBody(_Strict):
    reason: Optional[str] = None


@router.get("/monitored-workspaces")
def list_monitored(_: User = Depends(signed_in)) -> dict:
    rows, res = cfg.app_rows(f"SELECT {cfg.MW_COLS} FROM monitored_workspace ORDER BY enabled DESC, added_at")
    own = get_settings().workspace_id
    for r in rows:
        r["is_collector_workspace"] = r["workspace_id"] == own
    return _env(rows, res)


@router.post("/monitored-workspaces")
def add_monitored(body: WorkspaceBody, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.add_monitored_workspace(user, body.workspace_id, body.note, body.reason, request)


@router.delete("/monitored-workspaces/{workspace_id}")
def remove_monitored(workspace_id: str, request: Request, body: Optional[ReasonBody] = Body(None),
                     reason: Optional[str] = Query(None), user: User = Depends(get_user)) -> dict:
    return cfg.remove_monitored_workspace(user, workspace_id, (body.reason if body else None) or reason, request)


@router.get("/workspaces/available")
def available_workspaces(q: str = "", _: User = Depends(admin_only)) -> dict:
    """Monitored workspaces + this workspace only — the account list is counts-only by policy (an admin types an id)."""
    s = get_settings()
    rows, res = cfg.app_rows(f"SELECT {cfg.MW_COLS} FROM monitored_workspace ORDER BY added_at")
    items: dict[str, dict] = {}
    if s.workspace_id:
        items[s.workspace_id] = {"workspace_id": s.workspace_id, "workspace_name": (s.host.split("//", 1)[-1].split(".", 1)[0]
                                                                                    if s.host else None),
                                 "is_monitored": False, "is_collector_workspace": True}
    for r in rows:
        it = items.setdefault(r["workspace_id"], {"workspace_id": r["workspace_id"], "workspace_name": r.get("workspace_name"),
                                                  "is_collector_workspace": r["workspace_id"] == s.workspace_id})
        it["is_monitored"] = bool(r.get("enabled"))
        it["workspace_name"] = it.get("workspace_name") or r.get("workspace_name")
    qq = (q or "").strip().lower()
    out = [i for i in items.values() if not qq or qq in str(i["workspace_id"]) or qq in str(i.get("workspace_name") or "").lower()]
    est = reader.read_table("estate_summary", order_by="collected_at desc", limit=1)
    account = None
    if est.rows and est.source != "synthetic":
        account = {"workspaces_total": est.rows[0].get("workspaces_total"),
                   "workspaces_with_spend_30d": est.rows[0].get("workspaces_with_spend_30d"),
                   "note": "account-wide counts only — other workspaces' names are never shown"}
    return _env(out, res, {"account": account})


# ---------------------------------------------------------------------------------------------- watch list

class WatchBody(_Strict):
    kind: str = ""
    target_type: str = ""
    target: str = ""
    label: Optional[str] = None
    reason: Optional[str] = None


@router.get("/watchlist")
def list_watch(_: User = Depends(signed_in)) -> dict:
    rows, res = cfg.app_rows(
        "SELECT w.watch_id, w.kind, w.target_type, w.target, w.label, w.added_by, w.added_at, w.enabled, w.version, "
        "w.updated_at, s.polled_at, s.error FROM watch_item w LEFT JOIN fast_lane_state s ON s.watch_id = w.watch_id "
        "ORDER BY w.enabled DESC, w.kind, w.target")
    for r in rows:
        r["protected"] = r["kind"] == "admins_group"
    return _env(rows, res, {"kinds": list(cfg.WATCH_KINDS)})


@router.post("/watchlist")
def add_watch(body: WatchBody, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.add_watch(user, body.kind, body.target_type, body.target, body.label, body.reason, request)


@router.delete("/watchlist/{watch_id}")
def remove_watch(watch_id: str, request: Request, body: Optional[ReasonBody] = Body(None),
                 reason: Optional[str] = Query(None), user: User = Depends(get_user)) -> dict:
    return cfg.remove_watch(user, watch_id, (body.reason if body else None) or reason, request)


# ---------------------------------------------------------------------------------------------- notification channels

class ChannelBody(_Strict):
    kind: str = ""
    target: str = ""
    secret_ref: Optional[str] = None
    enabled: Optional[bool] = None
    reason: Optional[str] = None


class ChannelUpdate(_Strict):
    enabled: Any = None
    version: Optional[int] = None
    reason: Optional[str] = None


@router.get("/notification-channels")
def list_channels(_: User = Depends(admin_only)) -> dict:
    rows, res = cfg.app_rows(f"SELECT {cfg.NC_COLS} FROM notification_channel ORDER BY created_at")
    for r in rows:
        r["status"] = ("on" if r.get("enabled") else "off") if (r["kind"] == "in_app" or r.get("target")) \
            else "integration required"
    return _env(rows, res)


@router.post("/notification-channels")
def add_channel(body: ChannelBody, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.add_channel(user, body.kind, body.target, body.secret_ref, body.enabled, body.reason, request)


@router.put("/notification-channels/{channel_id}")
def update_channel(channel_id: str, body: ChannelUpdate, request: Request, user: User = Depends(get_user)) -> dict:
    return cfg.set_channel_enabled(user, channel_id, body.enabled, body.version, body.reason, request)


# ---------------------------------------------------------------------------------------------- jobs

class RunBody(_Strict):
    idempotency_token: Optional[str] = None
    reason: Optional[str] = None


@router.get("/jobs")
def list_jobs(_: User = Depends(signed_in)) -> dict:
    try:
        data, reason = jobs.status()
    except Exception as exc:  # noqa: BLE001
        data, reason = {"items": [], "total": 0}, f"job status unavailable ({type(exc).__name__})"
    return _live(data, reason)


@router.post("/jobs/{key}/run")
def run_job(key: str, request: Request, body: Optional[RunBody] = Body(None), user: User = Depends(get_user)) -> dict:
    b = body or RunBody()
    return jobs.run_now(key, user, b.idempotency_token, b.reason, request)
