"""After a remediation finishes: poll the target through the fast lane NOW and move the linked alert.

* live + executed → poll the target's watch item (created if missing) → the change is visible → alert ``remediated``
  with evidence (state after, request id, verified_at); not visible → stays ``remediating`` with a ``verification
  pending`` event (the next poller cycle re-checks nothing automatically — the evidence says what was seen).
* dry-run executed → alert back to ``acknowledged`` ("Dry-run — no change made").
* failed / rejected / cancelled / expired → alert back to ``acknowledged`` with the reason.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any

from psycopg.types.json import Jsonb

from backend.core import lakebase
from backend.core.jsonutil import clean, iso_ts
from backend.alerts import store
from backend.remediation import catalogue as cat

log = logging.getLogger("pcc.alerts.verify")
ACTOR = "system:alerts-verify"


def watch_for(action_type: str, params: dict, ledger: Any = None) -> tuple[str, str, str] | None:
    """(kind, target_type, target) of the watch item that observes this action's target."""
    kind = cat.spec(action_type).target_kind
    if kind in ("uc", "uc_owner"):
        return "uc_permissions", params["securable_type"].lower(), params["securable_full_name"]
    if kind == "ws_acl":
        return "ws_acl", params["object_type"], str(params["object_id"])
    if kind == "identity":
        return "sp_entitlements", "service_principal", "*"
    if kind == "group":
        g = ledger.group(params["group"]) if ledger is not None else None
        return "group_members", "group", str(g["scim_id"]) if g else params["group"]
    return None


def _ensure_item(kind: str, ttype: str, target: str) -> dict:
    with lakebase.transaction() as conn:
        lakebase.fetch_all(conn, "INSERT INTO watch_item (kind, target_type, target, label, added_by) VALUES (%s, %s, %s, %s, %s) "
                                 "ON CONFLICT (kind, target_type, target) DO NOTHING RETURNING watch_id",
                           (kind, ttype, target, f"Remediation target {target}", ACTOR))
        rows = lakebase.fetch_all(conn, "SELECT watch_id, kind, target_type, target, label, enabled FROM watch_item "
                                        "WHERE kind = %s AND target_type = %s AND target = %s", (kind, ttype, target))
    return rows[0]


def observed(action_type: str, params: dict, state: dict, scim_id: str | None = None) -> bool | None:
    """Is the requested end state visible in ``state``? None = cannot tell from this item."""
    p = params
    if action_type in ("uc_revoke", "uc_grant"):
        held = {x.upper() for x in (state.get("grants") or {}).get(p["principal"], [])}
        for k, v in (state.get("grants") or {}).items():
            if k.lower() == p["principal"].lower():
                held |= {x.upper() for x in v}
        want = {x.upper() for x in p["privileges"]}
        return not (held & want) if action_type == "uc_revoke" else want <= held
    if action_type in ("ws_acl_remove", "ws_acl_add"):
        levels = set()
        for k, v in (state.get("acl") or {}).items():
            if k.lower() == p["principal"].lower():
                levels |= set(v)
        return (p["permission_level"] not in levels) if action_type == "ws_acl_remove" else (p["permission_level"] in levels)
    if action_type in ("entitlement_remove", "entitlement_add", "identity_suspend", "identity_reactivate"):
        _kind, app_id = cat.principal_key_parts(p["principal_key"])
        sp = next((v for k, v in (state.get("service_principals") or {}).items() if k.lower() == app_id.lower()), None)
        if sp is None:
            return None
        if action_type == "entitlement_remove":
            return p["entitlement"] not in (sp.get("entitlements") or [])
        if action_type == "entitlement_add":
            return p["entitlement"] in (sp.get("entitlements") or [])
        return (not sp.get("active")) if action_type == "identity_suspend" else bool(sp.get("active"))
    if action_type in ("group_member_remove", "group_member_add") and scim_id:
        if state.get("via") == "sp_list" and not str(p.get("principal_key", "")).startswith("SP:"):
            return None                       # the non-admin route only sees service-principal members
        present = scim_id in (state.get("members") or {})
        return (not present) if action_type == "group_member_remove" else present
    return None


def _linked_alerts(conn: Any, req: dict) -> list[dict]:
    ids = {req.get("origin_id")} if req.get("origin_type") == "alert" and req.get("origin_id") else set()
    rows = lakebase.fetch_all(conn, "SELECT alert_id, status, evidence FROM alert WHERE request_id = %s OR alert_id = ANY(%s) "
                                    "FOR UPDATE", (req["request_id"], list(ids)))
    return rows


def _set_alert(conn: Any, alert: dict, status: str, event: dict, evidence_key: str | None = None,
               evidence: dict | None = None) -> None:
    ev = dict(alert.get("evidence") or {})
    if evidence_key:
        ev[evidence_key] = evidence
    conn.execute("UPDATE alert SET status = %s, evidence = %s, version = version + 1, updated_at = now() WHERE alert_id = %s",
                 (status, Jsonb(clean(ev)), alert["alert_id"]))
    store.add_event(conn, alert["alert_id"], ACTOR, "status", {"to": status, **event})


def after_execution(req: dict) -> dict:
    """Called by the remediation service after every finished request. → what happened to the linked alert(s)."""
    status, mode = req.get("status"), req.get("mode")
    out: dict = {"request_id": req["request_id"], "alerts": []}
    verification: dict | None = None
    if status == "executed" and mode == "live":
        verification = verify_target(req)
    with lakebase.transaction() as conn:
        for a in _linked_alerts(conn, req):
            if a["status"] in ("remediated", "dismissed", "false_positive"):
                continue
            if status == "executed" and mode == "live":
                ok = (verification or {}).get("verified")
                if ok:
                    _set_alert(conn, a, "remediated", {"request_id": req["request_id"], "verified": True},
                               "remediation", verification)
                elif ok is None:
                    _set_alert(conn, a, "remediated", {"request_id": req["request_id"], "verified": None,
                                                       "note": "executed; the end state cannot be observed by the fast lane"},
                               "remediation", verification)
                else:
                    store.add_event(conn, a["alert_id"], ACTOR, "status",
                                    {"to": a["status"], "request_id": req["request_id"], "verified": False,
                                     "note": "executed but the fast lane still sees the privilege", "seen": verification})
                    continue
            elif status == "executed":
                _set_alert(conn, a, "acknowledged", {"request_id": req["request_id"],
                                                     "note": "Dry-run — no change made (copy the CLI from the request to apply it)"})
            elif status in ("failed", "rejected", "cancelled", "expired"):
                _set_alert(conn, a, "acknowledged", {"request_id": req["request_id"], "note": f"remediation request {status}"})
            else:
                continue
            out["alerts"].append(a["alert_id"])
    out["verification"] = verification
    return out


def verify_target(req: dict) -> dict:
    """Poll the request's target now. → ``{verified, watch_id, polled_at, state_excerpt, error}``."""
    from backend.alerts.poller import POLLER
    from backend.remediation import context

    params = req.get("params") or {}
    led = context.scope_context().ledger
    w = watch_for(req["action_type"], params, led)
    if w is None:
        return {"verified": None, "note": f"{req['action_type']} has no fast-lane observer"}
    item = _ensure_item(*w)
    res = POLLER.poll_item(item)
    if res.get("mode") == "audit_only":
        return {"verified": None, "watch_id": item["watch_id"], "mode": "audit_only", "request_id": req["request_id"],
                "note": f"the fast lane cannot read this target as the app identity ({res.get('reason')})"}
    if not res.get("ok"):
        return {"verified": False, "watch_id": item["watch_id"], "error": res.get("error")}
    scim = None
    if cat.spec(req["action_type"]).target_kind == "group":
        sp = led.sp(cat.principal_key_parts(params["principal_key"])[1])
        scim = (sp or {}).get("scim_id")
    ok = observed(req["action_type"], params, res["state"], scim)
    excerpt: Any = res["state"]
    if "service_principals" in excerpt:
        app_id = cat.principal_key_parts(params.get("principal_key", ""))[1].lower()
        excerpt = {k: v for k, v in excerpt["service_principals"].items() if k.lower() == app_id}
    return {"verified": ok, "watch_id": item["watch_id"], "polled_at": iso_ts(dt.datetime.now(dt.timezone.utc)),
            "fingerprint": res.get("fingerprint"), "state_after": excerpt, "request_id": req["request_id"],
            "by": "fast lane (platform API read after execution)"}
