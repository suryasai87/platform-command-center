"""Admin-editable configuration in the app store (``pcc``): policy, approval policy, SoD rules, monitored workspaces,
the fast-lane watch list and notification channels.

Every write: validate (400) → ``writes.guard_write`` (503 kiosk / store, then 403 role) → ONE transaction with
``SELECT … FOR UPDATE`` (404 unknown · 409 stale version / duplicate / protected) → ``audit.record`` in the same
transaction → the written row. Nothing is hard-deleted: removals disable the row (evidence stays).
"""
from __future__ import annotations

import re
from typing import Any, Callable

from psycopg.types.json import Jsonb

from backend.core import audit, lakebase, reader, writes
from backend.core.config import get_settings
from backend.core.errors import BadRequest, Conflict, NotFound
from backend.core.identity import is_email
from backend.core.jsonutil import clean
from backend.security.common import SEVERITIES
from backend.security.sod import CAPABILITIES

MIN_REASON = 3
RISKS = ("critical", "high", "medium", "low")
WATCH_KINDS = {"uc_permissions": None, "ws_acl": None, "group_members": ("group",),
               "sp_entitlements": ("service_principal",), "admins_group": ("group",)}
TARGET_TYPE_RE = re.compile(r"^[a-z][a-z0-9_/-]{1,40}$")
SECRET_REF_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}/[A-Za-z0-9_.-]{1,128}$")
RULE_ID_RE = re.compile(r"^SOD-[A-Z0-9][A-Z0-9-]{0,30}$")
CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")


# ---------------------------------------------------------------------------------------------- validation helpers

def reason_of(value: str | None, required: bool = True) -> str | None:
    why = " ".join((value or "").split())
    if required and len(why) < MIN_REASON:
        raise BadRequest("a reason is required for every configuration change", code="reason_required")
    if len(why) > 1000:
        raise BadRequest("reason is limited to 1 000 characters", code="reason_too_long")
    return why or None


def _text(value: Any, name: str, *, max_len: int = 500, required: bool = True) -> str | None:
    v = " ".join(str(value or "").split())
    if required and not v:
        raise BadRequest(f"{name} is required", code="invalid_value")
    if len(v) > max_len:
        raise BadRequest(f"{name} is limited to {max_len} characters", code="invalid_value")
    if CONTROL_CHARS.search(str(value or "")):
        raise BadRequest(f"{name} contains control characters", code="invalid_value")
    return v or None


def _int(value: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or int(value) != value:
        raise BadRequest(f"{name} must be an integer", code="invalid_value")
    v = int(value)
    if not lo <= v <= hi:
        raise BadRequest(f"{name} must be between {lo} and {hi}", code="invalid_value")
    return v


def _str_list(value: Any, name: str, *, upper: bool = False, max_items: int = 200) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise BadRequest(f"{name} must be a list of non-empty strings", code="invalid_value")
    if len(value) > max_items:
        raise BadRequest(f"{name} is limited to {max_items} items", code="invalid_value")
    return [x.strip().upper() if upper else x.strip() for x in value]


def _validate_alert_rules(v: Any) -> Any:
    if not isinstance(v, dict) or not isinstance(v.get("rules"), list) or not v["rules"]:
        raise BadRequest("alert_rules must be {rules: [{rule_id, title, severity, when}], first_match_wins}",
                         code="invalid_value")
    ids = set()
    for r in v["rules"]:
        if not isinstance(r, dict) or not r.get("rule_id") or r.get("severity") not in SEVERITIES \
                or not isinstance(r.get("when"), dict):
            raise BadRequest("every alert rule needs rule_id, a severity (critical|high|medium|low) and a when object",
                             code="invalid_value")
        if r["rule_id"] in ids:
            raise BadRequest(f"duplicate alert rule id {r['rule_id']}", code="invalid_value")
        ids.add(r["rule_id"])
    return v


def _validate_sensitive(v: Any) -> Any:
    if not isinstance(v, dict):
        raise BadRequest("sensitive_privileges must be an object {privileges: [...], scoped?, workspace_permission_levels?}",
                         code="invalid_value")
    v = dict(v)
    v["privileges"] = _str_list(v.get("privileges"), "privileges", upper=True)
    if not v["privileges"]:
        raise BadRequest("sensitive_privileges.privileges cannot be empty", code="invalid_value")
    if "workspace_permission_levels" in v:
        v["workspace_permission_levels"] = _str_list(v["workspace_permission_levels"], "workspace_permission_levels",
                                                     upper=True)
    if "scoped" in v and not isinstance(v["scoped"], list):
        raise BadRequest("scoped must be a list", code="invalid_value")
    return v


def _validate_broad(v: Any) -> Any:
    if not isinstance(v, dict):
        raise BadRequest("broad_grantees must be {names: [...], group_member_threshold: n}", code="invalid_value")
    names = _str_list(v.get("names"), "names")
    if not {"account users", "users"} <= {n.lower() for n in names}:
        raise BadRequest("broad_grantees.names must keep 'account users' and 'users'", code="policy_floor")
    return {**v, "names": names, "group_member_threshold": _int(v.get("group_member_threshold"),
                                                                "group_member_threshold", 2, 1_000_000)}


def _validate_cost_thresholds(v: Any) -> Any:
    if not isinstance(v, dict):
        raise BadRequest("cost_alert_thresholds must be an object", code="invalid_value")
    if "anomaly_min_severity" in v and v["anomaly_min_severity"] not in SEVERITIES:
        raise BadRequest("anomaly_min_severity must be a severity", code="invalid_value")
    if "budget_thresholds_pct" in v:
        pcts = v["budget_thresholds_pct"]
        if not isinstance(pcts, list) or not all(isinstance(p, (int, float)) and 0 < p <= 1000 for p in pcts):
            raise BadRequest("budget_thresholds_pct must be a list of percentages", code="invalid_value")
    return v


POLICY_VALIDATORS: dict[str, Callable[[Any], Any]] = {
    "sensitive_privileges": _validate_sensitive,
    "broad_grantees": _validate_broad,
    "dormant_days": lambda v: _int(v, "dormant_days", 1, 365),
    "max_workspace_admins": lambda v: _int(v, "max_workspace_admins", 1, 10_000),
    "alert_rules": _validate_alert_rules,
    "cost_alert_thresholds": _validate_cost_thresholds,
    "fast_lane_interval_s": lambda v: _int(v, "fast_lane_interval_s", 30, 3600),
}


def validate_policy(key: str, value: Any) -> Any:
    fn = POLICY_VALIDATORS.get(key)
    if fn is None:
        try:
            import json

            if len(json.dumps(value)) > 100_000:
                raise BadRequest("policy value too large", code="invalid_value")
        except (TypeError, ValueError) as exc:
            raise BadRequest(f"policy value must be JSON: {exc}", code="invalid_value") from exc
        return value
    return fn(value)


# ---------------------------------------------------------------------------------------------- reads

def app_rows(sql: str, params: Any = None) -> tuple[list[dict], reader.ReadResult]:
    """An app-store read as (rows, ReadResult) — source ``lakebase``, or an empty labelled result when the store is
    unavailable (the GET still answers 200)."""
    try:
        rows = clean(lakebase.app_query(sql, params))
        return rows, reader.ReadResult(rows, "lakebase", None, None, None, "lakebase")
    except Exception as exc:  # noqa: BLE001
        why = str(getattr(exc, "detail", exc))[:200]
        return [], reader.ReadResult([], "synthetic", None, f"app store unavailable: {why}", None, "lakebase")


def _one(conn: Any, sql: str, params: Any) -> dict | None:
    rows = lakebase.fetch_all(conn, sql, params)
    return clean(rows[0]) if rows else None


def _guarded(user: Any, roles: tuple[str, ...], fn: Callable[[Any], dict]) -> dict:
    writes.guard_write(user, roles=roles)
    with writes.transaction() as conn:
        out = fn(conn)
    reader.invalidate("sec.")
    from backend.security.common import invalidate_config

    invalidate_config()                       # policy / SoD rules caches: the edit is visible on the next request
    return out


def _check_version(row: dict, version: int | None) -> None:
    if version is not None and int(row.get("version") or 0) != int(version):
        raise Conflict("changed since you loaded it — reload and retry", code="stale", extra={"version": row.get("version")})


# ---------------------------------------------------------------------------------------------- policy

POLICY_COLS = "key, value, updated_by, updated_at, version"


def update_policy(user: Any, key: str, value: Any, version: int | None, reason: str | None, request: Any) -> dict:
    if not re.match(r"^[a-z][a-z0-9_]{1,63}$", key or ""):
        raise BadRequest("invalid policy key", code="invalid_key")
    why = reason_of(reason)
    new_value = validate_policy(key, value)

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {POLICY_COLS} FROM policy WHERE key = %s FOR UPDATE", (key,))
        if cur is None:
            raise NotFound(f"unknown policy key {key!r}", code="not_found")
        _check_version(cur, version)
        row = _one(conn, f"UPDATE policy SET value = %s, updated_by = %s, updated_at = now(), version = version + 1 "
                         f"WHERE key = %s RETURNING {POLICY_COLS}", (Jsonb(new_value), user.email, key))
        audit.record(user.email, "policy.update", "policy", key, {"from": cur["value"], "to": new_value, "reason": why},
                     request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


# ---------------------------------------------------------------------------------------------- approval policy

AP_COLS = "risk, approvals_required, allow_break_glass, allow_self, updated_by, updated_at, version"


def update_approval_policy(user: Any, risk: str, approvals_required: Any, allow_break_glass: Any, allow_self: Any,
                           version: int | None, reason: str | None, request: Any) -> dict:
    r = (risk or "").strip().lower()
    if r not in RISKS:
        raise BadRequest(f"risk must be one of {', '.join(RISKS)}", code="invalid_risk")
    why = reason_of(reason)
    n = _int(approvals_required, "approvals_required", 0, 5)
    if not isinstance(allow_break_glass, bool) or not isinstance(allow_self, bool):
        raise BadRequest("allow_break_glass and allow_self must be booleans", code="invalid_value")
    # floors (security first): critical / high always need an independent approver
    if r in ("critical", "high") and (n < 1 or allow_self):
        raise BadRequest(f"{r} requests always need at least one approver other than the requester",
                         code="policy_floor")
    if r == "critical" and allow_break_glass:
        raise BadRequest("critical requests cannot be break-glass self-approved", code="policy_floor")
    if allow_self and allow_break_glass:
        raise BadRequest("allow_self already permits self-approval; break-glass would be redundant", code="invalid_value")

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {AP_COLS} FROM approval_policy WHERE risk = %s FOR UPDATE", (r,))
        if cur is None:
            raise NotFound(f"no approval policy for {r}", code="not_found")
        _check_version(cur, version)
        row = _one(conn, f"UPDATE approval_policy SET approvals_required = %s, allow_break_glass = %s, allow_self = %s, "
                         f"updated_by = %s, updated_at = now(), version = version + 1 WHERE risk = %s RETURNING {AP_COLS}",
                   (n, allow_break_glass, allow_self, user.email, r))
        audit.record(user.email, "approval_policy.update", "approval_policy", r,
                     {"from": {k: cur[k] for k in ("approvals_required", "allow_break_glass", "allow_self")},
                      "to": {"approvals_required": n, "allow_break_glass": allow_break_glass, "allow_self": allow_self},
                      "reason": why}, request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


# ---------------------------------------------------------------------------------------------- SoD rules

SOD_COLS = "rule_id, name, capability_a, capability_b, severity, enabled, description, updated_by, updated_at, version"


def _caps(a: Any, b: Any) -> tuple[str, str]:
    ca, cb = str(a or "").strip().upper(), str(b or "").strip().upper()
    bad = [c for c in (ca, cb) if c not in CAPABILITIES]
    if bad:
        raise BadRequest(f"unknown capability {bad} (one of {', '.join(CAPABILITIES)})", code="invalid_capability")
    if ca == cb:
        raise BadRequest("a SoD rule pairs two different capabilities", code="invalid_capability")
    return ca, cb


def _severity(v: Any) -> str:
    s = str(v or "").strip().lower()
    if s not in SEVERITIES:
        raise BadRequest(f"severity must be one of {', '.join(SEVERITIES)}", code="invalid_severity")
    return s


def _pair_conflict(conn: Any, a: str, b: str, exclude: str | None) -> None:
    hit = _one(conn, "SELECT rule_id FROM sod_rule WHERE enabled AND least(capability_a, capability_b) = least(%s, %s) "
                     "AND greatest(capability_a, capability_b) = greatest(%s, %s) AND rule_id IS DISTINCT FROM %s",
               (a, b, a, b, exclude))
    if hit:
        raise Conflict(f"an enabled rule already pairs {a} and {b} ({hit['rule_id']})", code="duplicate_pair",
                       extra={"rule_id": hit["rule_id"]})


def create_sod_rule(user: Any, body: dict, request: Any) -> dict:
    why = reason_of(body.get("reason"))
    name = _text(body.get("name"), "name", max_len=200)
    if len(name or "") < 3:
        raise BadRequest("name needs at least 3 characters", code="invalid_value")
    a, b = _caps(body.get("capability_a"), body.get("capability_b"))
    sev = _severity(body.get("severity"))
    enabled = body.get("enabled", True)
    if not isinstance(enabled, bool):
        raise BadRequest("enabled must be a boolean", code="invalid_value")
    desc = _text(body.get("description"), "description", max_len=1000, required=False)
    rid = (body.get("rule_id") or "").strip().upper() or None
    if rid and not RULE_ID_RE.match(rid):
        raise BadRequest("rule_id must look like SOD-007 (SOD- + letters, digits, dashes)", code="invalid_rule_id")

    def fn(conn: Any) -> dict:
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('pcc.sod_rule'))")
        nonlocal rid
        if rid is None:
            nums = [int(r["n"]) for r in lakebase.fetch_all(
                conn, "SELECT substring(rule_id from 5)::int AS n FROM sod_rule WHERE rule_id ~ '^SOD-[0-9]+$'")]
            rid = f"SOD-{(max(nums) + 1 if nums else 1):03d}"
        elif _one(conn, "SELECT rule_id FROM sod_rule WHERE rule_id = %s", (rid,)):
            raise Conflict(f"rule {rid} already exists", code="duplicate")
        if enabled:
            _pair_conflict(conn, a, b, None)
        row = _one(conn, f"INSERT INTO sod_rule (rule_id, name, capability_a, capability_b, severity, enabled, description, "
                         f"updated_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING {SOD_COLS}",
                   (rid, name, a, b, sev, enabled, desc, user.email))
        audit.record(user.email, "sod_rule.create", "sod_rule", rid, {"rule": row, "reason": why}, request=request,
                     conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


def update_sod_rule(user: Any, rule_id: str, body: dict, request: Any) -> dict:
    why = reason_of(body.get("reason"))
    rid = (rule_id or "").strip().upper()
    if not RULE_ID_RE.match(rid):
        raise BadRequest("invalid rule id", code="invalid_rule_id")
    changes: dict[str, Any] = {}
    if "name" in body and body["name"] is not None:
        changes["name"] = _text(body["name"], "name", max_len=200)
    if "severity" in body and body["severity"] is not None:
        changes["severity"] = _severity(body["severity"])
    if "enabled" in body and body["enabled"] is not None:
        if not isinstance(body["enabled"], bool):
            raise BadRequest("enabled must be a boolean", code="invalid_value")
        changes["enabled"] = body["enabled"]
    if "description" in body:
        changes["description"] = _text(body["description"], "description", max_len=1000, required=False)
    has_caps = any(body.get(k) is not None for k in ("capability_a", "capability_b"))
    version = body.get("version")
    if not changes and not has_caps:
        raise BadRequest("nothing to change", code="no_change")

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {SOD_COLS} FROM sod_rule WHERE rule_id = %s FOR UPDATE", (rid,))
        if cur is None:
            raise NotFound(f"unknown SoD rule {rid}", code="not_found")
        _check_version(cur, version)
        new = {**cur, **changes}
        if has_caps:
            new["capability_a"], new["capability_b"] = _caps(body.get("capability_a") or cur["capability_a"],
                                                             body.get("capability_b") or cur["capability_b"])
        if new["enabled"]:
            _pair_conflict(conn, new["capability_a"], new["capability_b"], rid)
        row = _one(conn, f"UPDATE sod_rule SET name = %s, capability_a = %s, capability_b = %s, severity = %s, "
                         f"enabled = %s, description = %s, updated_by = %s, updated_at = now(), version = version + 1 "
                         f"WHERE rule_id = %s RETURNING {SOD_COLS}",
                   (new["name"], new["capability_a"], new["capability_b"], new["severity"], new["enabled"],
                    new["description"], user.email, rid))
        diff = {k: {"from": cur[k], "to": row[k]} for k in ("name", "capability_a", "capability_b", "severity",  # type: ignore[index]
                                                           "enabled", "description") if cur[k] != row[k]}  # type: ignore[index]
        audit.record(user.email, "sod_rule.update", "sod_rule", rid, {"changes": diff, "reason": why}, request=request,
                     conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


# ---------------------------------------------------------------------------------------------- monitored workspaces

MW_COLS = "workspace_id, workspace_name, added_by, added_at, enabled, note, version, updated_at"


def _workspace_id(v: Any) -> str:
    wid = str(v or "").strip()
    if not re.match(r"^[0-9]{1,20}$", wid):
        raise BadRequest("workspace_id must be the numeric workspace id", code="invalid_workspace_id")
    return wid


def add_monitored_workspace(user: Any, workspace_id: Any, note: Any, reason: Any, request: Any) -> dict:
    wid = _workspace_id(workspace_id)
    why = reason_of(reason, required=False)
    n = _text(note, "note", max_len=500, required=False)
    s = get_settings()
    own = wid == (s.workspace_id or "")
    name = (s.host.split("//", 1)[-1].split(".", 1)[0] or None) if own and s.host else None

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {MW_COLS} FROM monitored_workspace WHERE workspace_id = %s FOR UPDATE", (wid,))
        if cur and cur["enabled"]:
            raise Conflict(f"workspace {wid} is already monitored", code="already_monitored")
        if cur:
            row = _one(conn, f"UPDATE monitored_workspace SET enabled = true, note = coalesce(%s, note), version = version + 1, "
                             f"updated_at = now() WHERE workspace_id = %s RETURNING {MW_COLS}", (n, wid))
        else:
            row = _one(conn, f"INSERT INTO monitored_workspace (workspace_id, workspace_name, added_by, enabled, note) "
                             f"VALUES (%s, %s, %s, true, %s) RETURNING {MW_COLS}", (wid, name, user.email, n))
        audit.record(user.email, "monitored_workspace.add", "workspace", wid, {"note": n, "reason": why,
                                                                               "re_enabled": bool(cur)},
                     request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


def remove_monitored_workspace(user: Any, workspace_id: str, reason: Any, request: Any) -> dict:
    wid = _workspace_id(workspace_id)
    why = reason_of(reason)

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {MW_COLS} FROM monitored_workspace WHERE workspace_id = %s FOR UPDATE", (wid,))
        if cur is None or not cur["enabled"]:
            raise NotFound(f"workspace {wid} is not monitored", code="not_found")
        if wid == (get_settings().workspace_id or ""):
            raise Conflict("the collector's own workspace is always monitored", code="collector_workspace")
        row = _one(conn, f"UPDATE monitored_workspace SET enabled = false, version = version + 1, updated_at = now() "
                         f"WHERE workspace_id = %s RETURNING {MW_COLS}", (wid,))
        audit.record(user.email, "monitored_workspace.remove", "workspace", wid, {"reason": why}, request=request,
                     conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


# ---------------------------------------------------------------------------------------------- watch list

WATCH_COLS = "watch_id, kind, target_type, target, label, added_by, added_at, enabled, version, updated_at"


def add_watch(user: Any, kind: Any, target_type: Any, target: Any, label: Any, reason: Any, request: Any) -> dict:
    k = str(kind or "").strip()
    if k not in WATCH_KINDS:
        raise BadRequest(f"kind must be one of {', '.join(WATCH_KINDS)}", code="invalid_kind")
    tt = str(target_type or "").strip().lower()
    allowed = WATCH_KINDS[k]
    if not TARGET_TYPE_RE.match(tt) or (allowed is not None and tt not in allowed):
        raise BadRequest(f"invalid target_type {tt!r} for {k}" + (f" (use {', '.join(allowed)})" if allowed else ""),
                         code="invalid_target_type")
    tgt = _text(target, "target", max_len=500)
    lab = _text(label, "label", max_len=200, required=False)
    why = reason_of(reason, required=False)

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {WATCH_COLS} FROM watch_item WHERE kind = %s AND target_type = %s AND target = %s "
                         "FOR UPDATE", (k, tt, tgt))
        if cur and cur["enabled"]:
            raise Conflict("this target is already on the watch list", code="duplicate", extra={"watch_id": cur["watch_id"]})
        if cur:
            row = _one(conn, f"UPDATE watch_item SET enabled = true, label = coalesce(%s, label), version = version + 1, "
                             f"updated_at = now() WHERE watch_id = %s RETURNING {WATCH_COLS}", (lab, cur["watch_id"]))
        else:
            row = _one(conn, f"INSERT INTO watch_item (kind, target_type, target, label, added_by) VALUES (%s, %s, %s, %s, %s) "
                             f"RETURNING {WATCH_COLS}", (k, tt, tgt, lab, user.email))
        audit.record(user.email, "watch_item.add", "watch_item", row["watch_id"],  # type: ignore[index]
                     {"kind": k, "target_type": tt, "target": tgt, "label": lab, "reason": why}, request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("security_admin",), fn)


def remove_watch(user: Any, watch_id: str, reason: Any, request: Any) -> dict:
    wid = str(watch_id or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", wid):
        raise BadRequest("invalid watch id", code="invalid_id")
    why = reason_of(reason)

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {WATCH_COLS} FROM watch_item WHERE watch_id = %s FOR UPDATE", (wid,))
        if cur is None or not cur["enabled"]:
            raise NotFound(f"watch item {wid} not found", code="not_found")
        if cur["kind"] == "admins_group":
            raise Conflict("the workspace admins group watch is protected (privilege-escalation alerts depend on it)",
                           code="protected_watch")
        row = _one(conn, f"UPDATE watch_item SET enabled = false, version = version + 1, updated_at = now() "
                         f"WHERE watch_id = %s RETURNING {WATCH_COLS}", (wid,))
        audit.record(user.email, "watch_item.remove", "watch_item", wid,
                     {"kind": cur["kind"], "target": cur["target"], "reason": why}, request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("security_admin",), fn)


# ---------------------------------------------------------------------------------------------- notification channels

NC_COLS = "channel_id, kind, target, enabled, secret_ref, created_by, created_at, version, updated_at"


def add_channel(user: Any, kind: Any, target: Any, secret_ref: Any, enabled: Any, reason: Any, request: Any) -> dict:
    k = str(kind or "").strip()
    if k not in ("email", "slack_webhook"):
        raise BadRequest("kind must be email or slack_webhook (in_app is built in)", code="invalid_kind")
    tgt = _text(target, "target", max_len=500)
    ref = (str(secret_ref).strip() if secret_ref else None) or None
    if "hooks.slack.com" in (tgt or "").lower() or re.search(r"https?://", tgt or ""):
        raise BadRequest("never put a webhook URL in target — store it as a secret and pass secret_ref (scope/key)",
                         code="secret_in_target")
    if k == "email":
        emails = [e.strip() for e in (tgt or "").split(",") if e.strip()]
        if not emails or not all(is_email(e.lower()) for e in emails) or len(emails) > 20:
            raise BadRequest("target must be 1–20 comma-separated e-mail addresses", code="invalid_target")
        tgt = ",".join(e.lower() for e in emails)
    if k == "slack_webhook" and not ref:
        raise BadRequest("a Slack webhook needs secret_ref (scope/key of the secret holding the webhook URL)",
                         code="secret_ref_required")
    if ref and not SECRET_REF_RE.match(ref):
        raise BadRequest("secret_ref must look like scope/key", code="invalid_secret_ref")
    en = bool(enabled) if isinstance(enabled, bool) else False
    why = reason_of(reason, required=False)

    def fn(conn: Any) -> dict:
        dup = _one(conn, "SELECT channel_id FROM notification_channel WHERE kind = %s AND target = %s", (k, tgt))
        if dup:
            raise Conflict("this channel already exists", code="duplicate", extra={"channel_id": dup["channel_id"]})
        row = _one(conn, f"INSERT INTO notification_channel (kind, target, enabled, secret_ref, created_by) "
                         f"VALUES (%s, %s, %s, %s, %s) RETURNING {NC_COLS}", (k, tgt, en, ref, user.email))
        audit.record(user.email, "notification_channel.add", "notification_channel", row["channel_id"],  # type: ignore[index]
                     {"kind": k, "target": tgt, "secret_ref": ref, "enabled": en, "reason": why}, request=request,
                     conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)


def set_channel_enabled(user: Any, channel_id: str, enabled: Any, version: int | None, reason: Any, request: Any) -> dict:
    cid = str(channel_id or "").strip()
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", cid):
        raise BadRequest("invalid channel id", code="invalid_id")
    if not isinstance(enabled, bool):
        raise BadRequest("enabled must be a boolean", code="invalid_value")
    why = reason_of(reason, required=not enabled)

    def fn(conn: Any) -> dict:
        cur = _one(conn, f"SELECT {NC_COLS} FROM notification_channel WHERE channel_id = %s FOR UPDATE", (cid,))
        if cur is None:
            raise NotFound(f"channel {cid} not found", code="not_found")
        _check_version(cur, version)
        if cur["kind"] == "in_app" and not enabled:
            raise Conflict("in-app notifications are always on", code="in_app_always_on")
        if enabled and cur["kind"] == "slack_webhook" and not cur.get("secret_ref"):
            raise Conflict("configure secret_ref before enabling a Slack webhook", code="integration_required")
        if bool(cur["enabled"]) == enabled:
            raise Conflict(f"channel is already {'enabled' if enabled else 'disabled'}", code="no_change")
        row = _one(conn, f"UPDATE notification_channel SET enabled = %s, version = version + 1, updated_at = now() "
                         f"WHERE channel_id = %s RETURNING {NC_COLS}", (enabled, cid))
        audit.record(user.email, "notification_channel.update", "notification_channel", cid,
                     {"enabled": enabled, "reason": why}, request=request, conn=conn)
        return row  # type: ignore[return-value]

    return _guarded(user, ("platform_admin",), fn)
