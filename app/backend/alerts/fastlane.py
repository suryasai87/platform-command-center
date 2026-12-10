"""Fast lane — poll one watch item through the platform APIs, fingerprint it, diff it against
``pcc.fast_lane_state``.

| kind              | API (GET, as the app SP)                                         | state                              |
|-------------------|------------------------------------------------------------------|------------------------------------|
| ``admins_group``  | SCIM ``Groups?filter=displayName eq "admins"`` (members)          | {member id: display}               |
| ``group_members`` | SCIM ``Groups/{id}`` (or by display name)                         | {member id: display}               |
| ``sp_entitlements`` | SCIM ``ServicePrincipals`` (all pages, or one application id)  | {application id: {name, entitlements, active}} |
| ``uc_permissions``| ``/api/2.1/unity-catalog/permissions/{type}/{name}``              | {principal: [privileges]}          |
| ``ws_acl``        | ``/api/2.0/permissions/{object type}/{id}`` (direct entries only) | {principal: [levels]}              |

The first poll of an item stores a baseline (no alerts). A 403 / 404 is recorded as the item's ``error`` and the
cycle carries on — a fast-lane failure never stops the poller.

**Group membership without workspace-admin rights.** A non-admin service principal (the app SP, by least-privilege
design) is refused by the SCIM Groups API (``PermissionDenied``). Only that exact denial (``databricks.sdk.errors.
PermissionDenied`` / HTTP 403) triggers the fallback — any other error stays an error:

1. SCIM rejects every membership filter (``Users?filter=groups.value eq "<id>"`` and ``groups.display`` / ``groups``
   variants answer 400 *not supported*, verified live 2026-12-09 even as a workspace admin), so the only non-admin
   route is the **ServicePrincipals list** with the ``groups`` attribute (the same pages the all-SP entitlements item
   reads, fetched once per cycle). It shows SERVICE-PRINCIPAL members only. It is trusted only when every listed SP
   carries the ``groups`` attribute and at least one member is found — otherwise an empty or redacted answer could be
   mistaken for "nobody is a member".  → ``mode: fast_lane``, ``coverage: service_principals``.
2. No trustworthy route → ``mode: audit_only`` (NOT an error): membership changes of that group are detected from
   ``pcc_serving.privilege_events`` (GROUP_ADD / ADMIN_ADD — audit job ≤ 30 min + audit delivery lag) and from the
   collector snapshot (≤ 4 h). The denied Groups API is retried at most every ``PRIMARY_RETRY_S``.
A route change (Groups API ↔ SP list) re-baselines the item, so it never produces spurious diffs.
"""
from __future__ import annotations

import hashlib
import logging
import time
from typing import Any, Callable

from backend.core.jsonutil import canonical_json
from backend.remediation import catalogue as cat

log = logging.getLogger("pcc.alerts.fastlane")
SCIM = "/api/2.0/preview/scim/v2"
PAGE = 100
SP_ATTRIBUTES = "id,applicationId,displayName,entitlements,active,groups"     # shared by entitlements + membership
PRIMARY_RETRY_S = 1800
AUDIT_PATH = ("membership changes are detected from the audit log (pcc_serving.privilege_events GROUP_ADD / ADMIN_ADD: "
              "audit job ≤ 30 min + audit delivery lag) and the collector snapshot (≤ 4 h)")

Get = Callable[..., Any]


def fingerprint(state: Any) -> str:
    return hashlib.sha256(canonical_json(state).encode("utf-8")).hexdigest()


def _scim_members(group: dict) -> dict:
    return {str(m.get("value")): str(m.get("display") or m.get("value")) for m in group.get("members") or []}


class AuditOnly(Exception):
    """No trustworthy API route for this item as the app identity — it is covered by the audit path instead."""

    def __init__(self, reason: str, denial: str | None = None, attempted: bool = False) -> None:
        super().__init__(reason)
        self.reason = reason
        self.denial = denial
        self.attempted = attempted              # the Groups API was called (and denied) during this poll


def is_denied(exc: BaseException) -> bool:
    """The exact "you may not read this" signal: the SDK's PermissionDenied (HTTP 403)."""
    try:
        from databricks.sdk.errors import PermissionDenied
    except ImportError:  # pragma: no cover — the SDK is a pinned dependency
        PermissionDenied = ()  # type: ignore[assignment]
    if PermissionDenied and isinstance(exc, PermissionDenied):
        return True
    return getattr(exc, "status_code", None) == 403 or getattr(exc, "error_code", None) == "PERMISSION_DENIED"


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"


def _group(get: Get, target: str) -> dict:
    if target.isdigit():
        return get(f"{SCIM}/Groups/{target}") or {}
    res = get(f"{SCIM}/Groups", {"filter": f'displayName eq "{target}"', "attributes": "id,displayName,members"}) or {}
    items = res.get("Resources") or []
    if not items:
        raise LookupError(f"group {target!r} not found")
    g = items[0]
    if "members" not in g:
        g = get(f"{SCIM}/Groups/{g['id']}") or g
    return g


def all_service_principals(get: Get) -> list[dict]:
    sps, start = [], 1
    while True:
        res = get(f"{SCIM}/ServicePrincipals", {"attributes": SP_ATTRIBUTES, "startIndex": start, "count": PAGE}) or {}
        page = res.get("Resources") or []
        sps += page
        total = int(res.get("totalResults") or 0)
        start += len(page)
        if not page or start > total or len(sps) >= 20000:
            return sps


def sp_members(get: Get, group_id: str | None, group_name: str) -> dict:
    """Direct SERVICE-PRINCIPAL members of a group from the ServicePrincipals list (non-admin route). Raises AuditOnly
    when the answer cannot be trusted (redacted ``groups`` attribute or no member found)."""
    sps = all_service_principals(get)
    if not sps:
        raise AuditOnly("the ServicePrincipals list returned nothing to the app identity")
    if any("groups" not in sp for sp in sps):
        raise AuditOnly("the ServicePrincipals list does not expose the groups attribute to the app identity")
    members: dict[str, str] = {}
    gid, display = group_id, None
    for sp in sps:
        for g in sp.get("groups") or []:
            same = (group_id and str(g.get("value")) == str(group_id)) or \
                   (not group_id and str(g.get("display") or "").lower() == group_name.lower())
            if same and g.get("type") in (None, "direct"):
                members[str(sp.get("id"))] = str(sp.get("displayName") or sp.get("applicationId") or sp.get("id"))
                gid = gid or str(g.get("value") or "")
                display = display or g.get("display")
    if not members:
        raise AuditOnly("the ServicePrincipals list shows no service-principal member — an empty answer cannot be told "
                        "apart from a filtered one, so it is not trusted")
    return {"group_id": str(gid or ""), "group": display or group_name, "members": members, "via": "sp_list"}


def group_state(item: dict, get: Get, *, previous: dict | None = None, now: float | None = None) -> dict:
    """Membership of a group watch item: SCIM Groups API, or the non-admin fallback on PermissionDenied only."""
    target = str(item["target"])
    t = time.time() if now is None else now
    denied_at = (previous or {}).get("primary_denied_at")
    denied_ts = denied_at.timestamp() if hasattr(denied_at, "timestamp") else None
    prev_state = (previous or {}).get("state") or {}
    denial, attempted = None, False
    if denied_ts is None or t - denied_ts >= PRIMARY_RETRY_S:
        attempted = True
        try:
            g = _group(get, target)
            return {"group_id": str(g.get("id") or ""), "group": g.get("displayName") or target,
                    "members": _scim_members(g), "via": "groups_api", "_coverage": "full", "_denied": None}
        except Exception as exc:  # noqa: BLE001
            if not is_denied(exc):
                raise                                   # any other failure is a real error of this item
            denial = _describe(exc)
    else:
        denial = (previous or {}).get("primary_denial") or "PermissionDenied"
    group_id = target if target.isdigit() else (prev_state.get("group_id") or None)
    name = str(prev_state.get("group") or target)
    why = f"SCIM Groups API denied to the app identity ({denial})"
    try:
        st = sp_members(get, group_id, name)
    except AuditOnly as exc:
        raise AuditOnly(f"{why}; {exc.reason} — audit only: {AUDIT_PATH}", denial, attempted) from None
    except Exception as exc:  # noqa: BLE001 — the fallback failing is not trusted either
        raise AuditOnly(f"{why}; the ServicePrincipals fallback failed ({_describe(exc)}) — audit only: {AUDIT_PATH}",
                        denial, attempted) from None
    st["_coverage"] = "service_principals"
    st["_denied"] = denial
    st["_attempted"] = attempted
    st["_reason"] = (f"{why}; service-principal members are watched through the ServicePrincipals list — user and "
                     f"nested-group {AUDIT_PATH}")
    return st


def fetch(item: dict, get: Get, *, previous: dict | None = None, now: float | None = None) -> dict:
    """The normalised state of one watch item (raises on API failure; AuditOnly when only the audit path covers it)."""
    kind, ttype, target = item["kind"], item.get("target_type") or "", item["target"]
    if kind in ("admins_group", "group_members"):
        return group_state(item, get, previous=previous, now=now)
    if kind == "sp_entitlements":
        out: dict[str, dict] = {}
        if target not in ("*", ""):
            res = get(f"{SCIM}/ServicePrincipals", {"filter": f'applicationId eq "{target}"',
                                                     "attributes": SP_ATTRIBUTES}) or {}
            sps = res.get("Resources") or []
        else:
            sps = all_service_principals(get)
        for sp in sps:
            app_id = str(sp.get("applicationId") or sp.get("id"))
            out[app_id] = {"name": sp.get("displayName"), "scim_id": str(sp.get("id") or ""),
                           "entitlements": sorted({str(e.get("value")) for e in sp.get("entitlements") or [] if e.get("value")}),
                           "active": bool(sp.get("active", True))}
        return {"service_principals": out}
    if kind == "uc_permissions":
        stype = (ttype or "table").upper()
        seg = cat.UC_PERMISSION_SEGMENT.get(stype, stype.lower())
        res = get(f"/api/2.1/unity-catalog/permissions/{seg}/{target}") or {}
        grants: dict[str, list[str]] = {}
        for a in res.get("privilege_assignments") or []:
            p = str(a.get("principal") or "")
            if p:
                grants[p] = sorted(set(grants.get(p, [])) | {str(x) for x in a.get("privileges") or []})
        return {"securable_type": stype, "securable": target, "grants": grants}
    if kind == "ws_acl":
        seg = cat.WS_OBJECT_TYPES.get(ttype, ttype)
        res = get(f"/api/2.0/permissions/{seg}/{target}") or {}
        acl: dict[str, list[str]] = {}
        for e in res.get("access_control_list") or []:
            name = e.get("user_name") or e.get("group_name") or e.get("service_principal_name")
            if not name:
                continue
            levels = sorted({p.get("permission_level") for p in e.get("all_permissions") or []
                             if not p.get("inherited") and p.get("permission_level")})
            if levels:
                acl[name] = levels
        return {"object_type": seg, "object_id": target, "acl": acl}
    raise ValueError(f"unknown watch kind {kind!r}")


def diff(item: dict, before: dict | None, after: dict) -> list[dict]:
    """Changes between two states → ``[{change: added|removed, change_kind, principal, privilege, …}]``."""
    if before is None:
        return []
    kind = item["kind"]
    out: list[dict] = []
    if kind in ("admins_group", "group_members"):
        b, a = before.get("members") or {}, after.get("members") or {}
        ck_add, ck_rem = ("ADMIN_ADD", "ADMIN_REMOVE") if kind == "admins_group" else ("GROUP_ADD", "GROUP_REMOVE")
        for mid in sorted(set(a) - set(b)):
            out.append({"change": "added", "change_kind": ck_add, "principal": a[mid], "member_id": mid,
                        "group": after.get("group"), "privilege": "MEMBER"})
        for mid in sorted(set(b) - set(a)):
            out.append({"change": "removed", "change_kind": ck_rem, "principal": b[mid], "member_id": mid,
                        "group": after.get("group"), "privilege": "MEMBER"})
    elif kind == "sp_entitlements":
        b, a = before.get("service_principals") or {}, after.get("service_principals") or {}
        for app_id in sorted(set(a) | set(b)):
            eb = set((b.get(app_id) or {}).get("entitlements") or [])
            ea = set((a.get(app_id) or {}).get("entitlements") or [])
            name = (a.get(app_id) or b.get(app_id) or {}).get("name")
            for e in sorted(ea - eb):
                if app_id in b:          # a brand-new SP's default entitlements are not an escalation
                    out.append({"change": "added", "change_kind": "ENTITLEMENT_ADD", "principal": app_id,
                                "principal_name": name, "privilege": e, "entitlement": e})
            for e in sorted(eb - ea):
                out.append({"change": "removed", "change_kind": "ENTITLEMENT_REMOVE", "principal": app_id,
                            "principal_name": name, "privilege": e, "entitlement": e})
    elif kind == "uc_permissions":
        b, a = before.get("grants") or {}, after.get("grants") or {}
        for p in sorted(set(a) | set(b)):
            for priv in sorted(set(a.get(p) or []) - set(b.get(p) or [])):
                out.append({"change": "added", "change_kind": "GRANT", "principal": p, "privilege": priv,
                            "securable_type": after.get("securable_type"), "securable": after.get("securable")})
            for priv in sorted(set(b.get(p) or []) - set(a.get(p) or [])):
                out.append({"change": "removed", "change_kind": "REVOKE", "principal": p, "privilege": priv,
                            "securable_type": after.get("securable_type"), "securable": after.get("securable")})
    elif kind == "ws_acl":
        b, a = before.get("acl") or {}, after.get("acl") or {}
        for p in sorted(set(a) | set(b)):
            for lvl in sorted(set(a.get(p) or []) - set(b.get(p) or [])):
                out.append({"change": "added", "change_kind": "ACL_CHANGE", "principal": p, "privilege": lvl,
                            "object_type": after.get("object_type"), "object_id": after.get("object_id")})
            for lvl in sorted(set(b.get(p) or []) - set(a.get(p) or [])):
                out.append({"change": "removed", "change_kind": "ACL_REMOVE", "principal": p, "privilege": lvl,
                            "object_type": after.get("object_type"), "object_id": after.get("object_id")})
    return out


def poll(item: dict, previous: dict | None, get: Get, *, now: float | None = None) -> dict:
    """→ ``{ok, mode, coverage, reason, state, fingerprint, baseline, changed, diffs, error, denied, ms}`` (never raises).

    ``mode``: ``fast_lane`` (API state) or ``audit_only`` (no trustworthy route for this identity — not an error)."""
    t0 = time.perf_counter()
    ms = lambda: round((time.perf_counter() - t0) * 1000, 1)  # noqa: E731
    try:
        state = fetch(item, get, previous=previous, now=now)
    except AuditOnly as exc:
        return {"ok": True, "mode": "audit_only", "coverage": "none", "reason": exc.reason, "denied": exc.denial,
                "primary_attempted": exc.attempted,
                "state": None, "fingerprint": None, "baseline": False, "changed": False, "diffs": [], "error": None,
                "ms": ms()}
    except Exception as exc:  # noqa: BLE001 — recorded on the watch item
        msg = f"{type(exc).__name__}: {' '.join(str(exc).split())[:300]}"
        return {"ok": False, "mode": "fast_lane", "error": msg, "ms": ms(), "diffs": [], "changed": False}
    coverage, reason, denied = state.pop("_coverage", "full"), state.pop("_reason", None), state.pop("_denied", None)
    attempted = state.pop("_attempted", False)
    fp = fingerprint(state)
    prev_state = (previous or {}).get("state") if previous else None
    prev_fp = (previous or {}).get("fingerprint") if previous else None
    if prev_fp is not None and (prev_state or {}).get("via") != state.get("via"):
        prev_fp, prev_state = None, None                # route changed (Groups API ↔ SP list): re-baseline
    changed = prev_fp is not None and prev_fp != fp
    diffs = diff(item, prev_state, state) if changed else []
    prev_at = (previous or {}).get("polled_at") if previous else None
    return {"ok": True, "mode": "fast_lane", "coverage": coverage, "reason": reason, "denied": denied,
            "primary_attempted": attempted, "state": state,
            "fingerprint": fp, "baseline": prev_fp is None, "changed": changed, "diffs": diffs, "error": None, "ms": ms(),
            "prev_polled_at": prev_at.isoformat() if hasattr(prev_at, "isoformat") else prev_at}
