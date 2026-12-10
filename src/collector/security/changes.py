"""perm_changes — snapshot diff (previous vs current) + audit correlation. Pure Python, unit-tested offline.

analyze.py computes the per-domain key sets in Spark (full outer join of hist_* snapshots) and hands the changed
rows to `correlate()`, which fills actor / event_time / audit_event_id from privilege_events whose event_time lies
in [from_snapshot − 2 h, to_snapshot + 2 h] and whose target principal + securable match the change.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Callable, Iterable, Optional

from .model import sha1

UTC = _dt.timezone.utc
WINDOW = _dt.timedelta(hours=2)
DOMAINS = ("uc_grant", "workspace_acl", "group_membership", "admin", "entitlement", "ownership")
# privilege_events.change_kind values plausible for each domain (ADDED, REMOVED)
KINDS = {
    "uc_grant": ({"GRANT"}, {"REVOKE"}),
    "ownership": ({"OWNER_CHANGE"}, {"OWNER_CHANGE"}),
    "workspace_acl": ({"ACL_CHANGE"}, {"ACL_CHANGE"}),
    "group_membership": ({"GROUP_ADD"}, {"GROUP_REMOVE"}),
    "admin": ({"ADMIN_ADD", "GROUP_ADD"}, {"ADMIN_REMOVE", "GROUP_REMOVE"}),
    "entitlement": ({"OTHER", "ACL_CHANGE", "IDENTITY_CREATE"}, {"OTHER", "ACL_CHANGE", "IDENTITY_DEACTIVATE"}),
}


def change_id(domain: str, change_type: str, principal_key: Optional[str], securable_type: Optional[str],
              securable: Optional[str], privilege: Optional[str], to_snapshot: str) -> str:
    return sha1(domain, change_type, principal_key, securable_type, securable, privilege, to_snapshot)


def diff(prev: dict[str, dict], cur: dict[str, dict], *, domain: str, from_snapshot: str, to_snapshot: str,
         detected_at: _dt.datetime) -> list[dict]:
    """Key → row maps of two snapshots → ADDED / REMOVED change rows (rows carry principal_key, principal_name,
    securable_type, securable, privilege, is_sensitive, is_sandbox)."""
    out = []
    for ctype, keys, src in (("ADDED", cur.keys() - prev.keys(), cur), ("REMOVED", prev.keys() - cur.keys(), prev)):
        for k in sorted(keys):
            r = src[k]
            out.append(change_row(domain, ctype, r, from_snapshot, to_snapshot, detected_at))
    return out


def change_row(domain: str, change_type: str, r: dict, from_snapshot: Optional[str], to_snapshot: str,
               detected_at: _dt.datetime) -> dict:
    return {
        "change_id": change_id(domain, change_type, r.get("principal_key"), r.get("securable_type"),
                               r.get("securable"), r.get("privilege"), to_snapshot),
        "detected_at": detected_at, "change_type": change_type, "domain": domain,
        "principal_key": r.get("principal_key"), "principal_name": r.get("principal_name"),
        "securable_type": r.get("securable_type"), "securable": r.get("securable"), "privilege": r.get("privilege"),
        "from_snapshot": from_snapshot, "to_snapshot": to_snapshot, "actor": None, "event_time": None,
        "audit_event_id": None, "is_sensitive": bool(r.get("is_sensitive")), "is_sandbox": bool(r.get("is_sandbox")),
    }


def _aware(t: Any) -> Optional[_dt.datetime]:
    if t is None:
        return None
    if isinstance(t, str):
        try:
            t = _dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
        except ValueError:
            return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _norm(s: Any) -> str:
    return str(s or "").strip().strip("`").lower().replace("`", "")


def securable_matches(change_securable: Any, event_securable: Any) -> bool:
    a, b = _norm(change_securable), _norm(event_securable)
    if not a or not b:
        return False
    if a == b:
        return True
    # audit securables can be paths/ids with a prefix ("/jobs/123", "groups/admins", "catalog.schema")
    return a.endswith("/" + b) or b.endswith("/" + a) or a.split("/")[-1] == b.split("/")[-1]


def correlate(changes: list[dict], events: Iterable[dict], *, from_ts: Optional[_dt.datetime],
              to_ts: _dt.datetime, resolve: Callable[[Any], str], window: _dt.timedelta = WINDOW) -> list[dict]:
    """Fill actor / event_time / audit_event_id on each change from the best-matching privilege event.

    Candidate events: event_time ∈ [from_ts − window, to_ts + window] (from_ts None → to_ts − window),
    change_kind plausible for the domain and direction, securable match. A target-principal match is required when
    the event names one. Best = principal match first, then the latest event.
    """
    lo = (from_ts or to_ts) - window
    hi = to_ts + window
    evs = []
    for e in events:
        t = _aware(e.get("event_time"))
        if t is None or t < lo or t > hi:
            continue
        sc = e.get("status_code")
        if sc is not None and int(sc) >= 400:
            continue
        evs.append((t, e, resolve(e.get("target_principal")) if e.get("target_principal") else None))
    for c in changes:
        added, removed = KINDS.get(c["domain"], (set(), set()))
        kinds = added if c["change_type"] == "ADDED" else removed
        best = None
        for t, e, target_key in evs:
            if str(e.get("change_kind") or "") not in kinds:
                continue
            principal_ok = target_key is None or target_key == c.get("principal_key")
            if not principal_ok:
                continue
            sec_ok = securable_matches(c.get("securable"), e.get("securable"))
            if c["domain"] == "admin":
                sec_ok = sec_ok or str(e.get("change_kind")).startswith("ADMIN")
            if c["domain"] == "entitlement":
                sec_ok = sec_ok or target_key == c.get("principal_key")
            if not sec_ok:
                continue
            score = (1 if target_key is not None else 0, t)
            if best is None or score > best[0]:
                best = (score, t, e)
        if best:
            _, t, e = best
            c["actor"] = e.get("actor")
            c["event_time"] = t
            c["audit_event_id"] = e.get("event_id")
    return changes


def explode_targets(events: Iterable[dict]) -> list[dict]:
    """privilege_events rows name several grantees as 'a,b,c' → one row per target principal."""
    out = []
    for e in events:
        raw = e.get("target_principal")
        targets = [t.strip() for t in str(raw).split(",") if t.strip()] if raw else [None]
        for t in targets:
            r = dict(e)
            r["target_principal"] = t
            out.append(r)
    return out


def entitlement_keys(principals: Iterable[dict]) -> dict[str, dict]:
    """principals rows → {key: change source row} for DIRECT entitlements (via = null)."""
    out = {}
    for p in principals:
        try:
            ents = json.loads(p.get("entitlements") or "[]")
        except (TypeError, ValueError):
            ents = []
        for e in ents:
            if e.get("via") is None and e.get("value"):
                k = f"{p['principal_key']}|{e['value']}"
                out[k] = {"principal_key": p["principal_key"], "principal_name": p.get("name"),
                          "securable_type": "ENTITLEMENT", "securable": e["value"], "privilege": e["value"],
                          "is_sensitive": e["value"] in ("allow-cluster-create", "allow-instance-pool-create"),
                          "is_sandbox": False}
    return out


def admin_keys(principals: Iterable[dict], *, workspace_id: str, metastore_id: str) -> dict[str, dict]:
    out = {}
    for p in principals:
        if p.get("is_workspace_admin"):
            out[f"{p['principal_key']}|WORKSPACE_ADMIN"] = {
                "principal_key": p["principal_key"], "principal_name": p.get("name"), "securable_type": "WORKSPACE",
                "securable": workspace_id, "privilege": "WORKSPACE_ADMIN", "is_sensitive": True, "is_sandbox": False}
        if p.get("is_metastore_admin") is True:
            out[f"{p['principal_key']}|METASTORE_ADMIN"] = {
                "principal_key": p["principal_key"], "principal_name": p.get("name"), "securable_type": "METASTORE",
                "securable": metastore_id, "privilege": "METASTORE_ADMIN", "is_sensitive": True, "is_sandbox": False}
    return out
