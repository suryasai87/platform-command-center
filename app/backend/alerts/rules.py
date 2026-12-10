"""``pcc.policy.alert_rules`` evaluation (first match wins) + sensitivity helpers. Pure.

A rule: ``{"rule_id", "title", "severity", "when": {...}}``; every key of ``when`` must hold:

* ``change_kind``      list — the event's change kind (GRANT, ADMIN_ADD, ACL_CHANGE, GROUP_ADD, ENTITLEMENT_ADD …)
* ``is_sensitive``     bool
* ``broad_grantee``    bool — grantee is ``account users`` / ``users`` / a group above the member threshold
* ``privileges_any``   list — at least one of the added privileges / levels
* ``data_sensitivity`` list — the securable's classification (``pii``)
* ``securable_types``  list — securable / object type
* ``principal_types``  list — USER / GROUP / SERVICE_PRINCIPAL
* ``group_relevant``   bool — the group is privileged / watched / sandbox (``backend.alerts.tuning``)
Unknown keys never match (a typo must not turn a rule into a catch-all).
"""
from __future__ import annotations

from typing import Any

DEFAULT_SENSITIVE = {
    "privileges": ["OWNER", "MANAGE", "ALL_PRIVILEGES", "CREATE_CATALOG", "CREATE_EXTERNAL_LOCATION",
                   "CREATE_STORAGE_CREDENTIAL", "CREATE_CONNECTION", "EXTERNAL_USE_SCHEMA", "EXTERNAL_USE_LOCATION",
                   "WRITE_FILES", "CREATE_SHARE", "CREATE_RECIPIENT", "CREATE_PROVIDER", "SET_SHARE_PERMISSION"],
    "scoped": [{"privilege": "MODIFY", "securable_types": ["METASTORE", "CATALOG"]}],
    "workspace_permission_levels": ["CAN_MANAGE", "IS_OWNER", "MANAGE"],
}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
KNOWN_KEYS = {"change_kind", "is_sensitive", "broad_grantee", "privileges_any", "data_sensitivity", "securable_types",
              "principal_types", "group_relevant"}


def is_sensitive_privilege(privilege: str, securable_type: str | None, policy: dict | None) -> bool:
    pol = policy or DEFAULT_SENSITIVE
    p = (privilege or "").upper().replace(" ", "_")
    if p in {x.upper() for x in pol.get("privileges") or []}:
        return True
    for s in pol.get("scoped") or []:
        if p == str(s.get("privilege") or "").upper() and (securable_type or "").upper() in \
                {x.upper() for x in s.get("securable_types") or []}:
            return True
    return False


def is_sensitive_level(level: str, policy: dict | None) -> bool:
    pol = policy or DEFAULT_SENSITIVE
    return (level or "").upper() in {x.upper() for x in pol.get("workspace_permission_levels") or []}


def _as_list(v: Any) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple, set)) else [v]


def _holds(key: str, want: Any, event: dict) -> bool:
    if key == "change_kind":
        return str(event.get("change_kind") or "").upper() in {str(x).upper() for x in _as_list(want)}
    if key in ("is_sensitive", "broad_grantee", "group_relevant"):
        return bool(event.get(key)) is bool(want)
    if key == "privileges_any":
        have = {str(x).upper() for x in _as_list(event.get("privileges"))}
        return bool(have & {str(x).upper() for x in _as_list(want)})
    if key == "data_sensitivity":
        return str(event.get("data_sensitivity") or "").lower() in {str(x).lower() for x in _as_list(want)}
    if key == "securable_types":
        return str(event.get("securable_type") or "").upper() in {str(x).upper() for x in _as_list(want)}
    if key == "principal_types":
        return str(event.get("principal_type") or "").upper() in {str(x).upper() for x in _as_list(want)}
    return False


def match(alert_rules: dict | None, event: dict) -> dict | None:
    """First matching rule ``{rule_id, title, severity}`` (or the highest severity match when
    ``first_match_wins`` is false); None = no alert."""
    rules = (alert_rules or {}).get("rules") or []
    first = (alert_rules or {}).get("first_match_wins", True)
    best = None
    for r in rules:
        when = r.get("when") or {}
        if not when or set(when) - KNOWN_KEYS:
            continue
        if all(_holds(k, v, event) for k, v in when.items()):
            hit = {"rule_id": r.get("rule_id"), "title": r.get("title"), "severity": r.get("severity") or "medium"}
            if first:
                return hit
            if best is None or SEVERITY_RANK.get(hit["severity"], 0) > SEVERITY_RANK.get(best["severity"], 0):
                best = hit
    return best
