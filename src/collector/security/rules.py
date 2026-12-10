"""Security analysis — pure Python over lists of dicts (no Spark), unit-tested offline.

- privilege_tier precedence, risk_score
- permission paths (JSON steps {kind, label})
- risk_findings for every rule of contracts/data_contract.md → rule catalogue except SEC-SOD-* (the app's SoD engine)
- privileged_identities, principal_capabilities

Broad groups (`account users`, `users`, and groups with > broad_group_min transitive members) are never expanded into
one row per member for privileged identities / capabilities: the capability is recorded on the group itself, and a
member gets a "via group <broad>" row only when it also holds at least one capability through a non-broad route
(so SoD pairs stay correct for every principal that has its own privileges, without 9 000 identical rows).
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from .model import ACCOUNT_USERS, ADMINS_GROUP, GROUP, SP, SRC_SYSTEM, SRC_UC_ONLY, UNKNOWN, USER, USERS_GROUP, \
    group_key, sha1

UTC = _dt.timezone.utc

# ───────────────────────────────────────────────────────────────── catalogue ──
RULES: dict[str, dict] = {
    "SEC-ADM-001": {"category": "ADMIN_SPRAWL", "severity": "high"},
    "SEC-ADM-002": {"category": "DORMANT_PRIVILEGED", "severity": "high"},
    "SEC-ADM-003": {"category": "EXCESSIVE_ACCESS", "severity": "high"},
    "SEC-UC-001": {"category": "EXCESSIVE_ACCESS", "severity": "critical"},
    "SEC-UC-002": {"category": "SENSITIVE_EXPOSURE", "severity": "critical"},
    "SEC-UC-003": {"category": "LEAST_PRIVILEGE", "severity": "medium"},
    "SEC-UC-004": {"category": "EXCESSIVE_ACCESS", "severity": "high"},
    "SEC-UC-005": {"category": "ORPHANED_IDENTITY", "severity": "high"},
    "SEC-UC-006": {"category": "LEAST_PRIVILEGE", "severity": "low"},
    "SEC-UC-007": {"category": "DORMANT_PRIVILEGED", "severity": "medium"},
    "SEC-WS-001": {"category": "EXCESSIVE_ACCESS", "severity": "high"},
    "SEC-WS-002": {"category": "CONFIG_RISK", "severity": "high"},
    "SEC-WS-003": {"category": "EXCESSIVE_ACCESS", "severity": "medium"},
    "SEC-ID-001": {"category": "ORPHANED_IDENTITY", "severity": "medium"},
    "SEC-ID-002": {"category": "ORPHANED_IDENTITY", "severity": "low"},
    "SEC-ID-003": {"category": "EXCESSIVE_ACCESS", "severity": "medium"},
    "SEC-ESC-001": {"category": "PRIVILEGE_ESCALATION", "severity": "critical"},
    "SEC-ESC-002": {"category": "PRIVILEGE_ESCALATION", "severity": "high"},
}
CONTROL_REFS = {
    "ADMIN_SPRAWL": "SOC 2 CC6.1/CC6.3 · ISO 27001 A.5.15/A.8.2 · NIST 800-53 AC-6(5) · HIPAA 164.308(a)(4)",
    "PRIVILEGE_ESCALATION": "SOC 2 CC6.2/CC7.2 · ISO 27001 A.5.18/A.8.16 · NIST 800-53 AC-2(4)/AC-6(9) · "
                            "HIPAA 164.308(a)(1)(ii)(D)",
    "EXCESSIVE_ACCESS": "SOC 2 CC6.1/CC6.3 · ISO 27001 A.5.15/A.8.3 · NIST 800-53 AC-6 · HIPAA 164.308(a)(4)",
    "ORPHANED_IDENTITY": "SOC 2 CC6.2 · ISO 27001 A.5.16/A.5.18 · NIST 800-53 AC-2(3) · HIPAA 164.308(a)(3)(ii)(C)",
    "DORMANT_PRIVILEGED": "SOC 2 CC6.2/CC6.3 · ISO 27001 A.5.18 · NIST 800-53 AC-2(3)/AC-6(7) · "
                          "HIPAA 164.308(a)(4)(ii)(C)",
    "LEAST_PRIVILEGE": "SOC 2 CC6.3 · ISO 27001 A.5.15/A.8.2 · NIST 800-53 AC-6/AC-6(7) · HIPAA 164.308(a)(4)(ii)(B)",
    "SENSITIVE_EXPOSURE": "SOC 2 CC6.1/C1.1 · ISO 27001 A.5.12/A.8.11 · NIST 800-53 AC-3/AC-6 · "
                          "HIPAA 164.312(a)(1)/164.514(d)",
    "CONFIG_RISK": "SOC 2 CC6.1/CC6.6 · ISO 27001 A.8.5/A.8.9 · NIST 800-53 CM-6/IA-5 · HIPAA 164.312(d)",
}
SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
TIERS = ("admin", "owner", "manage", "elevated", "standard")


@dataclass
class Params:
    max_workspace_admins: int = 10
    dormant_days: int = 30
    broad_group_min: int = 500
    prod_catalog_regex: str = r"(?i)prod"
    activity_window_days: int = 90
    unused_days: int = 90
    sp_inactive_days: int = 90
    escalation_days: int = 7
    secret_manage_max: int = 5
    workspace_id: str = ""
    metastore_id: str = ""
    sandbox_prefix: str = ""          # "<catalog>.<sandbox_schema>"
    sandbox_principals: frozenset = field(default_factory=frozenset)   # principal keys of sandbox SPs
    now: Optional[_dt.datetime] = None

    def ts(self) -> _dt.datetime:
        return self.now or _dt.datetime.now(tz=UTC)


# ───────────────────────────────────────────────────────────────── helpers ──
def finding_id(rule_id: str, principal_key: Optional[str], securable_type: Optional[str], securable: Optional[str],
               privilege: Optional[str]) -> str:
    return sha1(rule_id, principal_key, securable_type, securable, privilege)


def _aware(t: Any) -> Optional[_dt.datetime]:
    if t is None:
        return None
    if isinstance(t, str):
        try:
            t = _dt.datetime.fromisoformat(t.replace("Z", "+00:00"))
        except ValueError:
            return None
    if isinstance(t, _dt.date) and not isinstance(t, _dt.datetime):
        t = _dt.datetime(t.year, t.month, t.day)
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def days_since(t: Any, now: _dt.datetime) -> Optional[int]:
    t = _aware(t)
    if t is None:
        return None
    return max(0, (now - t).days)


def dormant_days_for(last_activity_at: Any, now: _dt.datetime) -> Optional[int]:
    """Contract: days since last_activity_at; NULL if never seen in the window (callers treat NULL as ≥ window)."""
    return days_since(last_activity_at, now)


def is_dormant(dormant_days: Optional[int], threshold: int) -> bool:
    return dormant_days is None or dormant_days >= threshold


def is_sandbox_securable(securable: Optional[str], prefix: str) -> bool:
    if not securable or not prefix:
        return False
    s, p = securable.lower(), prefix.lower()
    return s == p or s.startswith(p + ".")


def label_principal(p: dict) -> str:
    t = {USER: "user", SP: "service principal", GROUP: "group"}.get(p.get("principal_type"), "principal")
    name = p.get("display_name") or p.get("name") or p.get("principal_key")
    if p.get("principal_type") == SP and p.get("display_name") and p.get("name") and p["display_name"] != p["name"]:
        name = f"{p['display_name']} ({p['name']})"
    return f"{t} {name}"


def step(kind: str, label: str) -> dict:
    return {"kind": kind, "label": label}


def permission_path(principal: dict, groups_path: Optional[list[str]] = None, *,
                    grant: Optional[dict] = None, inherited_to: Optional[str] = None,
                    owner_of: Optional[str] = None, admin: Optional[str] = None) -> list[dict]:
    """principal → (member of g1 → g2 …) → grant / ownership / admin role → (inherited by …).

    grant = {privilege, securable_type, securable}; inherited_to = "TABLE a.b.c" when the grant sits on an ancestor.
    """
    steps = [step("principal", label_principal(principal))]
    for g in groups_path or []:
        steps.append(step("group", f"member of group {g}"))
    if admin:
        steps.append(step("admin", admin))
    if owner_of:
        steps.append(step("owner", f"owner of {owner_of}"))
    if grant:
        steps.append(step("grant", f"{grant['privilege']} on {grant['securable_type']} {grant['securable']}"))
    if inherited_to:
        steps.append(step("inherit", f"inherited by {inherited_to}"))
    return steps


def privilege_tier(is_admin: bool, owns: bool, manages: bool, elevated: bool) -> str:
    """Highest tier that applies: admin > owner > manage > elevated > standard."""
    if is_admin:
        return "admin"
    if owns:
        return "owner"
    if manages:
        return "manage"
    if elevated:
        return "elevated"
    return "standard"


def effective_tier(principal: dict, holdings: dict[str, dict], member_of: list[dict], broad: set[str]) -> str:
    """privilege_tier from the principal's own holdings + those of its NON-broad groups (transitive).

    holdings[key] = {owned_object_count, manage, sensitive}. What `account users` / `users` / groups above
    broad_group_min hold applies to everyone and is reported on that group itself (its own tier and the
    SEC-UC-001/002 / SEC-WS-001 findings); folding it into every member would put all identities in one tier.
    Entitlements (allow-cluster-create / allow-instance-pool-create, direct or via any group) count as elevated.
    """
    sig = [holdings.get(r["group_key"]) or {} for r in member_of if r["group_key"] not in broad]
    sig.append(holdings.get(principal["principal_key"]) or {})
    ents = _json_list(principal.get("entitlements"))
    elevated_ent = any(e.get("value") in ("allow-cluster-create", "allow-instance-pool-create") for e in ents)
    is_admin = bool(principal.get("is_workspace_admin")) or principal.get("is_metastore_admin") is True or \
        principal.get("is_account_admin") is True
    return privilege_tier(is_admin, any((s.get("owned_object_count") or 0) > 0 for s in sig),
                          any((s.get("manage") or 0) > 0 for s in sig),
                          elevated_ent or any((s.get("sensitive") or 0) > 0 for s in sig))


def risk_score(severities: Iterable[str]) -> int:
    return min(100, sum(SEVERITY_WEIGHT.get(s, 0) for s in severities))


def grant_location(row: dict) -> tuple[str, str]:
    """Where a (possibly inherited) UC grant row actually sits → (securable_type, securable_full_name).

    collect.py normalises information_schema `inherited_from` (NONE / CATALOG / SCHEMA / METASTORE) to the
    ancestor's name: the catalog name, `catalog.schema`, or the metastore id.
    """
    inh = row.get("inherited_from")
    if not inh:
        return row["securable_type"], row["securable_full_name"]
    cat, sch = row.get("catalog_name"), row.get("schema_name")
    if cat and inh == cat:
        return "CATALOG", inh
    if cat and sch and inh == f"{cat}.{sch}":
        return "SCHEMA", inh
    if not cat:
        return "METASTORE", inh
    return ("SCHEMA" if "." in inh else "CATALOG"), inh


def uc_revoke(securable_type: str, securable: str, principal: str, privileges: list[str]) -> tuple[str, str]:
    return "uc_revoke", json.dumps({"securable_type": securable_type, "securable_full_name": securable,
                                    "principal": principal, "privileges": privileges})


def review(subject: str, note: str) -> tuple[str, str]:
    return "submit_for_review", json.dumps({"subject": subject, "note": note})


class Ctx:
    """Indexes shared by the rules (principals by key, memberships, activity, flags)."""

    def __init__(self, principals: list[dict], closure: list[dict], activity: dict[str, dict], params: Params):
        self.params = params
        self.now = params.ts()
        self.p = {r["principal_key"]: r for r in principals}
        self.closure = closure
        self.member_of: dict[str, list[dict]] = {}
        self.members: dict[str, list[dict]] = {}
        for r in closure:
            self.member_of.setdefault(r["member_key"], []).append(r)
            self.members.setdefault(r["group_key"], []).append(r)
        counts: dict[str, int] = {}
        for r in closure:
            if r["member_type"] != GROUP:
                counts[r["group_key"]] = counts.get(r["group_key"], 0) + 1
        self.member_counts = counts
        self.broad = {group_key(ACCOUNT_USERS), group_key(USERS_GROUP)} | {
            k for k, n in counts.items() if n > params.broad_group_min}
        self.activity = activity

    def principal(self, key: str) -> dict:
        return self.p.get(key) or {"principal_key": key, "principal_type": key.split(":", 1)[0] if key else UNKNOWN,
                                   "name": key.split(":", 1)[1] if key and ":" in key else key,
                                   "display_name": key.split(":", 1)[1] if key and ":" in key else key}

    def name(self, key: str) -> str:
        p = self.principal(key)
        return p.get("name") or key

    def ptype(self, key: str) -> str:
        p = self.p.get(key)
        if p:
            return p["principal_type"]
        prefix = (key or "").split(":", 1)[0]
        return {"USER": USER, "SP": SP, "GROUP": GROUP}.get(prefix, UNKNOWN)

    def path_to(self, member_key: str, group_k: str) -> Optional[list[str]]:
        for r in self.member_of.get(member_key, []):
            if r["group_key"] == group_k:
                return _json_list(r["path"])
        return None

    def last_seen(self, key: str, *, include_uc: bool = False) -> Optional[_dt.datetime]:
        a = self.activity.get(key) or {}
        ts = [_aware(a.get("last_activity_at"))]
        if include_uc:
            ts.append(_aware(a.get("last_uc_activity_at")))
        ts = [t for t in ts if t is not None]
        return max(ts) if ts else None

    def dormant(self, key: str, *, include_uc: bool = False) -> Optional[int]:
        return dormant_days_for(self.last_seen(key, include_uc=include_uc), self.now)

    def sandbox_principal(self, key: str) -> bool:
        return key in self.params.sandbox_principals


def _json_list(v: Any) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    try:
        out = json.loads(v)
        return out if isinstance(out, list) else []
    except (TypeError, ValueError):
        return []


# Databricks-managed catalogs (DLT/SDP materialisation, Lakeview, …): their grants are created and maintained by the
# platform, cannot be remediated by hand, and would drown real findings (5 K+ direct-user grants on the reference workspace).
# They stay in uc_grants; rules skip them and the skip count is reported in perm_snapshots.counts.
INTERNAL_SECURABLE_PREFIXES = ("__databricks_internal",)


def is_platform_managed(securable: Optional[str]) -> bool:
    return bool(securable) and str(securable).lower().startswith(INTERNAL_SECURABLE_PREFIXES)


class FindingSink:
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.rows: dict[str, dict] = {}
        self.suppressed: dict[str, int] = {}

    def add(self, rule_id: str, *, principal_key: Optional[str], securable_type: Optional[str],
            securable: Optional[str], privilege: Optional[str], title: str, path: list[dict], evidence: dict,
            recommendation: str, action: Optional[tuple[str, str]] = None, is_sandbox: bool = False,
            principal_name: Optional[str] = None, principal_type: Optional[str] = None) -> None:
        if is_platform_managed(securable):
            self.suppressed[rule_id] = self.suppressed.get(rule_id, 0) + 1
            return
        meta = RULES[rule_id]
        fid = finding_id(rule_id, principal_key, securable_type, securable, privilege)
        if fid in self.rows:
            return
        sandbox = bool(is_sandbox or (principal_key and self.ctx.sandbox_principal(principal_key))
                       or is_sandbox_securable(securable, self.ctx.params.sandbox_prefix))
        self.rows[fid] = {
            "finding_id": fid, "rule_id": rule_id, "category": meta["category"], "severity": meta["severity"],
            "title": title, "principal_key": principal_key,
            "principal_type": principal_type or (self.ctx.ptype(principal_key) if principal_key else None),
            "principal_name": principal_name or (self.ctx.name(principal_key) if principal_key else None),
            "securable_type": securable_type, "securable": securable, "privilege": privilege,
            "permission_path": json.dumps(path), "evidence": json.dumps(evidence, default=str, sort_keys=True),
            "recommendation": recommendation,
            "remediation_action": action[0] if action else None,
            "remediation_params": action[1] if action else None,
            "is_sandbox": sandbox, "control_refs": CONTROL_REFS[meta["category"]],
        }


# ───────────────────────────────────────────────────────────────── rules ──
def rules_admin(ctx: Ctx, sink: FindingSink) -> None:
    prm = ctx.params
    admins_k = group_key(ADMINS_GROUP)
    admin_members = [r for r in ctx.members.get(admins_k, []) if r["member_type"] != GROUP]
    ws = prm.workspace_id or "workspace"
    # SEC-ADM-001 — one finding for the workspace
    if len(admin_members) > prm.max_workspace_admins:
        names = sorted(ctx.name(r["member_key"]) for r in admin_members)
        sink.add("SEC-ADM-001", principal_key=admins_k, securable_type="WORKSPACE", securable=ws,
                 privilege="WORKSPACE_ADMIN",
                 title=f"{len(admin_members)} workspace admins (policy maximum {prm.max_workspace_admins})",
                 path=[step("group", "group admins"), step("admin", f"workspace admin of {ws}")],
                 evidence={"admin_count": len(admin_members), "max_workspace_admins": prm.max_workspace_admins,
                           "admins": names,
                           "service_principals": sorted(ctx.name(r["member_key"]) for r in admin_members
                                                        if r["member_type"] == SP)},
                 recommendation=f"Reduce workspace admins to {prm.max_workspace_admins} or fewer: keep a named "
                                "break-glass set, move day-to-day operators to scoped CAN_MANAGE grants.",
                 action=review(f"SEC-ADM-001:{ws}", "Review workspace admin membership (admins group changes are "
                                                     "always dry-run)"))
    # SEC-ADM-002 / SEC-ADM-003 per admin principal
    for key, p in ctx.p.items():
        if p["principal_type"] not in (USER, SP):
            continue
        kinds = []
        if p.get("is_workspace_admin"):
            kinds.append(("WORKSPACE_ADMIN", "WORKSPACE", ws, admins_k))
        if p.get("is_metastore_admin") is True:
            kinds.append(("METASTORE_ADMIN", "METASTORE", prm.metastore_id or "metastore", None))
        for priv, stype, sec, via_group in kinds:
            gpath = ctx.path_to(key, via_group) if via_group else None
            dormant = ctx.dormant(key)
            direct_parent = (gpath or [ADMINS_GROUP])[0]
            admin_label = "workspace admin" if priv == "WORKSPACE_ADMIN" else "metastore admin (metastore owner)"
            path = permission_path(p, gpath, admin=admin_label)
            if p.get("active") is not False and is_dormant(dormant, prm.dormant_days):
                last = ctx.last_seen(key)
                sink.add("SEC-ADM-002", principal_key=key, securable_type=stype, securable=sec, privilege=priv,
                         title=f"{'Workspace' if priv == 'WORKSPACE_ADMIN' else 'Metastore'} admin "
                               f"{p.get('display_name') or p['name']} has no activity for "
                               f"{dormant if dormant is not None else f'≥ {prm.activity_window_days}'} days",
                         path=path,
                         evidence={"last_activity_at": last, "dormant_days": dormant,
                                   "threshold_days": prm.dormant_days, "window_days": prm.activity_window_days,
                                   "activity_scope": "monitored workspaces (audit + query history)",
                                   "via": " → ".join(gpath or [])},
                         recommendation="Remove the dormant admin from the admin role (or suspend the identity) and "
                                        "re-grant on demand through break-glass.",
                         action=("group_member_remove", json.dumps({"group": direct_parent, "principal_key": key}))
                         if via_group else review(f"SEC-ADM-002:{key}", "Metastore admin is granted through the "
                                                                         "metastore owner (account-level)"))
            if priv == "WORKSPACE_ADMIN" and p["principal_type"] == SP:
                sink.add("SEC-ADM-003", principal_key=key, securable_type=stype, securable=sec, privilege=priv,
                         title=f"Service principal {p.get('display_name') or p['name']} is a workspace admin",
                         path=path,
                         evidence={"application_id": p.get("application_id") or p["name"],
                                   "via": " → ".join(gpath or []), "active": p.get("active")},
                         recommendation="Automation identities should not be workspace admins: grant the specific "
                                        "CAN_MANAGE / UC privileges the workload needs and remove it from admins.",
                         action=("group_member_remove", json.dumps({"group": direct_parent, "principal_key": key})))


def rules_uc(ctx: Ctx, sink: FindingSink, *, catalog_grants: list[dict], pii_table_grants: list[dict],
             direct_user_grants: list[dict], metastore_grants: list[dict], orphan_grants: list[dict],
             owner_rows: list[dict], unused: list[dict], sensitive_tables: dict[str, dict],
             catalog_owners: dict[str, str]) -> None:
    prm = ctx.params
    # SEC-UC-001 — ALL_PRIVILEGES / MANAGE on a CATALOG to a broad grantee
    for g in catalog_grants:
        if g["securable_type"] != "CATALOG" or g.get("inherited_from") or g.get("is_ownership"):
            continue
        if g["privilege"] not in ("ALL_PRIVILEGES", "MANAGE") or not _broad(ctx, g):
            continue
        p = ctx.principal(g["principal_key"])
        members = _member_note(ctx, g["principal_key"])
        sink.add("SEC-UC-001", principal_key=g["principal_key"], securable_type="CATALOG",
                 securable=g["securable_full_name"], privilege=g["privilege"],
                 title=f"{g['grantee']} holds {g['privilege']} on catalog {g['securable_full_name']}",
                 path=permission_path(p, grant={"privilege": g["privilege"], "securable_type": "CATALOG",
                                                "securable": g["securable_full_name"]}),
                 evidence={"grantee": g["grantee"], "grantor": g.get("grantor"), "audience": members,
                           "data_sensitivity": g.get("data_sensitivity")},
                 recommendation=f"Revoke {g['privilege']} from {g['grantee']} on {g['securable_full_name']} and "
                                "grant USE CATALOG + the specific read privileges to a named group.",
                 action=uc_revoke("CATALOG", g["securable_full_name"], g["grantee"], [g["privilege"]]),
                 is_sandbox=bool(g.get("is_sandbox")))
    # SEC-UC-002 — PII tables readable by a broad grantee; one finding per (grantee, grant location, privilege)
    groups: dict[tuple[str, str, str, str], list[dict]] = {}
    for g in pii_table_grants:
        if g["privilege"] not in ("SELECT", "ALL_PRIVILEGES") or not _broad(ctx, g):
            continue
        st, sec = grant_location(g)
        groups.setdefault((g["principal_key"], st, sec, g["privilege"]), []).append(g)
    for (pk, st, sec, priv), rows in groups.items():
        rows.sort(key=lambda r: r["securable_full_name"])
        tables = [r["securable_full_name"] for r in rows]
        classes = sorted({c for t in tables for c in _json_list((sensitive_tables.get(t) or {}).get("classes"))})
        first = rows[0]
        p = ctx.principal(pk)
        sink.add("SEC-UC-002", principal_key=pk, securable_type=st, securable=sec, privilege=priv,
                 title=f"{first['grantee']} can read {len(tables)} PII-classified table"
                       f"{'s' if len(tables) != 1 else ''} via {priv} on {st.lower()} {sec}",
                 path=permission_path(p, grant={"privilege": priv, "securable_type": st, "securable": sec},
                                      inherited_to=None if st == "TABLE" else f"TABLE {tables[0]}"),
                 evidence={"pii_table_count": len(tables), "tables_sample": tables[:25], "classes": classes,
                           "grant_location": f"{st} {sec}", "audience": _member_note(ctx, pk)},
                 recommendation=f"Remove {first['grantee']}'s {priv} at {st.lower()} {sec}; expose PII tables only "
                                "to named groups, through masked views or column masks.",
                 action=uc_revoke(st, sec, first["grantee"], [priv]),
                 is_sandbox=any(r.get("is_sandbox") for r in rows))
    # SEC-UC-003 — direct USER grants at CATALOG / SCHEMA level
    for g in direct_user_grants:
        if g.get("grantee_type") != USER or g["securable_type"] not in ("CATALOG", "SCHEMA"):
            continue
        if g.get("inherited_from") or g.get("is_ownership"):
            continue
        p = ctx.principal(g["principal_key"])
        sink.add("SEC-UC-003", principal_key=g["principal_key"], securable_type=g["securable_type"],
                 securable=g["securable_full_name"], privilege=g["privilege"],
                 title=f"{g['grantee']} holds {g['privilege']} on {g['securable_type'].lower()} "
                       f"{g['securable_full_name']} directly (not through a group)",
                 path=permission_path(p, grant={"privilege": g["privilege"], "securable_type": g["securable_type"],
                                                "securable": g["securable_full_name"]}),
                 evidence={"grantor": g.get("grantor"), "is_sensitive": g.get("is_sensitive")},
                 recommendation="Grant catalog/schema privileges to groups, not individuals: add the user to a "
                                "role group that holds the privilege, then revoke the direct grant.",
                 action=uc_revoke(g["securable_type"], g["securable_full_name"], g["grantee"], [g["privilege"]]),
                 is_sandbox=bool(g.get("is_sandbox")))
    # SEC-UC-004 — sensitive METASTORE privilege held by a user or a broad group
    for g in metastore_grants:
        if g["securable_type"] != "METASTORE" or g.get("is_ownership") or not g.get("is_sensitive"):
            continue
        if not (g.get("grantee_type") == USER or _broad(ctx, g)):
            continue
        p = ctx.principal(g["principal_key"])
        sink.add("SEC-UC-004", principal_key=g["principal_key"], securable_type="METASTORE",
                 securable=g["securable_full_name"], privilege=g["privilege"],
                 title=f"{g['grantee']} holds metastore-level {g['privilege']}",
                 path=permission_path(p, grant={"privilege": g["privilege"], "securable_type": "METASTORE",
                                                "securable": g["securable_full_name"]}),
                 evidence={"grantor": g.get("grantor"), "grantee_type": g.get("grantee_type"),
                           "audience": _member_note(ctx, g["principal_key"])},
                 recommendation=f"Metastore-wide {g['privilege']} should sit with a small platform group: move it "
                                "to that group and revoke the individual / broad grant.",
                 action=uc_revoke("METASTORE", g["securable_full_name"], g["grantee"], [g["privilege"]]))
    # SEC-UC-005 — grants / ownership held by a deactivated user or an UNKNOWN grantee
    for g in orphan_grants:
        if g.get("inherited_from"):
            continue
        p = ctx.principal(g["principal_key"])
        deactivated = p.get("active") is False and p.get("principal_type") in (USER, SP)
        unknown = p.get("principal_type") == UNKNOWN and p.get("source") != SRC_SYSTEM
        if not (deactivated or unknown):
            continue
        why = "deactivated" if deactivated else "unresolvable (no matching user, service principal or group)"
        if g.get("is_ownership"):
            new_owner = catalog_owners.get(g.get("catalog_name") or "") if g["securable_type"] != "CATALOG" else None
            action = ("uc_transfer_owner", json.dumps({"securable_type": g["securable_type"],
                                                       "securable_full_name": g["securable_full_name"],
                                                       "new_owner": new_owner}))
            what = f"owns {g['securable_type'].lower()} {g['securable_full_name']}"
        else:
            action = uc_revoke(g["securable_type"], g["securable_full_name"], g["grantee"], [g["privilege"]])
            what = f"holds {g['privilege']} on {g['securable_type'].lower()} {g['securable_full_name']}"
        sink.add("SEC-UC-005", principal_key=g["principal_key"], securable_type=g["securable_type"],
                 securable=g["securable_full_name"], privilege=g["privilege"],
                 title=f"{'Deactivated' if deactivated else 'Unresolvable'} principal {g['grantee']} {what}",
                 path=permission_path(p, owner_of=f"{g['securable_type']} {g['securable_full_name']}")
                 if g.get("is_ownership") else
                 permission_path(p, grant={"privilege": g["privilege"], "securable_type": g["securable_type"],
                                           "securable": g["securable_full_name"]}),
                 evidence={"principal_state": why, "scim_active": p.get("active"), "source": p.get("source"),
                           "suggested_new_owner": action[0] == "uc_transfer_owner" and
                           json.loads(action[1]).get("new_owner")},
                 recommendation="Transfer ownership to an active owner group" if g.get("is_ownership") else
                 "Revoke the grant: the identity can no longer be held accountable.",
                 action=action, is_sandbox=bool(g.get("is_sandbox")))
    # SEC-UC-006 — direct table grant unused for ≥ unused_days
    for u in unused:
        if u.get("days_unused") is None or u["days_unused"] < prm.unused_days:
            continue
        p = ctx.principal(u["principal_key"])
        last = u.get("last_used_at")
        sink.add("SEC-UC-006", principal_key=u["principal_key"], securable_type="TABLE",
                 securable=u["securable_full_name"], privilege=u["privilege"],
                 title=f"{p.get('display_name') or u['grantee']} has not used {u['privilege']} on "
                       f"{u['securable_full_name']} in {prm.unused_days}+ days",
                 path=permission_path(p, grant={"privilege": u["privilege"], "securable_type": "TABLE",
                                                "securable": u["securable_full_name"]}),
                 evidence={"last_used_at": last, "days_unused": u["days_unused"],
                           "window_days": prm.activity_window_days,
                           "method": "system.access.table_lineage (read/write by this principal on this table) + "
                                     "system.query.history statements naming the table"},
                 recommendation="Revoke the unused direct grant (least privilege); re-grant through a group if the "
                                "need returns.",
                 action=uc_revoke("TABLE", u["securable_full_name"], u["grantee"], [u["privilege"]]),
                 is_sandbox=bool(u.get("is_sandbox")))
    # SEC-UC-007 — dormant OWNER of a catalog / external location / storage credential
    for o in owner_rows:
        if o["securable_type"] not in ("CATALOG", "EXTERNAL_LOCATION", "STORAGE_CREDENTIAL"):
            continue
        p = ctx.principal(o["principal_key"])
        if p.get("principal_type") not in (USER, SP) or p.get("active") is False:
            continue  # deactivated owners are SEC-UC-005
        dormant = ctx.dormant(o["principal_key"], include_uc=True)
        if not is_dormant(dormant, prm.dormant_days):
            continue
        sink.add("SEC-UC-007", principal_key=o["principal_key"], securable_type=o["securable_type"],
                 securable=o["securable_full_name"], privilege="OWNER",
                 title=f"Owner {o['grantee']} of {o['securable_type'].lower().replace('_', ' ')} "
                       f"{o['securable_full_name']} has no activity for "
                       f"{dormant if dormant is not None else f'≥ {prm.activity_window_days}'} days",
                 path=permission_path(p, owner_of=f"{o['securable_type']} {o['securable_full_name']}"),
                 evidence={"last_activity_at": ctx.last_seen(o["principal_key"], include_uc=True),
                           "dormant_days": dormant, "threshold_days": prm.dormant_days,
                           "activity_scope": "monitored-workspace audit + query history, and metastore-wide "
                                             "table lineage"},
                 recommendation="Transfer ownership to an owner group so control does not sit with a dormant "
                                "individual.",
                 action=("uc_transfer_owner", json.dumps({"securable_type": o["securable_type"],
                                                          "securable_full_name": o["securable_full_name"],
                                                          "new_owner": None})),
                 is_sandbox=bool(o.get("is_sandbox")))


def _broad(ctx: Ctx, row: dict) -> bool:
    return bool(row.get("is_broad_grantee")) or row.get("principal_key") in ctx.broad


def _member_note(ctx: Ctx, key: str) -> str:
    name = key.split(":", 1)[1] if ":" in key else key
    if name in (ACCOUNT_USERS,):
        return "every account principal"
    if name == USERS_GROUP:
        return "every workspace user and service principal"
    n = ctx.member_counts.get(key)
    if n is not None:
        return f"{n} transitive members"
    p = ctx.p.get(key) or {}
    if p.get("source") == SRC_UC_ONLY and p.get("principal_type") == GROUP:
        return "account group not assigned to this workspace — size unknown"
    return "1 principal"


def rules_workspace(ctx: Ctx, sink: FindingSink, acls: list[dict]) -> None:
    prm = ctx.params
    scope_manage: dict[str, list[dict]] = {}
    for a in acls:
        if a.get("inherited"):
            continue
        level = str(a.get("permission_level") or "").upper()
        p = ctx.principal(a["principal_key"])
        broad = _broad(ctx, a)
        obj = f"{a['object_type']} {a.get('object_name') or a['object_id']}"
        if level in ("CAN_MANAGE", "IS_OWNER") and broad and a["object_type"] not in ("tokens", "passwords"):
            sink.add("SEC-WS-001", principal_key=a["principal_key"], securable_type=a["object_type"],
                     securable=str(a["object_id"]), privilege=level,
                     title=f"{a['principal_name']} holds {level} on {obj}",
                     path=permission_path(p, grant={"privilege": level, "securable_type": a["object_type"],
                                                    "securable": a.get("object_name") or a["object_id"]}),
                     evidence={"object_name": a.get("object_name"), "object_owner": a.get("object_owner"),
                               "audience": _member_note(ctx, a["principal_key"])},
                     recommendation=f"Remove {level} from {a['principal_name']}; give CAN_MANAGE to a named "
                                    "operator group and CAN_VIEW/CAN_RUN to the broad audience if needed.",
                     action=("ws_acl_remove", json.dumps({"object_type": a["object_type"], "object_id": a["object_id"],
                                                          "principal": a["principal_name"],
                                                          "permission_level": level})),
                     is_sandbox=bool(a.get("is_sandbox")))
        if a["object_type"] == "tokens" and broad and level in ("CAN_USE", "CAN_MANAGE"):
            sink.add("SEC-WS-002", principal_key=a["principal_key"], securable_type="tokens",
                     securable="authorization/tokens", privilege=level,
                     title=f"Everyone in {a['principal_name']} may create personal access tokens",
                     path=permission_path(p, grant={"privilege": level, "securable_type": "tokens",
                                                    "securable": "authorization/tokens"}),
                     evidence={"audience": _member_note(ctx, a["principal_key"])},
                     recommendation="Restrict token creation to the groups that need PATs (prefer OAuth M2M/U2M); "
                                    "set a maximum token lifetime.",
                     action=None)
        if a["object_type"] == "secret_scope" and level == "MANAGE":
            scope_manage.setdefault(str(a["object_id"]), []).append(a)
            if broad:
                sink.add("SEC-WS-003", principal_key=a["principal_key"], securable_type="secret_scope",
                         securable=str(a["object_id"]), privilege="MANAGE",
                         title=f"{a['principal_name']} can MANAGE secret scope {a['object_id']}",
                         path=permission_path(p, grant={"privilege": "MANAGE", "securable_type": "secret_scope",
                                                        "securable": a["object_id"]}),
                         evidence={"audience": _member_note(ctx, a["principal_key"])},
                         recommendation="Secret scope MANAGE lets the holder read every secret and change the ACL: "
                                        "keep it to the scope owner group; give READ to consumers.",
                         action=("ws_acl_remove", json.dumps({"object_type": "secret_scope",
                                                              "object_id": a["object_id"],
                                                              "principal": a["principal_name"],
                                                              "permission_level": "MANAGE"})),
                         is_sandbox=bool(a.get("is_sandbox")))
    for scope, rows in scope_manage.items():
        if len(rows) > prm.secret_manage_max:
            sink.add("SEC-WS-003", principal_key=None, securable_type="secret_scope", securable=scope,
                     privilege="MANAGE", principal_name=f"{len(rows)} principals", principal_type=None,
                     title=f"Secret scope {scope} has {len(rows)} principals with MANAGE "
                           f"(policy maximum {prm.secret_manage_max})",
                     path=[step("grant", f"MANAGE on secret_scope {scope}")],
                     evidence={"manage_principals": sorted(r["principal_name"] for r in rows),
                               "max": prm.secret_manage_max},
                     recommendation="Reduce MANAGE on the scope to its owning group.",
                     action=review(f"SEC-WS-003:{scope}", "Reduce MANAGE holders on the secret scope"))


def rules_identity(ctx: Ctx, sink: FindingSink, holdings: dict[str, dict]) -> None:
    """holdings[principal_key] = {direct_grant_count, owned_object_count, actionable?} (UC + workspace ACL, direct).

    `actionable` = holdings outside Databricks-managed catalogs (when given, an identity whose only holdings are
    platform-managed — e.g. the owner SP of a __databricks_internal_* catalog — is not reported).
    """
    prm = ctx.params
    for key, p in ctx.p.items():
        h = holdings.get(key) or {}
        n_hold = int(h.get("direct_grant_count") or 0) + int(h.get("owned_object_count") or 0)
        if "actionable" in h and not h["actionable"]:
            continue
        if p["principal_type"] == SP and n_hold > 0 and p.get("active") is not False:
            dormant = ctx.dormant(key, include_uc=True)
            if is_dormant(dormant, prm.sp_inactive_days):
                in_scim = p.get("source") != SRC_UC_ONLY
                age = dormant if dormant is not None else f"≥ {prm.activity_window_days}"
                plural = f"{n_hold} grant{'s' if n_hold != 1 else ''}/ACL{'s' if n_hold != 1 else ''}"
                title = (f"Service principal {p.get('display_name') or p['name']} shows no activity for {age} days "
                         f"but holds {plural}") if in_scim else (
                    f"Service principal {p['name']} (not in this workspace) holds {plural} with no table activity "
                    f"in metastore-wide lineage for {age} days")
                sink.add("SEC-ID-001", principal_key=key, securable_type="IDENTITY", securable=key,
                         privilege="HOLDS_ACCESS", title=title,
                         path=[step("principal", label_principal(p)),
                               step("grant", f"{n_hold} direct UC grants / workspace ACLs / ownerships")],
                         evidence={"direct_grant_count": h.get("direct_grant_count"),
                                   "owned_object_count": h.get("owned_object_count"),
                                   "last_activity_at": ctx.last_seen(key, include_uc=True),
                                   "window_days": prm.activity_window_days, "source": p.get("source"),
                                   "activity_scope": "monitored-workspace audit + query history, and metastore-wide "
                                                     "table lineage" if in_scim else
                                   "metastore-wide table lineage only (the SP's own workspace audit is not scanned)"},
                         recommendation="Confirm the owner of this automation; suspend the service principal if it "
                                        "is retired and revoke its grants.",
                         action=("identity_suspend", json.dumps({"principal_key": key})) if in_scim else
                         review(f"SEC-ID-001:{key}", "Account-level service principal (not in this workspace)"))
        if p["principal_type"] == GROUP and p.get("source") != SRC_UC_ONLY and n_hold > 0:
            if p["name"] in (ACCOUNT_USERS, USERS_GROUP):
                continue
            if ctx.member_counts.get(key, 0) == 0 and not any(r["member_type"] == GROUP for r in
                                                              ctx.members.get(key, [])):
                sink.add("SEC-ID-002", principal_key=key, securable_type="IDENTITY", securable=key,
                         privilege="HOLDS_ACCESS",
                         title=f"Group {p['name']} has no members but holds {n_hold} grant"
                               f"{'s' if n_hold != 1 else ''}/ACL{'s' if n_hold != 1 else ''}",
                         path=[step("principal", label_principal(p)),
                               step("grant", f"{n_hold} direct UC grants / workspace ACLs / ownerships")],
                         evidence={"direct_grant_count": h.get("direct_grant_count"),
                                   "owned_object_count": h.get("owned_object_count")},
                         recommendation="Remove the empty group's grants (or delete the group) so a future member "
                                        "does not silently inherit them.",
                         action=review(f"SEC-ID-002:{key}", "Empty group holding grants"))
    users_p = ctx.p.get(group_key(USERS_GROUP))
    if users_p:
        ents = _json_list(users_p.get("entitlements"))
        if any(e.get("value") == "allow-cluster-create" and e.get("via") is None for e in ents):
            sink.add("SEC-ID-003", principal_key=users_p["principal_key"], securable_type="ENTITLEMENT",
                     securable="allow-cluster-create", privilege="allow-cluster-create",
                     title="Every workspace user may create clusters (allow-cluster-create on group users)",
                     path=[step("group", "group users"), step("grant", "entitlement allow-cluster-create")],
                     evidence={"audience": "every workspace user and service principal"},
                     recommendation="Remove allow-cluster-create from users; give it to a compute-creator group and "
                                    "steer everyone else to cluster policies / serverless.",
                     action=("entitlement_remove", json.dumps({"principal_key": users_p["principal_key"],
                                                               "entitlement": "allow-cluster-create"})))


ESC_ADMIN_KINDS = ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN")
ESC_UC_PRIVS = frozenset({"OWNER", "MANAGE", "ALL_PRIVILEGES"})
ESC_WS_TYPES = {"job": "job", "jobs": "job", "sql_warehouse": "sql_warehouse", "warehouse": "sql_warehouse",
                "warehouses": "sql_warehouse", "sql/warehouses": "sql_warehouse", "endpoint": "sql_warehouse",
                "endpoints": "sql_warehouse", "cluster": "cluster", "clusters": "cluster"}


def rules_escalation(ctx: Ctx, sink: FindingSink, changes: list[dict], events: list[dict],
                     resolve) -> None:
    """SEC-ESC-001/002 from perm_changes (snapshot diff) and privilege_events (audit), last escalation_days."""
    prm = ctx.params
    since = ctx.now - _dt.timedelta(days=prm.escalation_days)
    admins_k = group_key(ADMINS_GROUP)
    for c in changes:
        t = _aware(c.get("event_time")) or _aware(c.get("detected_at"))
        if c.get("change_type") != "ADDED" or t is None or t < since:
            continue
        pk = c.get("principal_key")
        dom = c.get("domain")
        if dom == "admin" and c.get("privilege") in ESC_ADMIN_KINDS:
            _esc1(ctx, sink, pk, c["privilege"], t, {"source": "snapshot diff", "change_id": c.get("change_id"),
                                                     "actor": c.get("actor"), "audit_event_id": c.get("audit_event_id")})
        elif dom in ("uc_grant", "ownership") and c.get("privilege") in ESC_UC_PRIVS and \
                str(c.get("securable_type") or "").upper() in ("CATALOG", "SCHEMA"):
            _esc2(ctx, sink, pk, str(c["securable_type"]).upper(), c["securable"], c["privilege"], t,
                  {"source": "snapshot diff", "change_id": c.get("change_id"), "actor": c.get("actor"),
                   "audit_event_id": c.get("audit_event_id")}, c.get("principal_name"))
        elif dom == "workspace_acl" and str(c.get("privilege") or "").upper() == "CAN_MANAGE" and \
                ESC_WS_TYPES.get(str(c.get("securable_type") or "").lower()):
            _esc2(ctx, sink, pk, ESC_WS_TYPES[str(c["securable_type"]).lower()], c["securable"], "CAN_MANAGE", t,
                  {"source": "snapshot diff", "change_id": c.get("change_id"), "actor": c.get("actor"),
                   "audit_event_id": c.get("audit_event_id")}, c.get("principal_name"))
    for e in events:
        t = _aware(e.get("event_time"))
        if t is None or t < since:
            continue
        sc = e.get("status_code")
        if sc is not None and int(sc) >= 400:
            continue
        kind = str(e.get("change_kind") or "")
        target = e.get("target_principal")
        if not target:
            continue
        pk = resolve(target)
        ev = {"source": "audit", "audit_event_id": e.get("event_id"), "actor": e.get("actor"),
              "action": f"{e.get('service_name')}.{e.get('action_name')}", "event_time": t}
        added = [str(x).upper().replace(" ", "_") for x in _json_list(e.get("privileges_added"))]
        stype = str(e.get("securable_type") or "").upper()
        sec = e.get("securable")
        action = str(e.get("action_name") or "")
        if kind == "ADMIN_ADD":
            _esc1(ctx, sink, pk, "ACCOUNT_ADMIN" if stype == "ACCOUNT" or "accountadmin" in action.lower()
                  else "WORKSPACE_ADMIN", t, ev)
        elif kind == "GROUP_ADD" and sec and str(sec).split("/")[-1] in (ADMINS_GROUP, admins_k):
            _esc1(ctx, sink, pk, "WORKSPACE_ADMIN", t, ev)
        elif kind in ("GRANT", "OWNER_CHANGE") and stype in ("CATALOG", "SCHEMA") and sec:
            privs = ["OWNER"] if kind == "OWNER_CHANGE" else [p for p in added if p in ESC_UC_PRIVS]
            for priv in privs:
                _esc2(ctx, sink, pk, stype, sec, priv, t, ev, target)
        elif kind == "OWNER_CHANGE" and stype == "METASTORE":
            _esc1(ctx, sink, pk, "METASTORE_ADMIN", t, ev)
        elif kind == "ACL_CHANGE" and sec and any(p in ("CAN_MANAGE", "MANAGE") for p in added):
            ot = ESC_WS_TYPES.get(stype.lower()) or ESC_WS_TYPES.get(str(e.get("service_name") or "").lower())
            if ot:
                _esc2(ctx, sink, pk, ot, sec, "CAN_MANAGE", t, ev, target)


def _esc1(ctx: Ctx, sink: FindingSink, pk: str, kind: str, t: _dt.datetime, ev: dict) -> None:
    p = ctx.principal(pk)
    sec = ctx.params.workspace_id if kind == "WORKSPACE_ADMIN" else (
        ctx.params.metastore_id if kind == "METASTORE_ADMIN" else "account")
    stype = {"WORKSPACE_ADMIN": "WORKSPACE", "METASTORE_ADMIN": "METASTORE", "ACCOUNT_ADMIN": "ACCOUNT"}[kind]
    gpath = ctx.path_to(pk, group_key(ADMINS_GROUP)) if kind == "WORKSPACE_ADMIN" else None
    action = ("group_member_remove", json.dumps({"group": (gpath or [ADMINS_GROUP])[0], "principal_key": pk})) \
        if kind == "WORKSPACE_ADMIN" else review(f"SEC-ESC-001:{pk}:{kind}", f"Confirm the {kind} grant")
    sink.add("SEC-ESC-001", principal_key=pk, securable_type=stype, securable=sec, privilege=kind,
             title=f"{p.get('display_name') or p.get('name') or pk} became {kind.replace('_', ' ').lower()} on "
                   f"{t.strftime('%Y-%m-%d %H:%M')} UTC",
             path=permission_path(p, gpath, admin=kind.replace("_", " ").lower()),
             evidence={**ev, "detected_window_days": ctx.params.escalation_days},
             recommendation="Confirm the change was approved (ticket / break-glass record); if not, remove the role "
                            "and investigate the actor.",
             action=action)


def _esc2(ctx: Ctx, sink: FindingSink, pk: str, stype: str, sec: str, priv: str, t: _dt.datetime, ev: dict,
          principal_name: Optional[str]) -> None:
    p = ctx.principal(pk)
    grantee = principal_name or p.get("name") or pk
    if stype in ("CATALOG", "SCHEMA"):
        action = ("uc_transfer_owner", json.dumps({"securable_type": stype, "securable_full_name": sec,
                                                   "new_owner": None})) if priv == "OWNER" else \
            uc_revoke(stype, sec, grantee, [priv])
    else:
        action = ("ws_acl_remove", json.dumps({"object_type": stype, "object_id": sec, "principal": grantee,
                                               "permission_level": priv}))
    who = p.get("display_name") or grantee
    sink.add("SEC-ESC-002", principal_key=pk, securable_type=stype, securable=sec, privilege=priv,
             title=f"{who} gained {priv} on {stype.lower()} {sec} on {t.strftime('%Y-%m-%d %H:%M')} UTC",
             path=permission_path(p, grant={"privilege": priv, "securable_type": stype, "securable": sec}),
             evidence={**ev, "detected_window_days": ctx.params.escalation_days},
             recommendation="Verify the grant was requested and approved; revoke it if not.",
             action=action)


def carry_first_seen(findings: list[dict], previous: dict[str, Any], now: _dt.datetime) -> list[dict]:
    """first_seen_at from the previous run's table (by finding_id), else now; last_seen_at = now."""
    for f in findings:
        f["first_seen_at"] = _aware(previous.get(f["finding_id"])) or now
        f["last_seen_at"] = now
    return findings


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule_id"],
                                           f.get("principal_key") or "", f.get("securable") or ""))


# ───────────────────────────────────────────────────────────────── privileged identities / capabilities ──
@dataclass
class Holding:
    """One privilege a principal holds directly (before group expansion)."""
    principal_key: str
    kind: str              # privilege_kind or capability
    target_type: str
    target: str
    detail: str            # e.g. "ALL_PRIVILEGES on CATALOG x"
    is_sandbox: bool = False


def expand_holdings(ctx: Ctx, holdings: list[Holding]) -> list[dict]:
    """Direct holdings → rows per principal incl. group members (broad groups: see module docstring)."""
    direct: list[dict] = []
    for h in holdings:
        direct.append({"principal_key": h.principal_key, "kind": h.kind, "target_type": h.target_type,
                       "target": h.target, "source": "direct", "path": [ctx.name(h.principal_key), h.detail],
                       "is_sandbox": h.is_sandbox, "via_broad": False})
    by_group: dict[str, list[Holding]] = {}
    for h in holdings:
        if ctx.ptype(h.principal_key) == GROUP:
            by_group.setdefault(h.principal_key, []).append(h)
    expanded: list[dict] = []
    # non-broad groups → every transitive member
    for gk, hs in by_group.items():
        if gk in ctx.broad:
            continue
        for m in ctx.members.get(gk, []):
            path = _json_list(m["path"])
            for h in hs:
                expanded.append({"principal_key": m["member_key"], "kind": h.kind, "target_type": h.target_type,
                                 "target": h.target, "source": f"via group {path[0] if path else gk.split(':', 1)[1]}",
                                 "path": [ctx.name(m["member_key"])] + [f"group {g}" for g in path] + [h.detail],
                                 "is_sandbox": h.is_sandbox, "via_broad": False})
    rows = direct + expanded
    # broad groups → only members that already hold something through a non-broad route
    holders = {r["principal_key"] for r in rows if ctx.ptype(r["principal_key"]) != GROUP}
    for gk, hs in by_group.items():
        if gk not in ctx.broad:
            continue
        gname = gk.split(":", 1)[1]
        if gname in (ACCOUNT_USERS,):
            members = [k for k in holders]
        elif gname == USERS_GROUP and not ctx.members.get(gk):
            members = [k for k in holders]
        else:
            members = [m["member_key"] for m in ctx.members.get(gk, []) if m["member_key"] in holders]
        for mk in members:
            for h in hs:
                rows.append({"principal_key": mk, "kind": h.kind, "target_type": h.target_type, "target": h.target,
                             "source": f"via group {gname}", "path": [ctx.name(mk), f"group {gname}", h.detail],
                             "is_sandbox": h.is_sandbox, "via_broad": True})
    return rows


PRIVILEGE_KINDS = ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER", "METASTORE_PRIVILEGE",
                   "MANAGE_GRANT", "ALL_PRIVILEGES_CATALOG", "WORKSPACE_OBJECT_MANAGE", "SECRET_SCOPE_MANAGE",
                   "TOKEN_ADMIN", "ENTITLEMENT_CLUSTER_CREATE")
CAPABILITIES = ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER", "GRANT_MANAGER",
                "SECRET_MANAGER", "JOB_MANAGER", "COMPUTE_CREATOR", "BILLING_READER", "AUDIT_READER",
                "TOKEN_CREATOR", "EXTERNAL_DATA_ADMIN", "PROD_DATA_WRITER")


def admin_holdings(ctx: Ctx) -> tuple[list[dict], list[dict]]:
    """Admin roles are already transitive in principals (is_*_admin) → direct rows with the group path."""
    prm = ctx.params
    admins_k = group_key(ADMINS_GROUP)
    rows = []
    for key, p in ctx.p.items():
        if p["principal_type"] == GROUP and key != admins_k and not p.get("is_workspace_admin") and \
                p.get("is_metastore_admin") is not True:
            continue
        if p.get("is_workspace_admin"):
            gpath = ctx.path_to(key, admins_k) if key != admins_k else []
            rows.append({"principal_key": key, "kind": "WORKSPACE_ADMIN", "target_type": "WORKSPACE",
                         "target": prm.workspace_id,
                         "source": f"via group {gpath[0]}" if gpath and len(gpath) > 1 else "direct",
                         "path": [ctx.name(key)] + [f"group {g}" for g in (gpath or [])] + ["workspace admin"],
                         "is_sandbox": False, "via_broad": False})
        if p.get("is_metastore_admin") is True:
            rows.append({"principal_key": key, "kind": "METASTORE_ADMIN", "target_type": "METASTORE",
                         "target": prm.metastore_id, "source": "direct (metastore owner)"
                         if p["principal_type"] != GROUP or p.get("source") == SRC_UC_ONLY else "direct",
                         "path": [ctx.name(key), "metastore owner"], "is_sandbox": False, "via_broad": False})
        if p.get("is_account_admin") is True:
            rows.append({"principal_key": key, "kind": "ACCOUNT_ADMIN", "target_type": "ACCOUNT", "target": "account",
                         "source": "direct", "path": [ctx.name(key), "account admin"], "is_sandbox": False,
                         "via_broad": False})
    return rows, []


def build_privileged(ctx: Ctx, holdings: list[Holding], grant_index: dict[tuple[str, str], dict]) -> list[dict]:
    """privileged_identities rows. grant_index[(principal_key, target)] = {granted_at, granted_by}."""
    rows, _ = admin_holdings(ctx)
    rows += expand_holdings(ctx, holdings)
    out: dict[str, dict] = {}
    for r in rows:
        key = sha1(r["principal_key"], r["kind"], r["target_type"], r["target"], r["source"], r["path"][-1])
        if key in out:
            continue
        p = ctx.principal(r["principal_key"])
        dormant = ctx.dormant(r["principal_key"]) if ctx.ptype(r["principal_key"]) != GROUP else None
        gi = grant_index.get((r["principal_key"], str(r["target"]))) or {}
        out[key] = {"priv_key": key, "principal_key": r["principal_key"], "principal_type": ctx.ptype(r["principal_key"]),
                    "principal_name": p.get("name") or r["principal_key"], "privilege_kind": r["kind"],
                    "target_type": r["target_type"], "target": r["target"], "source": r["source"],
                    "path": json.dumps(r["path"]),
                    "last_activity_at": ctx.last_seen(r["principal_key"]) if ctx.ptype(r["principal_key"]) != GROUP
                    else None,
                    "dormant_days": dormant, "granted_at": gi.get("granted_at"), "granted_by": gi.get("granted_by"),
                    "is_sandbox": bool(r["is_sandbox"]) or ctx.sandbox_principal(r["principal_key"])}
    return list(out.values())


def build_capabilities(ctx: Ctx, caps: list[Holding]) -> list[dict]:
    """principal_capabilities rows (principal_key, principal_type, principal_name, capability, source)."""
    rows, _ = admin_holdings(ctx)  # WORKSPACE_ADMIN / METASTORE_ADMIN / ACCOUNT_ADMIN are capabilities as well
    rows += expand_holdings(ctx, caps)
    out: dict[tuple[str, str, str], dict] = {}
    for r in rows:
        src_text = " → ".join(r["path"])
        k = (r["principal_key"], r["kind"], src_text)
        if k in out:
            continue
        p = ctx.principal(r["principal_key"])
        out[k] = {"principal_key": r["principal_key"], "principal_type": ctx.ptype(r["principal_key"]),
                  "principal_name": p.get("name") or r["principal_key"], "capability": r["kind"],
                  "source": src_text}
    return sorted(out.values(), key=lambda x: (x["principal_key"], x["capability"], x["source"]))


def prod_catalog(name: str, regex: str) -> bool:
    try:
        return bool(re.search(regex, name or ""))
    except re.error:
        return "prod" in (name or "").lower()
