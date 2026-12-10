"""Identity model for the security collector — pure Python (no Spark, no SDK), unit-tested offline.

Builds, from the workspace SCIM payloads (users, service principals, groups) and the metastore owner:
- the principal directory used to resolve any grantee string (UC grantee, ACL principal, audit actor)
- the transitive closure of workspace group membership (depth + path, cycle-safe)
- `principals` rows (contracts/data_contract.md → principals; derived columns are filled by analyze.py)

Principal keys: `USER:<userName lower>` · `GROUP:<displayName>` · `SP:<applicationId lower>` · `UNKNOWN:<grantee>`.
UC principals are exactly users (emails), service principals (application ids) and groups (names), so a grantee
that is not in this workspace's SCIM is typed by its form and marked `source = uc_grantee_only`; its `active`
state is unknown (NULL) — never guessed.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from typing import Any, Iterable, Optional

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
# The same patterns are valid Java regexes: collect.py embeds them through spark_io.sql_str (which doubles the
# backslashes for the SQL string literal), so Spark SQL RLIKE and Python resolve identically.
EMAIL_SQL_RE = EMAIL_RE.pattern
UUID_SQL_RE = UUID_RE.pattern

ADMINS_GROUP = "admins"
USERS_GROUP = "users"
ACCOUNT_USERS = "account users"
SYSTEM_GROUPS = (ACCOUNT_USERS, USERS_GROUP, ADMINS_GROUP)
# Databricks-internal principals that appear as UC owners/grantors (not a user, SP or group of this account).
INTERNAL_PRINCIPALS = frozenset({"System user"})

USER, GROUP, SP, UNKNOWN = "USER", "GROUP", "SERVICE_PRINCIPAL", "UNKNOWN"
KEY_PREFIX = {USER: "USER", GROUP: "GROUP", SP: "SP", UNKNOWN: "UNKNOWN"}

SRC_SCIM, SRC_UC_ONLY, SRC_SYSTEM = "workspace_scim", "uc_grantee_only", "system_group"

ENTITLEMENT_ORDER = ("workspace-access", "databricks-sql-access", "workspace-consume", "allow-cluster-create",
                     "allow-instance-pool-create")


# ───────────────────────────────────────────────────────────────── keys / hashing ──
def sha1(*parts: Any) -> str:
    """sha1 over '|'-joined parts (None → ''). Mirrors Spark `sha1(concat_ws('|', coalesce(p,'')…))`."""
    return hashlib.sha1("|".join("" if p is None else str(p) for p in parts).encode("utf-8")).hexdigest()


def user_key(user_name: str) -> str:
    return f"USER:{str(user_name).strip().lower()}"


def sp_key(application_id: str) -> str:
    return f"SP:{str(application_id).strip().lower()}"


def group_key(name: str) -> str:
    return f"GROUP:{str(name).strip()}"


def unknown_key(grantee: Any) -> str:
    return f"UNKNOWN:{'' if grantee is None else str(grantee)}"


def principal_type_of_key(key: str) -> str:
    prefix = key.split(":", 1)[0]
    return {"USER": USER, "GROUP": GROUP, "SP": SP}.get(prefix, UNKNOWN)


# ───────────────────────────────────────────────────────────────── directory ──
class Directory:
    """Lookup of every identity known to this workspace (SCIM) + system groups + discovered UC-only grantees.

    `lookup` maps a lower-cased match string → (principal_key, principal_type, source). Users match on userName,
    service principals on applicationId (and SCIM id), groups on displayName.
    """

    def __init__(self) -> None:
        self.lookup: dict[str, tuple[str, str, str]] = {}
        self.by_scim_id: dict[str, str] = {}
        self.principals: dict[str, dict] = {}

    def add(self, match: str, key: str, ptype: str, source: str) -> None:
        if match is None:
            return
        self.lookup.setdefault(str(match).strip().lower(), (key, ptype, source))

    def resolve(self, grantee: Any) -> tuple[str, str, str]:
        """grantee string (UC grantee, ACL principal, audit actor) → (principal_key, principal_type, source)."""
        return resolve_grantee(grantee, self.lookup)


def resolve_grantee(grantee: Any, lookup: dict[str, tuple[str, str, str]]) -> tuple[str, str, str]:
    """Resolve a grantee against the directory, then by form. Pure; mirrored by `resolution_sql` in collect.py.

    1. known to this workspace (SCIM user / SP / group, system group, internal principal) → that principal
    2. e-mail → USER (uc_grantee_only)     3. UUID → SERVICE_PRINCIPAL (uc_grantee_only)
    4. empty → UNKNOWN                      5. anything else → GROUP (uc_grantee_only: an account group)
    """
    if grantee is None or not str(grantee).strip():
        return unknown_key(grantee), UNKNOWN, SRC_UC_ONLY
    g = str(grantee).strip()
    hit = lookup.get(g.lower())
    if hit:
        return hit
    if g in INTERNAL_PRINCIPALS:
        return unknown_key(g), UNKNOWN, SRC_SYSTEM
    if EMAIL_RE.match(g):
        return user_key(g), USER, SRC_UC_ONLY
    if UUID_RE.match(g):
        return sp_key(g), SP, SRC_UC_ONLY
    return group_key(g), GROUP, SRC_UC_ONLY


# ───────────────────────────────────────────────────────────────── SCIM parsing ──
def _ref_type(member: dict) -> Optional[str]:
    ref = str(member.get("$ref") or "")
    head = ref.split("/", 1)[0].lower()
    if head.startswith("user"):
        return USER
    if head.startswith("serviceprincipal"):
        return SP
    if head.startswith("group"):
        return GROUP
    return None


def _entitlement_values(obj: dict) -> list[str]:
    return [e.get("value") for e in (obj.get("entitlements") or []) if e.get("value")]


def build_directory(users: list[dict], sps: list[dict], groups: list[dict],
                    extra_grantees: Iterable[str] = ()) -> Directory:
    """Directory from raw SCIM resources. `extra_grantees` (strings seen in UC grants / ACLs) are added as
    uc_grantee_only principals so every key has a principals row."""
    d = Directory()
    for u in users:
        name = u.get("userName")
        if not name:
            continue
        key = user_key(name)
        d.add(name, key, USER, SRC_SCIM)
        if u.get("id"):
            d.by_scim_id[str(u["id"])] = key
        d.principals[key] = {
            "principal_key": key, "principal_type": USER, "scim_id": str(u.get("id")) if u.get("id") else None,
            "name": str(name).lower(), "display_name": u.get("displayName") or name, "application_id": None,
            "active": bool(u.get("active", True)), "source": SRC_SCIM, "_direct_entitlements": _entitlement_values(u),
        }
    for s in sps:
        app_id = s.get("applicationId")
        if not app_id:
            continue
        key = sp_key(app_id)
        d.add(app_id, key, SP, SRC_SCIM)
        if s.get("id"):
            d.by_scim_id[str(s["id"])] = key
        d.principals[key] = {
            "principal_key": key, "principal_type": SP, "scim_id": str(s.get("id")) if s.get("id") else None,
            "name": str(app_id).lower(), "display_name": s.get("displayName") or app_id,
            "application_id": str(app_id).lower(), "active": bool(s.get("active", True)), "source": SRC_SCIM,
            "_direct_entitlements": _entitlement_values(s),
        }
    for g in groups:
        name = g.get("displayName")
        if not name:
            continue
        key = group_key(name)
        d.add(name, key, GROUP, SRC_SYSTEM if name in SYSTEM_GROUPS else SRC_SCIM)
        if g.get("id"):
            d.by_scim_id[str(g["id"])] = key
        d.principals[key] = {
            "principal_key": key, "principal_type": GROUP, "scim_id": str(g.get("id")) if g.get("id") else None,
            "name": name, "display_name": name, "application_id": None, "active": True,
            "source": SRC_SYSTEM if name in SYSTEM_GROUPS else SRC_SCIM,
            "_direct_entitlements": _entitlement_values(g),
        }
    # system groups that are not workspace SCIM objects (`account users` is account-level)
    for name in SYSTEM_GROUPS:
        key = group_key(name)
        d.add(name, key, GROUP, SRC_SYSTEM)
        if key not in d.principals:
            d.principals[key] = {
                "principal_key": key, "principal_type": GROUP, "scim_id": None, "name": name, "display_name": name,
                "application_id": None, "active": True, "source": SRC_SYSTEM, "_direct_entitlements": [],
            }
    for name in INTERNAL_PRINCIPALS:
        d.add(name, unknown_key(name), UNKNOWN, SRC_SYSTEM)
    for g in extra_grantees:
        add_discovered(d, g)
    return d


def add_discovered(d: Directory, grantee: Any) -> str:
    """Add a grantee seen in UC / ACLs that SCIM does not know (uc_grantee_only). Returns its key."""
    key, ptype, source = d.resolve(grantee)
    if key not in d.principals:
        g = "" if grantee is None else str(grantee).strip()
        d.principals[key] = {
            "principal_key": key, "principal_type": ptype, "scim_id": None,
            "name": g.lower() if ptype in (USER, SP) else g,
            "display_name": g if g not in INTERNAL_PRINCIPALS else f"{g} (Databricks-internal)",
            "application_id": g.lower() if ptype == SP else None,
            "active": None if source == SRC_UC_ONLY and ptype in (USER, SP) else True if ptype == GROUP else None,
            "source": source, "_direct_entitlements": [],
        }
    return key


def direct_edges(groups: list[dict], d: Directory) -> dict[str, list[tuple[str, str]]]:
    """group_key → [(member_key, member_type)] from SCIM `members` (users, SPs, nested groups)."""
    edges: dict[str, list[tuple[str, str]]] = {}
    for g in groups:
        name = g.get("displayName")
        if not name:
            continue
        gk = group_key(name)
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for m in g.get("members") or []:
            mid = str(m.get("value") or "")
            mk = d.by_scim_id.get(mid)
            mtype = _ref_type(m)
            if mk is None:
                # member not returned by SCIM listings (e.g. account group nested but not assigned) — keep by display
                disp = m.get("display") or mid
                if mtype == GROUP:
                    mk = group_key(disp)
                elif mtype == SP:
                    mk = unknown_key(f"sp-scim-{mid}")
                    mtype = SP
                else:
                    mk = unknown_key(f"scim-{mid}")
                    mtype = mtype or UNKNOWN
            else:
                mtype = principal_type_of_key(mk)
            if mk not in seen:
                seen.add(mk)
                out.append((mk, mtype))
        edges[gk] = out
    return edges


# ───────────────────────────────────────────────────────────────── group closure ──
def group_closure(edges: dict[str, list[tuple[str, str]]]) -> list[dict]:
    """Transitive closure of group membership. Cycle-safe BFS per group; shortest path wins.

    Returns rows {group_key, member_key, member_type, depth, path} where path = group names from the member's
    direct parent up to the group (len(path) == depth). A group never contains itself (cycles are cut).
    """
    rows: list[dict] = []
    for root in edges:
        best: dict[str, tuple[int, list[str], str]] = {}
        queue: deque[tuple[str, list[str]]] = deque([(root, [root])])  # (group, chain root→group)
        visited_groups = {root}
        while queue:
            gk, chain = queue.popleft()
            for mk, mtype in edges.get(gk, []):
                if mk == root:
                    continue  # cycle back to the root
                depth = len(chain)
                # path from member up to root: reverse of chain (chain is root → … → direct parent)
                path = [c.split(":", 1)[1] for c in reversed(chain)]
                if mk not in best or depth < best[mk][0]:
                    best[mk] = (depth, path, mtype)
                if mtype == GROUP and mk in edges and mk not in visited_groups:
                    visited_groups.add(mk)
                    queue.append((mk, chain + [mk]))
        for mk, (depth, path, mtype) in best.items():
            rows.append({"group_key": root, "group_name": root.split(":", 1)[1], "member_key": mk,
                         "member_type": mtype, "depth": depth, "path": path})
    rows.sort(key=lambda r: (r["group_key"], r["depth"], r["member_key"]))
    return rows


def memberships(closure: list[dict]) -> dict[str, list[dict]]:
    """member_key → closure rows (the groups it belongs to, transitively)."""
    out: dict[str, list[dict]] = {}
    for r in closure:
        out.setdefault(r["member_key"], []).append(r)
    return out


def transitive_member_counts(closure: list[dict]) -> dict[str, int]:
    """group_key → number of distinct non-group members (users + SPs), transitively."""
    out: dict[str, int] = {}
    for r in closure:
        if r["member_type"] != GROUP:
            out[r["group_key"]] = out.get(r["group_key"], 0) + 1
    return out


def broad_group_keys(closure: list[dict], min_members: int) -> set[str]:
    """`account users`, `users` and every workspace group with > min_members transitive members."""
    keys = {group_key(ACCOUNT_USERS), group_key(USERS_GROUP)}
    for gk, n in transitive_member_counts(closure).items():
        if n > min_members:
            keys.add(gk)
    return keys


# ───────────────────────────────────────────────────────────────── principals rows ──
def effective_entitlements(key: str, direct: list[str], member_of: list[dict],
                           group_entitlements: dict[str, list[str]]) -> list[dict]:
    """Direct + group-inherited entitlements: [{"value", "via": group name | None}] (stable order)."""
    out: list[dict] = []
    seen: set[tuple[str, Optional[str]]] = set()
    for v in direct:
        if (v, None) not in seen:
            seen.add((v, None))
            out.append({"value": v, "via": None})
    for r in sorted(member_of, key=lambda x: (x["depth"], x["group_name"])):
        for v in group_entitlements.get(r["group_key"], []):
            if (v, r["group_name"]) not in seen:
                seen.add((v, r["group_name"]))
                out.append({"value": v, "via": r["group_name"]})
    rank = {v: i for i, v in enumerate(ENTITLEMENT_ORDER)}
    out.sort(key=lambda e: (rank.get(e["value"], 99), e["value"], e["via"] or ""))
    return out


def metastore_admin_flags(d: Directory, closure: list[dict], metastore_owner: Optional[str]
                          ) -> tuple[dict[str, Optional[bool]], dict]:
    """principal_key → is_metastore_admin (True / False / None = unknown) + a coverage note.

    Owner = a user/SP → only that principal is True, everyone else False. Owner = a workspace group → the group
    and its transitive members are True. Owner = an account group this workspace cannot expand → the group is
    True and every other principal is NULL (unknown), never False.
    """
    flags: dict[str, Optional[bool]] = {}
    if not metastore_owner:
        return {k: None for k in d.principals}, {"owner": None, "expandable": False}
    okey, otype, osource = d.resolve(metastore_owner)
    expandable = otype != GROUP or any(r["group_key"] == okey for r in closure) or osource != SRC_UC_ONLY
    members = {r["member_key"] for r in closure if r["group_key"] == okey}
    for k in d.principals:
        if k == okey or k in members:
            flags[k] = True
        else:
            flags[k] = False if expandable else None
    return flags, {"owner": metastore_owner, "owner_key": okey, "expandable": bool(expandable),
                   "members_known": len(members)}


def principal_rows(d: Directory, closure: list[dict], metastore_owner: Optional[str]) -> tuple[list[dict], dict]:
    """principals rows (collector columns; derived columns stay NULL until analyze.py)."""
    if metastore_owner:
        add_discovered(d, metastore_owner)
    member_of = memberships(closure)
    group_ent = {k: p["_direct_entitlements"] for k, p in d.principals.items() if p["principal_type"] == GROUP}
    admins_key = group_key(ADMINS_GROUP)
    admin_members = {r["member_key"] for r in closure if r["group_key"] == admins_key}
    ms_flags, ms_note = metastore_admin_flags(d, closure, metastore_owner)
    rows = []
    for k, p in sorted(d.principals.items()):
        groups_of = member_of.get(k, [])
        ents = effective_entitlements(k, p["_direct_entitlements"], groups_of, group_ent)
        rows.append({
            "principal_key": k, "principal_type": p["principal_type"], "scim_id": p["scim_id"], "name": p["name"],
            "display_name": p["display_name"], "application_id": p["application_id"], "active": p["active"],
            "source": p["source"], "entitlements": json.dumps(ents),
            "is_workspace_admin": k == admins_key or k in admin_members,
            "is_metastore_admin": ms_flags.get(k),
            "is_account_admin": None,
            "group_count": len({r["group_key"] for r in groups_of}),
            "direct_grant_count": None, "owned_object_count": None, "privilege_tier": None,
            "last_activity_at": None, "dormant_days": None, "risk_score": None,
        })
    return rows, ms_note


def group_member_rows(closure: list[dict], d: Directory) -> list[dict]:
    """group_members rows (contract columns except collected_at)."""
    out = []
    for r in closure:
        p = d.principals.get(r["member_key"], {})
        out.append({"group_key": r["group_key"], "group_name": r["group_name"], "member_key": r["member_key"],
                    "member_type": r["member_type"],
                    "member_name": p.get("name") or r["member_key"].split(":", 1)[1],
                    "depth": r["depth"], "path": json.dumps(r["path"])})
    return out


def lookup_rows(d: Directory) -> list[dict]:
    """The directory lookup as rows (match_key, principal_key, principal_type, source) for a Spark join."""
    return [{"match_key": m, "principal_key": k, "principal_type": t, "source": s} for m, (k, t, s) in d.lookup.items()]
