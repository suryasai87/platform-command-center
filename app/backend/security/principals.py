"""Principals (list + 360° detail) and privileged identities."""
from __future__ import annotations


from backend.core import reader
from backend.core.errors import BadRequest, NotFound
from backend.core.jsonutil import clean, loads
from backend.security import findings, sod, sqlq, state
from backend.security.common import (ACCOUNT_USERS, ADMIN_KINDS, USERS, aligned, dormant_threshold, group_key,
                                     normalize_path, step, with_notes)
from backend.security.sqlq import And, Cmp, Eq, In, InLower, Not, Null, Or, Order, Search

TYPES = {"USER": "USER", "USERS": "USER", "GROUP": "GROUP", "GROUPS": "GROUP", "SP": "SERVICE_PRINCIPAL",
         "SERVICE_PRINCIPAL": "SERVICE_PRINCIPAL", "SERVICE_PRINCIPALS": "SERVICE_PRINCIPAL", "UNKNOWN": "UNKNOWN"}
TIERS = ("admin", "owner", "manage", "elevated", "standard")
PRINCIPAL_SORTS = {
    "risk_score": [Order("risk_score"), Order("name")],
    "name": [Order("name"), Order("principal_key")],
    "display_name": [Order("display_name"), Order("principal_key")],
    "principal_type": [Order("principal_type"), Order("name")],
    "privilege_tier": [Order("privilege_tier", rank=sqlq.TIER_RANK), Order("name")],
    "dormant_days": [Order("dormant_days"), Order("name")],
    "last_activity_at": [Order("last_activity_at"), Order("name")],
    "group_count": [Order("group_count"), Order("name")],
    "direct_grant_count": [Order("direct_grant_count"), Order("name")],
}
PRIV_SORTS = {
    "principal_name": [Order("principal_name"), Order("privilege_kind"), Order("priv_key"), Order("path")],
    "privilege_kind": [Order("privilege_kind"), Order("principal_name"), Order("priv_key"), Order("path")],
    "dormant_days": [Order("dormant_days"), Order("principal_name"), Order("priv_key"), Order("path")],
    "last_activity_at": [Order("last_activity_at"), Order("priv_key"), Order("path")],
    "granted_at": [Order("granted_at"), Order("priv_key"), Order("path")],
}


def _types(value: str | None) -> list[str]:
    out = []
    for v in (value or "").split(","):
        v = v.strip().upper()
        if not v:
            continue
        if v not in TYPES:
            raise BadRequest(f"unknown principal type {v!r} (USER, GROUP, SERVICE_PRINCIPAL, UNKNOWN)", code="invalid_filter")
        out.append(TYPES[v])
    return sorted(set(out))


def _admin_cond() -> sqlq.Cond:
    return Or(Eq("is_workspace_admin", True), Eq("is_metastore_admin", True), Eq("is_account_admin", True))


def _dormant_cond(days: int) -> sqlq.Cond:
    """dormant ≥ days, or never seen in the activity window (NULL) for identities that can be active."""
    return Or(Cmp("dormant_days", ">=", int(days)), And(Null("dormant_days"), Not(Eq("principal_type", "GROUP"))))


def decode_principal(row: dict) -> dict:
    out = dict(row)
    if isinstance(out.get("entitlements"), str):
        out["entitlements"] = loads(out["entitlements"], [])
    return out


def list_principals(*, q: str | None = None, type: str | None = None, tier: str | None = None,
                    active: bool | None = None, admin: bool | None = None, dormant_days_gte: int | None = None,
                    source: str | None = None, limit: int = 100, offset: int = 0,
                    sort: str | None = None) -> tuple[dict, reader.ReadResult]:
    parts: list[sqlq.Cond] = []
    if q and q.strip():
        parts.append(Search(("name", "display_name", "principal_key", "application_id"), q.strip()[:200]))
    types = _types(type)
    if types:
        parts.append(In("principal_type", types))
    tiers = [t.strip().lower() for t in (tier or "").split(",") if t.strip()]
    if any(t not in TIERS for t in tiers):
        raise BadRequest(f"unknown privilege tier in {tier!r} (one of {', '.join(TIERS)})", code="invalid_filter")
    if tiers:
        parts.append(In("privilege_tier", tiers))
    if active is not None:
        parts.append(Eq("active", bool(active)))
    if admin is not None:
        parts.append(_admin_cond() if admin else Not(_admin_cond()))
    if dormant_days_gte is not None:
        parts.append(_dormant_cond(max(0, int(dormant_days_gte))))
    if source:
        parts.append(In("source", [s.strip() for s in source.split(",") if s.strip()]))
    order = sqlq.parse_sort(sort, PRINCIPAL_SORTS, "-risk_score")
    rows, total, facets, res = sqlq.page("principals", "principals", cond=And(*parts), order=order,
                                         limit=sqlq.clamp_limit(limit), offset=sqlq.clamp_offset(offset),
                                         facets=("principal_type", "privilege_tier", "source"))
    return {"items": [decode_principal(r) for r in rows], "total": total, "facets": facets}, res


def get_principal(principal_key: str) -> tuple[dict, reader.ReadResult]:
    res = reader.read_table("principals", where={"principal_key": principal_key}, limit=1)
    if not res.rows:
        where = "the synthetic estate" if res.source == "synthetic" else f"the {res.source} tier"
        raise NotFound(f"principal {principal_key!r} not found in {where}", code="principal_not_found",
                       extra={"source": res.source, "degraded_reason": res.degraded_reason})
    return decode_principal(res.rows[0]), res


def memberships(principal: dict, base: reader.ReadResult, gm: reader.ReadResult | None = None
                ) -> tuple[list[dict], reader.ReadResult, str | None]:
    """Transitive groups of a principal + the implicit system groups (``account users`` for every account
    principal, ``users`` for every workspace user / service principal)."""
    key = principal["principal_key"]
    if gm is None:
        gm = reader.read_table("group_members", where={"member_key": key},
                               columns=["group_key", "group_name", "depth", "path", "collected_at"],
                               order_by="depth, group_name")
    rows, note = aligned(base, gm, "group_members")
    groups = [{"group_key": r["group_key"], "group_name": r["group_name"], "depth": r.get("depth"),
               "path": loads(r.get("path"), [r["group_name"]]) or [r["group_name"]], "implicit": False}
              for r in rows]
    have = {g["group_key"] for g in groups}
    ptype = principal.get("principal_type")
    if ptype in ("USER", "SERVICE_PRINCIPAL"):
        if group_key(ACCOUNT_USERS) not in have:
            groups.append({"group_key": group_key(ACCOUNT_USERS), "group_name": ACCOUNT_USERS, "depth": 1,
                           "path": [ACCOUNT_USERS], "implicit": True,
                           "note": "implicit: every account user and service principal"})
        if principal.get("source") == "workspace_scim" and group_key(USERS) not in have:
            groups.append({"group_key": group_key(USERS), "group_name": USERS, "depth": 1, "path": [USERS],
                           "implicit": True, "note": "implicit: every user and service principal of this workspace"})
    return groups, gm, note


def _entitlements(principal: dict) -> list[dict]:
    ents = principal.get("entitlements") or []
    out = []
    for e in ents if isinstance(ents, list) else []:
        if isinstance(e, dict) and e.get("value"):
            out.append({"value": e["value"], "via": e.get("via")})
        elif isinstance(e, str):
            out.append({"value": e, "via": None})
    return out


def _admin_roles(principal: dict, priv_rows: list[dict]) -> list[dict]:
    out = [{"kind": r["privilege_kind"], "source": r.get("source"), "target": r.get("target"),
            "path": normalize_path(r.get("path"))} for r in priv_rows if r.get("privilege_kind") in ADMIN_KINDS]
    kinds = {r["kind"] for r in out}
    name = principal.get("display_name") or principal.get("name")
    flags = (("WORKSPACE_ADMIN", "is_workspace_admin", "workspace admin"),
             ("METASTORE_ADMIN", "is_metastore_admin", "metastore admin"),
             ("ACCOUNT_ADMIN", "is_account_admin", "account admin"))
    for kind, col, label in flags:
        if principal.get(col) is True and kind not in kinds:
            out.append({"kind": kind, "source": "principals flag", "target": None,
                        "path": [step("principal", str(name)), step("admin", label)]})
    return out


def detail(principal_key: str) -> tuple[dict, reader.ReadResult]:
    """Principal 360 — every read in ONE concurrent round (the name used for event matching comes from the key)."""
    name = principal_key.split(":", 1)[1] if ":" in principal_key else principal_key
    out = reader.parallel({
        "principal": lambda: reader.read_table("principals", where={"principal_key": principal_key}, limit=1),
        "gm": lambda: reader.read_table("group_members", where={"member_key": principal_key},
                                        columns=["group_key", "group_name", "depth", "path", "collected_at"],
                                        order_by="depth, group_name"),
        "priv": lambda: reader.read_table("privileged_identities", where={"principal_key": principal_key},
                                          order_by="privilege_kind, target"),
        "caps": lambda: reader.read_table("principal_capabilities", where={"principal_key": principal_key},
                                          columns=["capability", "source"], order_by="capability, source"),
        "owned_uc": lambda: sqlq.select("principal.owned_uc", "uc_grants",
                                        cond=And(Eq("principal_key", principal_key), Eq("is_ownership", True)),
                                        order=[Order("securable_type"), Order("securable_full_name")], limit=200,
                                        columns=["securable_type", "securable_full_name", "is_sandbox"]),
        "owned_ws": lambda: sqlq.select("principal.owned_ws", "workspace_acls",
                                        cond=And(Eq("principal_key", principal_key), Eq("permission_level", "IS_OWNER")),
                                        order=[Order("object_type"), Order("object_name")], limit=200,
                                        columns=["object_type", "object_id", "object_name"]),
        "findings": lambda: findings.list_findings(principal_key=principal_key, status="all", limit=200),
        "activity": lambda: reader.read_table("activity", where={"principal_key": principal_key}, limit=1),
        "changes": lambda: sqlq.select("principal.changes", "perm_changes", cond=Eq("principal_key", principal_key),
                                       order=[Order("detected_at", True), Order("change_id")], limit=50),
        "events": lambda: sqlq.select("principal.events", "privilege_events",
                                      cond=Or(InLower("target_principal", [name, principal_key]),
                                              InLower("actor", [name])),
                                      order=[Order("event_time", True), Order("event_id")], limit=50),
        "alerts": lambda: reader.read_sql(
            "sec.principal.alerts",
            pg_sql="SELECT alert_id, category, rule_id, severity, title, resource_type, resource, privilege, status, "
                   "detected_at, event_time, is_sandbox FROM alert WHERE (lower(identity) = lower(%(n)s) OR "
                   "identity = %(k)s) AND status IN ('open', 'acknowledged', 'in_review', 'remediating') "
                   "ORDER BY detected_at DESC LIMIT 50",
            wh_sql=None, params={"n": name, "k": principal_key}, fixture=[]),
    }, max_workers=11)
    base: reader.ReadResult = out["principal"]
    if not base.rows:
        where = "the synthetic estate" if base.source == "synthetic" else f"the {base.source} tier"
        raise NotFound(f"principal {principal_key!r} not found in {where}", code="principal_not_found",
                       extra={"source": base.source, "degraded_reason": base.degraded_reason})
    principal = decode_principal(base.rows[0])
    out["groups"] = memberships(principal, base, gm=out["gm"])
    groups, gm_res, gm_note = out["groups"]
    notes: list[str | None] = [gm_note]
    used: list[reader.ReadResult] = [gm_res] if gm_note is None else []

    def real(key: str, what: str) -> list[dict]:
        rows, note = aligned(base, out[key], what)
        notes.append(note)
        if note is None:
            used.append(out[key])
        return rows

    priv_rows = real("priv", "privileged_identities")
    caps = real("caps", "principal_capabilities")
    owned = [{"type": r["securable_type"], "name": r["securable_full_name"], "domain": "uc",
              "is_sandbox": r.get("is_sandbox")} for r in real("owned_uc", "uc_grants")]
    owned += [{"type": r["object_type"], "name": r.get("object_name") or r["object_id"], "object_id": r["object_id"],
               "domain": "workspace"} for r in real("owned_ws", "workspace_acls")]
    f_data, f_res = out["findings"]
    f_rows = f_data["items"]
    if f_res.source == "synthetic" and base.source != "synthetic":
        f_rows = [f for f in f_rows if f.get("source") == "sod_engine"]
        notes.append("risk_findings not available on a live tier — collector findings omitted")
    act = real("activity", "activity")
    changes = [{**r, "kind": "snapshot_diff", "at": r.get("detected_at")} for r in real("changes", "perm_changes")]
    events = [{**r, "kind": "audit_event", "at": r.get("event_time"),
               "privileges_added": loads(r.get("privileges_added"), []),
               "privileges_removed": loads(r.get("privileges_removed"), []),
               "request_params": loads(r.get("request_params"), {})} for r in real("events", "privilege_events")]
    recent = sorted(changes + events, key=lambda r: str(r.get("at") or ""), reverse=True)[:50]
    alerts_res: reader.ReadResult = out["alerts"]
    sod_rows = [f for f in f_rows if f.get("category") == "SOD_VIOLATION"]
    viols = [{"rule_id": (f.get("evidence") or {}).get("sod_rule_id"), "rule_name": f["title"].split(": ", 1)[-1],
              "severity": f["severity"], "principal_key": f["principal_key"], "principal_name": f["principal_name"],
              "capability_a": (f.get("evidence") or {}).get("capability_a"),
              "source_a": (f.get("evidence") or {}).get("source_a"),
              "capability_b": (f.get("evidence") or {}).get("capability_b"),
              "source_b": (f.get("evidence") or {}).get("source_b"), "finding_id": f["finding_id"],
              "state": f.get("state")} for f in sod_rows]
    data = {
        "principal": principal,
        "groups": groups,
        "entitlements": _entitlements(principal),
        "admin_roles": _admin_roles(principal, priv_rows),
        "account_admin": ("unknown — needs the account-level API" if principal.get("is_account_admin") is None
                          else "yes" if principal.get("is_account_admin") else "no"),
        "privileged": [{**r, "path": normalize_path(r.get("path"))} for r in priv_rows],
        "capabilities": [{"capability": r["capability"], "source": r.get("source")} for r in caps],
        "owned": owned,
        "findings": f_rows,
        "sod_violations": viols,
        "activity": act[0] if act else None,
        "recent_changes": clean(recent),
        "open_alerts": alerts_res.rows if alerts_res.source == "lakebase" else [],
        "access_url": f"/api/security/principals/{principal_key}/access",
    }
    if alerts_res.source != "lakebase":
        notes.append(f"open alerts unavailable (app store: {alerts_res.degraded_reason or 'no data'})")
    return data, with_notes(reader.combine(base, *used), *notes)


def empty_detail() -> dict:
    return {"principal": None, "groups": [], "entitlements": [], "admin_roles": [], "capabilities": [], "owned": [],
            "findings": [], "sod_violations": [], "activity": None, "recent_changes": [], "open_alerts": []}


# ---------------------------------------------------------------------------------------------- privileged

def list_privileged(*, kind: str | None = None, dormant: bool | None = None, q: str | None = None,
                    sandbox: bool | None = None, principal_type: str | None = None, limit: int = 100,
                    offset: int = 0, sort: str | None = None) -> tuple[dict, reader.ReadResult]:
    parts: list[sqlq.Cond] = []
    kinds = [k.strip().upper() for k in (kind or "").split(",") if k.strip()]
    if kinds:
        parts.append(In("privilege_kind", kinds))
    threshold = dormant_threshold()
    if dormant is not None:
        parts.append(_dormant_cond(threshold) if dormant else Not(_dormant_cond(threshold)))
    if q and q.strip():
        parts.append(Search(("principal_name", "target", "source", "principal_key"), q.strip()[:200]))
    if sandbox is not None:
        parts.append(Eq("is_sandbox", bool(sandbox)))
    types = _types(principal_type)
    if types:
        parts.append(In("principal_type", types))
    order = sqlq.parse_sort(sort, PRIV_SORTS, "privilege_kind")
    rows, total, facets, res = sqlq.page("privileged", "privileged_identities", cond=And(*parts), order=order,
                                         limit=sqlq.clamp_limit(limit), offset=sqlq.clamp_offset(offset),
                                         facets=("privilege_kind", "principal_type"))
    items = [{**r, "path": normalize_path(r.get("path")),
              "dormant": r.get("principal_type") != "GROUP" and (r.get("dormant_days") is None
                                                                 or r["dormant_days"] >= threshold)} for r in rows]
    return {"items": items, "total": total, "facets": facets, "dormant_threshold_days": threshold}, res


def list_sod(group_by: str | None = None, top: int = 20) -> tuple[dict, reader.ReadResult]:
    viols, caps, notes = sod.evaluate(None)
    broad = list(sod.LAST_STATS.get("broad_groups") or [])
    states, state_note = state.load_states([v["finding_id"] for v in viols])
    keys = ("rule_id", "rule_name", "severity", "description", "principal_key", "principal_type", "principal_name",
            "capability_a", "source_a", "capability_b", "source_b", "finding_id")
    items = [{k: v[k] for k in keys} | {"state": state.state_of(states, v["finding_id"])} for v in viols]
    by_rule: dict[str, int] = {}
    for v in viols:
        by_rule[v["rule_id"]] = by_rule.get(v["rule_id"], 0) + 1
    rules, _ = sod.load_rules(include_disabled=True)
    common = {"facets": {"rule_id": by_rule}, "rules": rules, "broad_groups": broad,
              "broad_note": "capabilities held through account users, users or groups above the broad-grantee "
                            "threshold are excluded (they apply to everyone)"}
    if (group_by or "").strip().lower() == "rule":
        groups = []
        for r in rules:
            vs = [i for i in items if i["rule_id"] == r["rule_id"]]
            if not vs and not r.get("enabled"):
                continue
            groups.append({"rule_id": r["rule_id"], "rule_name": r.get("name"), "severity": r.get("severity"),
                           "enabled": bool(r.get("enabled")), "capability_a": r.get("capability_a"),
                           "capability_b": r.get("capability_b"), "description": r.get("description"),
                           "violations": len(vs), "top": vs[:max(1, min(int(top or 20), 100))]})
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        groups.sort(key=lambda g: (-int(g["enabled"]), rank.get(g["severity"], 9), -g["violations"], g["rule_id"]))
        data = {"items": groups, "total": len(groups), "violations_total": len(items), "group_by": "rule", **common}
    else:
        data = {"items": items, "total": len(items), **common}
    return data, with_notes(caps, state_note, *notes)
