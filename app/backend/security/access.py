"""Who can access what — and why.

User-centric (``/principals/{key}/access``): the principal's holders = itself + its transitive groups
(``group_members``) + the implicit system groups (``account users`` for every account principal, ``users`` for every
workspace user / service principal). ``uc_grants`` already carries inherited rows (``inherited_from``), so every
grant row naming a holder IS an effective privilege; ``workspace_acls`` adds the workspace objects. Each item gets
its permission path principal → group(s) → grant → inherit. Paging, filters and facets run in SQL (a principal in
``account users`` can reach hundreds of thousands of rows); admin roles (implicit power, no grant row) are listed
first.

Object-centric (``/securables/access``): grants on the object + direct grants on every ancestor (catalog, schema)
+ owners (object, ancestors, metastore owner), expanded to the principals who hold them.
"""
from __future__ import annotations

from typing import Any, Callable

from backend.core import reader
from backend.core.errors import BadRequest, NotFound
from backend.core.jsonutil import clean, loads
from backend.security import findings, principals, sqlq, state
from backend.security.common import (ACCOUNT_USERS, ADMINS, USERS, aligned, grant_steps, group_key, membership_steps,
                                     merge_facets, name_of_key, normalize_path, step, with_notes)
from backend.security.sqlq import And, Dialect, Eq, In, Null, Order

UC_TYPES = ("METASTORE", "CATALOG", "SCHEMA", "TABLE", "VOLUME", "EXTERNAL_LOCATION", "STORAGE_CREDENTIAL",
            "CONNECTION", "FUNCTION", "CREDENTIAL")
ACCESS_COLS = ("domain", "securable_type", "securable", "object_id", "privilege", "holder", "inherited_from",
               "is_ownership", "row_key", "is_sensitive", "is_sandbox", "data_sensitivity", "via")
ACCESS_TYPES = {"domain": "STRING", "securable_type": "STRING", "securable": "STRING", "object_id": "STRING",
                "privilege": "STRING", "holder": "STRING", "inherited_from": "STRING", "is_ownership": "BOOLEAN",
                "row_key": "STRING", "is_sensitive": "BOOLEAN", "is_sandbox": "BOOLEAN", "data_sensitivity": "STRING",
                "via": "STRING"}
VIAS = ("direct", "group", "inherited", "owner", "admin")
ACCESS_SORTS = {
    "securable": [Order("is_sensitive", True), Order("securable"), Order("privilege"), Order("row_key")],
    "privilege": [Order("privilege"), Order("securable"), Order("row_key")],
    "securable_type": [Order("securable_type"), Order("securable"), Order("privilege"), Order("row_key")],
    "via": [Order("via"), Order("securable"), Order("privilege"), Order("row_key")],
}
MAX_HOLDERS = 2000


def _csv(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


# ---------------------------------------------------------------------------------------------- user-centric SQL

def _inner(d: Dialect, self_key: str, holders: list[str], types: list[str], privs: list[str], q: str | None) -> str:
    i = d.ident
    null_text = d.text("NULL")
    uc_w = [d.any_of(i("principal_key"), holders)]
    ws_w = [d.any_of(i("principal_key"), holders)]
    if types:
        low = [t.lower() for t in types]
        uc_w.append(d.any_of(d.lower(i("securable_type")), low))
        ws_w.append(d.any_of(d.lower(i("object_type")), low))
    if privs:
        low = [p.lower() for p in privs]
        uc_w.append(d.any_of(d.lower(i("privilege")), low))
        ws_w.append(d.any_of(d.lower(i("permission_level")), low))
    if q:
        uc_w.append(f"{i('securable_full_name')} ILIKE {d.bind(sqlq.like_pattern(q))}")
        ph = d.bind(sqlq.like_pattern(q))
        ws_w.append(f"({i('object_name')} ILIKE {ph} OR {i('object_id')} ILIKE {ph})")
    uc_self = d.bind(self_key)
    ws_self = d.bind(self_key)
    uc = (f"SELECT 'uc' AS domain, {i('securable_type')} AS securable_type, {i('securable_full_name')} AS securable, "
          f"{null_text} AS object_id, {i('privilege')} AS privilege, {i('principal_key')} AS holder, "
          f"{i('inherited_from')} AS inherited_from, coalesce({i('is_ownership')}, FALSE) AS is_ownership, "
          f"{i('grant_key')} AS row_key, coalesce({i('is_sensitive')}, FALSE) AS is_sensitive, "
          f"coalesce({i('is_sandbox')}, FALSE) AS is_sandbox, {i('data_sensitivity')} AS data_sensitivity, "
          f"CASE WHEN coalesce({i('is_ownership')}, FALSE) THEN 'owner' WHEN {i('inherited_from')} IS NOT NULL "
          f"THEN 'inherited' WHEN {i('principal_key')} = {uc_self} THEN 'direct' ELSE 'group' END AS via "
          f"FROM {d.table('uc_grants')} WHERE {' AND '.join(uc_w)}")
    ws = (f"SELECT 'workspace' AS domain, {i('object_type')} AS securable_type, "
          f"coalesce({i('object_name')}, {i('object_id')}) AS securable, {i('object_id')} AS object_id, "
          f"{i('permission_level')} AS privilege, {i('principal_key')} AS holder, "
          f"CASE WHEN coalesce({i('inherited')}, FALSE) THEN {i('inherited_from_object')} END AS inherited_from, "
          f"({i('permission_level')} = 'IS_OWNER') AS is_ownership, {i('acl_key')} AS row_key, "
          f"coalesce({i('is_sensitive')}, FALSE) AS is_sensitive, coalesce({i('is_sandbox')}, FALSE) AS is_sandbox, "
          f"{null_text} AS data_sensitivity, "
          f"CASE WHEN {i('permission_level')} = 'IS_OWNER' THEN 'owner' WHEN coalesce({i('inherited')}, FALSE) "
          f"THEN 'inherited' WHEN {i('principal_key')} = {ws_self} THEN 'direct' ELSE 'group' END AS via "
          f"FROM {d.table('workspace_acls')} WHERE {' AND '.join(ws_w)}")
    return f"{uc} UNION ALL {ws}"


def _outer_where(d: Dialect, vias: list[str], domains: list[str]) -> str:
    parts = []
    if vias:
        parts.append(d.any_of(d.ident("via"), vias))
    if domains:
        parts.append(d.any_of(d.ident("domain"), domains))
    return " AND ".join(parts) or "TRUE"


def _access_page_sql(d: Dialect, args: dict, order: list[Order], limit: int, offset: int) -> str:
    inner = _inner(d, args["self"], args["holders"], args["types"], args["privs"], args["q"])
    where = _outer_where(d, args["vias"], args["domains"])
    order_sql = ", ".join(o.sql(d, ACCESS_TYPES) for o in order)
    sql = f"SELECT * FROM ({inner}) a WHERE {where} ORDER BY {order_sql} LIMIT {int(limit)}"
    return sql + (f" OFFSET {int(offset)}" if offset else "")


def _access_facet_sql(d: Dialect, args: dict) -> str:
    inner = _inner(d, args["self"], args["holders"], args["types"], args["privs"], args["q"])
    where = _outer_where(d, args["vias"], args["domains"])
    facets = ("securable_type", "via", "domain")
    sel = [f"{d.text(d.ident(f))} AS v{n}" for n, f in enumerate(facets)]
    sel += [f"GROUPING({d.ident(f)}) AS g{n}" for n, f in enumerate(facets)]
    sets = ", ".join(["()"] + [f"({d.ident(f)})" for f in facets])
    return f"SELECT {', '.join(sel)}, count(*) AS n FROM ({inner}) a WHERE {where} GROUP BY GROUPING SETS ({sets})"


def _py_access_rows(args: dict) -> list[dict]:
    holders = set(args["holders"])
    types = {t.lower() for t in args["types"]}
    privs = {p.lower() for p in args["privs"]}
    q = (args["q"] or "").lower()
    out: list[dict] = []
    for g in reader.fixture_rows("uc_grants"):
        if g.get("principal_key") not in holders:
            continue
        if types and str(g.get("securable_type") or "").lower() not in types:
            continue
        if privs and str(g.get("privilege") or "").lower() not in privs:
            continue
        if q and q not in str(g.get("securable_full_name") or "").lower():
            continue
        own = bool(g.get("is_ownership"))
        via = "owner" if own else "inherited" if g.get("inherited_from") else \
            "direct" if g.get("principal_key") == args["self"] else "group"
        out.append({"domain": "uc", "securable_type": g.get("securable_type"), "securable": g.get("securable_full_name"),
                    "object_id": None, "privilege": g.get("privilege"), "holder": g.get("principal_key"),
                    "inherited_from": g.get("inherited_from"), "is_ownership": own, "row_key": g.get("grant_key"),
                    "is_sensitive": bool(g.get("is_sensitive")), "is_sandbox": bool(g.get("is_sandbox")),
                    "data_sensitivity": g.get("data_sensitivity"), "via": via})
    for a in reader.fixture_rows("workspace_acls"):
        if a.get("principal_key") not in holders:
            continue
        if types and str(a.get("object_type") or "").lower() not in types:
            continue
        if privs and str(a.get("permission_level") or "").lower() not in privs:
            continue
        if q and q not in str(a.get("object_name") or "").lower() and q not in str(a.get("object_id") or "").lower():
            continue
        own = a.get("permission_level") == "IS_OWNER"
        inh = bool(a.get("inherited"))
        via = "owner" if own else "inherited" if inh else "direct" if a.get("principal_key") == args["self"] else "group"
        out.append({"domain": "workspace", "securable_type": a.get("object_type"),
                    "securable": a.get("object_name") or a.get("object_id"), "object_id": a.get("object_id"),
                    "privilege": a.get("permission_level"), "holder": a.get("principal_key"),
                    "inherited_from": a.get("inherited_from_object") if inh else None, "is_ownership": own,
                    "row_key": a.get("acl_key"), "is_sensitive": bool(a.get("is_sensitive")),
                    "is_sandbox": bool(a.get("is_sandbox")), "data_sensitivity": None, "via": via})
    vias, domains = set(args["vias"]), set(args["domains"])
    return [r for r in out if (not vias or r["via"] in vias) and (not domains or r["domain"] in domains)]


def _both(build: Callable[[Dialect], str]) -> tuple[str, str, dict]:
    pg, wh = Dialect("pg"), Dialect("wh")
    a, b = build(pg), build(wh)
    if pg.params != wh.params:
        raise AssertionError("dialect parameter drift")
    return a, b, pg.params


def _query_access(args: dict, order: list[Order], limit: int, offset: int) -> tuple[list[dict], int, dict, reader.ReadResult]:
    page_pg, page_wh, page_params = _both(lambda d: _access_page_sql(d, args, order, limit, offset))
    fac_pg, fac_wh, fac_params = _both(lambda d: _access_facet_sql(d, args))
    key = sqlq._key("access.page", page_pg, page_wh)  # noqa: SLF001

    def fx_page() -> list[dict]:
        rows = sqlq.sort_rows(_py_access_rows(args), order)
        return rows[offset: offset + limit]

    def fx_facets() -> list[dict]:
        rows = _py_access_rows(args)
        out = [{"_total": len(rows)}]
        for f in ("securable_type", "via", "domain"):
            vals: dict[str, int] = {}
            for r in rows:
                v = "null" if r.get(f) is None else str(r[f])
                vals[v] = vals.get(v, 0) + 1
            out += [{"_facet": f, "_value": v, "n": n} for v, n in vals.items()]
        return out

    fetch = {"facets": lambda: reader.read_sql(sqlq._key("access.facets", fac_pg, fac_wh), pg_sql=fac_pg,  # noqa: SLF001
                                               wh_sql=fac_wh, params=fac_params, fixture=fx_facets)}
    if limit > 0:
        fetch["page"] = lambda: reader.read_sql(key, pg_sql=page_pg, wh_sql=page_wh, params=page_params,
                                                fixture=fx_page, types=ACCESS_TYPES)
    out = reader.parallel(fetch)
    total, facets = sqlq.decode_facets(out["facets"].rows, ("securable_type", "via", "domain"))
    page_res = out.get("page")
    rows = page_res.rows if page_res is not None else []
    res = reader.combine(*(r for r in (page_res, out["facets"]) if r is not None))
    res.table = "uc_grants"
    return rows, total, facets, res


def _admin_items(principal: dict, priv_rows: list[dict]) -> list[dict]:
    out = []
    name = principal.get("display_name") or principal.get("name")
    seen = set()
    for r in priv_rows:
        kind = r.get("privilege_kind")
        if kind not in ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN") or kind in seen:
            continue
        seen.add(kind)
        out.append(_admin_item(kind, r.get("target"), normalize_path(r.get("path")), r.get("source")))
    flags = (("WORKSPACE_ADMIN", "is_workspace_admin"), ("METASTORE_ADMIN", "is_metastore_admin"),
             ("ACCOUNT_ADMIN", "is_account_admin"))
    for kind, col in flags:
        if principal.get(col) is True and kind not in seen:
            out.append(_admin_item(kind, None, [step("principal", str(name)), step("admin", kind.replace("_", " ").lower())],
                                   "principals flag"))
    return out


def _admin_item(kind: str, target: Any, path: list[dict], source: str | None) -> dict:
    domain, stype, detail = {
        "WORKSPACE_ADMIN": ("workspace", "WORKSPACE", "implicit CAN_MANAGE on every workspace object"),
        "METASTORE_ADMIN": ("uc", "METASTORE", "implicit full control of every Unity Catalog securable"),
        "ACCOUNT_ADMIN": ("account", "ACCOUNT", "account administration"),
    }[kind]
    return {"domain": domain, "securable_type": stype, "securable": str(target or stype.lower()), "object_id": None,
            "privilege": kind, "via": "admin", "path": path, "holder": None, "holder_name": None,
            "inherited_from": None, "grant_key": None, "acl_key": None, "is_sensitive": True, "is_sandbox": False,
            "data_sensitivity": None, "detail": detail, "source": source}


def _admin_matches(item: dict, args: dict, vias: list[str]) -> bool:
    if args["types"] and item["securable_type"].lower() not in {t.lower() for t in args["types"]}:
        return False
    if args["privs"] and item["privilege"].lower() not in {p.lower() for p in args["privs"]}:
        return False
    if vias and "admin" not in vias:
        return False
    if args["domains"] and item["domain"] not in args["domains"]:
        return False
    if args["q"] and args["q"].lower() not in item["securable"].lower():
        return False
    return True


def effective_access(principal_key: str, *, securable_type: str | None = None, privilege: str | None = None,
                     q: str | None = None, via: str | None = None, domain: str | None = None, limit: int = 100,
                     offset: int = 0, sort: str | None = None) -> tuple[dict, reader.ReadResult]:
    limit, offset = sqlq.clamp_limit(limit), sqlq.clamp_offset(offset)
    vias = [v.lower() for v in _csv(via)]
    bad = [v for v in vias if v not in VIAS]
    if bad:
        raise BadRequest(f"unknown via {bad} (one of {', '.join(VIAS)})", code="invalid_filter")
    domains = [x.lower() for x in _csv(domain)]
    first = reader.parallel({   # round 1: the principal, its groups and its admin roles — concurrently
        "principal": lambda: reader.read_table("principals", where={"principal_key": principal_key}, limit=1),
        "gm": lambda: reader.read_table("group_members", where={"member_key": principal_key},
                                        columns=["group_key", "group_name", "depth", "path", "collected_at"],
                                        order_by="depth, group_name"),
        "priv": lambda: reader.read_table("privileged_identities", where={"principal_key": principal_key}),
    })
    base: reader.ReadResult = first["principal"]
    if not base.rows:
        raise NotFound(f"principal {principal_key!r} not found in "
                       + ("the synthetic estate" if base.source == "synthetic" else f"the {base.source} tier"),
                       code="principal_not_found", extra={"source": base.source})
    principal = principals.decode_principal(base.rows[0])
    groups, gm_res, gm_note = principals.memberships(principal, base, gm=first["gm"])
    priv = first["priv"]
    priv_rows, priv_note = aligned(base, priv, "privileged_identities")
    holders = [principal_key] + [g["group_key"] for g in groups][:MAX_HOLDERS]
    args = {"self": principal_key, "holders": holders, "types": _csv(securable_type), "privs": _csv(privilege),
            "q": (q or "").strip()[:200] or None, "vias": [v for v in vias if v != "admin"], "domains": domains}
    admin_items = [a for a in _admin_items(principal, priv_rows) if _admin_matches(a, args, vias)]
    only_admin = bool(vias) and set(vias) == {"admin"}
    n_admin = len(admin_items)
    page_admin = admin_items[offset: offset + limit]
    sql_offset = max(0, offset - n_admin)
    sql_limit = limit - len(page_admin)
    order = sqlq.parse_sort(sort, ACCESS_SORTS, "securable")
    if only_admin:
        rows, total, facets, res = [], 0, {"securable_type": {}, "via": {}, "domain": {}}, base
    else:
        rows, total, facets, res = _query_access(args, order, sql_limit, sql_offset)

    group_by_key = {g["group_key"]: g for g in groups}
    pname = principal.get("display_name") or principal.get("name") or principal_key

    def holder_steps(holder: str) -> list[dict]:
        if holder == principal_key:
            return []
        g = group_by_key.get(holder)
        if not g:
            return [step("group", name_of_key(holder))]
        if g.get("implicit"):
            return membership_steps([g["group_name"]], implicit=g.get("note"))
        return membership_steps(list(g.get("path") or [g["group_name"]]))

    items = list(page_admin)
    for r in rows:
        dom = r["domain"]
        path = [step("principal", str(pname))] + holder_steps(r["holder"]) + grant_steps(
            dom, r["securable_type"], r["securable"], r["privilege"], inherited_from=r.get("inherited_from"),
            is_ownership=bool(r.get("is_ownership")))
        items.append({"domain": dom, "securable_type": r["securable_type"], "securable": r["securable"],
                      "object_id": r.get("object_id"), "privilege": r["privilege"], "via": r["via"], "path": path,
                      "holder": r["holder"], "holder_name": name_of_key(r["holder"]),
                      "inherited_from": r.get("inherited_from"),
                      "grant_key": r["row_key"] if dom == "uc" else None,
                      "acl_key": r["row_key"] if dom == "workspace" else None,
                      "is_sensitive": bool(r.get("is_sensitive")), "is_sandbox": bool(r.get("is_sandbox")),
                      "data_sensitivity": r.get("data_sensitivity")})
    if admin_items:
        facets = merge_facets(facets, {"securable_type": _count(admin_items, "securable_type"),
                                       "via": {"admin": n_admin}, "domain": _count(admin_items, "domain")})
    data = {"principal": {k: principal.get(k) for k in ("principal_key", "principal_type", "name", "display_name",
                                                         "active", "source", "is_workspace_admin",
                                                         "is_metastore_admin", "is_account_admin")},
            "holders": [{"principal_key": principal_key, "name": pname, "kind": "self"}] +
                       [{"principal_key": g["group_key"], "name": g["group_name"], "kind": "group",
                         "depth": g.get("depth"), "path": g.get("path"), "implicit": g.get("implicit", False)}
                        for g in groups],
            "items": items, "total": total + n_admin, "facets": facets}
    used = [res] + ([gm_res] if gm_note is None else []) + ([priv] if priv_note is None else [])
    return data, with_notes(reader.combine(base, *used), gm_note, priv_note)


def _count(rows: list[dict], col: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[str(r.get(col))] = out.get(str(r.get(col)), 0) + 1
    return out


def empty_access() -> dict:
    return {"principal": None, "holders": [], "items": [], "total": 0, "facets": {"securable_type": {}, "via": {}}}


# ---------------------------------------------------------------------------------------------- object-centric

def ancestors(stype: str, name: str) -> list[tuple[str, str]]:
    parts = name.split(".")
    if stype in ("TABLE", "VOLUME", "FUNCTION") and len(parts) >= 3:
        return [("CATALOG", parts[0]), ("SCHEMA", f"{parts[0]}.{parts[1]}")]
    if stype == "SCHEMA" and len(parts) >= 2:
        return [("CATALOG", parts[0])]
    return []


def _uc_rows(stype: str, name: str) -> reader.ReadResult:
    return sqlq.select("object.rows", "uc_grants",
                       cond=And(Eq("securable_type", stype), Eq("securable_full_name", name)),
                       order=[Order("is_ownership", True), Order("is_sensitive", True), Order("is_broad_grantee", True),
                              Order("grantee"), Order("privilege"), Order("grant_key")], limit=5000)


def _uc_ancestor_rows(anc: list[tuple[str, str]]) -> reader.ReadResult | None:
    if not anc:
        return None
    cond = sqlq.Or(*[And(Eq("securable_type", t), Eq("securable_full_name", n)) for t, n in anc])
    return sqlq.select("object.ancestors", "uc_grants", cond=And(cond, Null("inherited_from")),
                       order=[Order("securable_type"), Order("grantee"), Order("privilege"), Order("grant_key")],
                       limit=5000)


def _metastore_owner() -> reader.ReadResult:
    return sqlq.select("object.metastore", "uc_grants",
                       cond=And(Eq("securable_type", "METASTORE"), Eq("is_ownership", True)),
                       order=[Order("grant_key")], limit=5)


def _grant_item(g: dict, *, inherited_from: str | None = None, via: str | None = None) -> dict:
    inh = inherited_from if inherited_from is not None else g.get("inherited_from")
    return {"grant_key": g.get("grant_key"), "securable_type": g.get("securable_type"),
            "securable": g.get("securable_full_name"), "grantee": g.get("grantee"),
            "principal_key": g.get("principal_key"), "grantee_type": g.get("grantee_type"),
            "privilege": g.get("privilege"), "inherited_from": inh, "grantor": g.get("grantor"),
            "is_sensitive": bool(g.get("is_sensitive")), "is_broad_grantee": bool(g.get("is_broad_grantee")),
            "is_sandbox": bool(g.get("is_sandbox")), "via": via or ("inherited" if inh else "direct")}


def _acl_item(a: dict) -> dict:
    inh = a.get("inherited_from_object") if a.get("inherited") else None
    return {"acl_key": a.get("acl_key"), "securable_type": a.get("object_type"), "object_id": a.get("object_id"),
            "securable": a.get("object_name") or a.get("object_id"), "grantee": a.get("principal_name"),
            "principal_key": a.get("principal_key"), "grantee_type": a.get("principal_type"),
            "privilege": a.get("permission_level"), "inherited_from": inh, "is_sensitive": bool(a.get("is_sensitive")),
            "is_broad_grantee": bool(a.get("is_broad_grantee")), "is_sandbox": bool(a.get("is_sandbox")),
            "via": "owner" if a.get("permission_level") == "IS_OWNER" else "inherited" if inh else "direct"}


def object_access(securable_type: str, name: str) -> tuple[dict, reader.ReadResult]:
    stype = (securable_type or "").strip()
    name = (name or "").strip()
    if not stype or not name:
        raise BadRequest("type and name are required", code="invalid_filter")
    if stype.upper() in UC_TYPES:
        return _uc_object(stype.upper(), name)
    return _ws_object(stype.lower(), name)


def _uc_object(stype: str, name: str) -> tuple[dict, reader.ReadResult]:
    anc = ancestors(stype, name)
    out = reader.parallel({"rows": lambda: _uc_rows(stype, name), "anc": lambda: _uc_ancestor_rows(anc),
                           "ms": _metastore_owner})
    base: reader.ReadResult = out["rows"]
    if not base.rows and name != name.lower():
        name = name.lower()
        anc = ancestors(stype, name)
        out = reader.parallel({"rows": lambda: _uc_rows(stype, name), "anc": lambda: _uc_ancestor_rows(anc),
                               "ms": _metastore_owner})
        base = out["rows"]
    rows = base.rows
    anc_rows, anc_note = aligned(base, out["anc"], "ancestor grants") if out["anc"] is not None else ([], None)
    ms_rows, ms_note = aligned(base, out["ms"], "metastore owner")
    own = [g for g in rows if g.get("is_ownership")]
    direct = [_grant_item(g) for g in rows if not g.get("is_ownership") and not g.get("inherited_from")]
    inherited = [_grant_item(g) for g in rows if not g.get("is_ownership") and g.get("inherited_from")]
    have = {(i["principal_key"], i["privilege"], i["inherited_from"]) for i in inherited}
    for g in anc_rows:
        if g.get("is_ownership"):
            continue
        k = (g.get("principal_key"), g.get("privilege"), g.get("securable_full_name"))
        if k not in have:
            have.add(k)
            inherited.append(_grant_item(g, inherited_from=g.get("securable_full_name")))
    owners = [{"principal_key": g.get("principal_key"), "name": g.get("grantee"), "grantee_type": g.get("grantee_type"),
               "of": f"{stype} {name}", "via": "owner"} for g in own]
    owners += [{"principal_key": g.get("principal_key"), "name": g.get("grantee"), "grantee_type": g.get("grantee_type"),
                "of": f"{g.get('securable_type')} {g.get('securable_full_name')}", "via": "owner of ancestor"}
               for g in anc_rows if g.get("is_ownership")]
    owners += [{"principal_key": g.get("principal_key"), "name": g.get("grantee"), "grantee_type": g.get("grantee_type"),
                "of": "metastore", "via": "admin (metastore owner)"} for g in ms_rows]
    first = rows[0] if rows else {}
    securable = {"type": stype, "name": name, "domain": "uc", "owner": own[0].get("grantee") if own else None,
                 "data_sensitivity": next((g.get("data_sensitivity") for g in rows if g.get("data_sensitivity")), None),
                 "is_sandbox": bool(first.get("is_sandbox")), "found": bool(rows), "ancestors":
                 [{"type": t, "name": n} for t, n in anc]}
    targets = [name] + [n for _t, n in anc] + [g.get("securable_full_name") for g in ms_rows]
    holders = [(i["principal_key"], i["grantee_type"], i["privilege"], i["via"], i) for i in direct + inherited]
    holders += [(o["principal_key"], o["grantee_type"], "OWNER", o["via"], o) for o in owners]
    second = reader.parallel({"expand": lambda: _expand(base, holders, stype, name),
                              "related": lambda: _related(base, targets, [name])})
    expanded, exp_res, exp_notes = second["expand"]
    related, rel_res, rel_notes = second["related"]
    data = {"securable": securable, "owners": owners, "direct": direct, "inherited": inherited,
            "effective_principals": expanded, **related}
    used = [base] + [r for r, n in ((out["anc"], anc_note), (out["ms"], ms_note)) if r is not None and n is None]
    return data, with_notes(reader.combine(*used, *exp_res, *rel_res), anc_note, ms_note, *exp_notes, *rel_notes)


def _ws_object(otype: str, name: str) -> tuple[dict, reader.ReadResult]:
    base = sqlq.select("object.ws", "workspace_acls",
                       cond=And(Eq("object_type", otype), sqlq.Or(Eq("object_id", name), Eq("object_name", name))),
                       order=[Order("permission_level"), Order("principal_name"), Order("acl_key")], limit=5000)
    rows = base.rows
    items = [_acl_item(a) for a in rows]
    owners = [{"principal_key": i["principal_key"], "name": i["grantee"], "grantee_type": i["grantee_type"],
               "of": f"{otype} {name}", "via": "owner"} for i in items if i["via"] == "owner"]
    direct = [i for i in items if i["via"] == "direct"]
    inherited = [i for i in items if i["via"] == "inherited"]
    first = rows[0] if rows else {}
    securable = {"type": otype, "name": first.get("object_name") or name, "object_id": first.get("object_id") or name,
                 "domain": "workspace", "owner": owners[0]["name"] if owners else first.get("object_owner"),
                 "data_sensitivity": None, "is_sandbox": bool(first.get("is_sandbox")), "found": bool(rows)}
    holders = [(i["principal_key"], i["grantee_type"], i["privilege"], i["via"], i) for i in direct + inherited]
    holders += [(o["principal_key"], o["grantee_type"], "IS_OWNER", "owner", o) for o in owners]
    ids = sorted({x for x in (name, first.get("object_id"), first.get("object_name")) if x})
    second = reader.parallel({
        "expand": lambda: _expand(base, holders, otype, securable["name"]),
        "related": lambda: _related(base, ids, ids),
        "admins": lambda: reader.aggregate("principals", group_by=["principal_type"], measures={"n": ("count", "*")},
                                           where={"is_workspace_admin": True}),
    })
    expanded, exp_res, exp_notes = second["expand"]
    related, rel_res, rel_notes = second["related"]
    admins = second["admins"]
    adm_rows, adm_note = aligned(base, admins, "principals")
    n_admins = sum(int(r.get("n") or 0) for r in adm_rows if r.get("principal_type") != "GROUP")
    related["privileged_holders"] = [{"principal_key": group_key(ADMINS), "principal_name": ADMINS,
                                      "privilege_kind": "WORKSPACE_ADMIN", "target": "every workspace object",
                                      "members": n_admins if adm_rows else None,
                                      "path": [step("group", ADMINS), step("admin", "workspace admins: implicit CAN_MANAGE")]}
                                     ] + related.get("privileged_holders", [])
    data = {"securable": securable, "owners": owners, "direct": direct, "inherited": inherited,
            "effective_principals": expanded, **related}
    return data, with_notes(reader.combine(base, *exp_res, *rel_res, *([admins] if adm_note is None else [])),
                            *exp_notes, *rel_notes, adm_note)


def _expand(base: reader.ReadResult, holders: list[tuple], stype: str, name: str
            ) -> tuple[dict, list[reader.ReadResult], list[str]]:
    """Holders → groups (with transitive member counts) + a users sample with paths + a total estimate."""
    notes: list[str] = []
    used: list[reader.ReadResult] = []
    group_keys = sorted({h[0] for h in holders if h[1] == "GROUP" and h[0]})
    direct_ids = sorted({h[0] for h in holders if h[1] in ("USER", "SERVICE_PRINCIPAL") and h[0]})
    expandable = [g for g in group_keys if g != group_key(ACCOUNT_USERS)]
    out = reader.parallel({
        "counts": lambda: reader.aggregate("group_members", group_by=["group_key"], measures={"n": ("count", "*")},
                                           where={"group_key": expandable, "member_type": ["USER", "SERVICE_PRINCIPAL"]})
        if expandable else None,
        "sample": lambda: sqlq.select("object.sample", "group_members",
                                      cond=And(In("group_key", expandable), In("member_type", ["USER", "SERVICE_PRINCIPAL"])),
                                      order=[Order("group_key"), Order("depth"), Order("member_name")], limit=400,
                                      columns=["group_key", "group_name", "member_key", "member_type", "member_name",
                                               "depth", "path"]) if expandable else None,
        "distinct": lambda: _distinct_members(expandable, direct_ids) if (expandable or direct_ids) else None,
        "population": lambda: reader.aggregate("principals", group_by=["principal_type", "source"],
                                               measures={"n": ("count", "*")}),
    })
    member_counts: dict[str, int] = {}
    if out["counts"] is not None:
        rows, note = aligned(base, out["counts"], "group_members")
        if note:
            notes.append(note)
        else:
            used.append(out["counts"])
        member_counts = {r["group_key"]: int(r.get("n") or 0) for r in rows}
    pop_rows, pop_note = aligned(base, out["population"], "principals")
    if pop_note:
        notes.append(pop_note)
    account_pop = sum(int(r.get("n") or 0) for r in pop_rows if r.get("principal_type") in ("USER", "SERVICE_PRINCIPAL"))
    ws_pop = sum(int(r.get("n") or 0) for r in pop_rows
                 if r.get("principal_type") in ("USER", "SERVICE_PRINCIPAL") and r.get("source") == "workspace_scim")
    groups = []
    for pk, ptype, priv, via, _item in holders:
        if ptype != "GROUP" or not pk:
            continue
        gname = name_of_key(pk)
        if pk == group_key(ACCOUNT_USERS):
            members, basis = (account_pop or None), "every account principal known to this workspace (estimate)"
        elif pk == group_key(USERS) and not member_counts.get(pk):
            members, basis = (ws_pop or None), "every user and service principal of this workspace"
        else:
            members = member_counts.get(pk, 0)
            basis = "transitive members (workspace group)" if pk in member_counts else \
                "no expandable members (account group or empty) — integration required: account-level API"
        groups.append({"group": gname, "group_key": pk, "members": members, "members_basis": basis,
                       "privilege": priv, "via": via})
    sample: list[dict] = []
    for pk, ptype, priv, via, _item in holders:
        if ptype in ("USER", "SERVICE_PRINCIPAL") and pk and len(sample) < 50:
            sample.append({"principal_key": pk, "name": name_of_key(pk), "privilege": priv, "via": via,
                           "path": [step("principal", name_of_key(pk))] + _object_grant_steps(stype, name, priv, via, _item)})
    if out["sample"] is not None:
        rows, note = aligned(base, out["sample"], "group_members")
        if note:
            notes.append(note)
        else:
            used.append(out["sample"])
        per_group: dict[str, int] = {}
        grants_of = {}
        for pk, ptype, priv, via, item in holders:
            if ptype == "GROUP":
                grants_of.setdefault(pk, (priv, via, item))
        for m in rows:
            gk = m["group_key"]
            if per_group.get(gk, 0) >= 5 or len(sample) >= 50 or gk not in grants_of:
                continue
            per_group[gk] = per_group.get(gk, 0) + 1
            priv, via, item = grants_of[gk]
            path_groups = loads(m.get("path"), [m.get("group_name")]) or [m.get("group_name")]
            sample.append({"principal_key": m["member_key"], "name": m.get("member_name") or name_of_key(m["member_key"]),
                           "privilege": priv, "via": "group" if via == "direct" else via, "group": m.get("group_name"),
                           "path": [step("principal", str(m.get("member_name") or m["member_key"]))]
                           + membership_steps(list(path_groups)) + _object_grant_steps(stype, name, priv, via, item)})
    total, basis = None, None
    if group_key(ACCOUNT_USERS) in group_keys:
        total, basis = (account_pop or None), "estimate: every account principal known to this workspace"
    elif out["distinct"] is not None:
        rows, note = aligned(base, out["distinct"], "group_members")
        if note:
            notes.append(note)
        else:
            used.append(out["distinct"])
            total = int(rows[0].get("n") or 0) if rows else 0
            basis = "distinct users and service principals (workspace groups expanded)"
            if group_key(USERS) in group_keys and not member_counts.get(group_key(USERS)):
                total, basis = max(total, ws_pop), "estimate: every user and service principal of this workspace"
    else:
        total, basis = 0, "no principal holds access"
    return ({"total_estimate": total, "basis": basis, "groups": groups, "users_sample": sample}, used, notes)


def _object_grant_steps(stype: str, name: str, priv: str, via: str, item: dict) -> list[dict]:
    if via.startswith("owner") or via.startswith("admin"):
        return [step("owner", f"OWNER of {item.get('of') or f'{stype} {name}'}")]
    inh = item.get("inherited_from")
    if inh:
        return [step("grant", f"{priv} on {inh}"), step("inherit", f"{stype} {name}", f"inherited from {inh}")]
    return [step("grant", f"{priv} on {stype} {name}")]


def _distinct_members(groups: list[str], direct: list[str]) -> reader.ReadResult:
    def build(d: Dialect) -> str:
        parts = []
        if groups:
            parts.append(f"SELECT {d.ident('member_key')} AS k FROM {d.table('group_members')} WHERE "
                         f"{d.any_of(d.ident('group_key'), groups)} AND {d.ident('member_type')} <> 'GROUP'")
        if direct:
            ph = d.bind(sqlq.SEP.join(direct))
            parts.append(f"SELECT unnest(string_to_array({ph}, chr(31))) AS k" if d.pg
                         else f"SELECT explode(split({ph}, char(31))) AS k")
        return f"SELECT count(*) AS n FROM ({' UNION '.join(parts)}) u"

    pg_sql, wh_sql, params = _both(build)

    def fx() -> list[dict]:
        keys = set(direct)
        gs = set(groups)
        keys |= {r["member_key"] for r in reader.fixture_rows("group_members")
                 if r["group_key"] in gs and r.get("member_type") != "GROUP"}
        return [{"n": len(keys)}]

    res = reader.read_sql(sqlq._key("object.distinct", pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql,  # noqa: SLF001
                          params=params, fixture=fx, types={"n": "BIGINT"})
    res.table = "group_members"
    return res


def _related(base: reader.ReadResult, targets: list[str], names: list[str]
             ) -> tuple[dict, list[reader.ReadResult], list[str]]:
    targets = [t for t in dict.fromkeys(targets) if t]
    out = reader.parallel({
        "priv": lambda: sqlq.select("object.priv", "privileged_identities", cond=In("target", targets),
                                    order=[Order("privilege_kind"), Order("principal_name"), Order("priv_key"),
                                           Order("path")], limit=200),
        "findings": lambda: sqlq.select("object.findings", "risk_findings", cond=In("securable", targets),
                                        order=findings.SORTS["severity"], limit=200),
        "changes": lambda: sqlq.select("object.changes", "perm_changes", cond=In("securable", names),
                                       order=[Order("detected_at", True), Order("change_id")], limit=50),
        "events": lambda: sqlq.select("object.events", "privilege_events", cond=In("securable", names),
                                      order=[Order("event_time", True), Order("event_id")], limit=50),
    })
    notes: list[str] = []
    used: list[reader.ReadResult] = []

    def real(key: str, what: str) -> list[dict]:
        rows, note = aligned(base, out[key], what)
        if note:
            notes.append(note)
        else:
            used.append(out[key])
        return rows

    priv = [{**r, "path": normalize_path(r.get("path"))} for r in real("priv", "privileged_identities")]
    f_rows = [findings.decode(r) for r in real("findings", "risk_findings")]
    states, st_note = state.load_states([r["finding_id"] for r in f_rows])
    if st_note:
        notes.append(st_note)
    state.attach(f_rows, states)
    changes = [{**r, "kind": "snapshot_diff", "at": r.get("detected_at")} for r in real("changes", "perm_changes")]
    events = [{**r, "kind": "audit_event", "at": r.get("event_time"),
               "privileges_added": loads(r.get("privileges_added"), []),
               "privileges_removed": loads(r.get("privileges_removed"), [])} for r in real("events", "privilege_events")]
    recent = sorted(changes + events, key=lambda r: str(r.get("at") or ""), reverse=True)[:50]
    return {"privileged_holders": priv, "findings": f_rows, "recent_changes": clean(recent)}, used, notes


def empty_object() -> dict:
    return {"securable": None, "owners": [], "direct": [], "inherited": [],
            "effective_principals": {"total_estimate": None, "groups": [], "users_sample": []},
            "privileged_holders": [], "findings": [], "recent_changes": []}


# ---------------------------------------------------------------------------------------------- securables search

SECURABLE_TYPES = {"securable_type": "STRING", "securable": "STRING", "label": "STRING", "object_id": "STRING",
                   "domain": "STRING", "owner": "STRING", "grant_count": "BIGINT", "sensitive_grant_count": "BIGINT",
                   "data_sensitivity": "STRING", "is_sandbox": "BOOLEAN"}


def _securables_sql(d: Dialect, q: str | None, types: list[str], domain: str | None, limit: int) -> str:
    i = d.ident
    uc_w, ws_w = [f"{i('inherited_from')} IS NULL"], [f"NOT coalesce({i('inherited')}, FALSE)"]
    if types:
        low = [t.lower() for t in types]
        uc_w.append(d.any_of(d.lower(i("securable_type")), low))
        ws_w.append(d.any_of(d.lower(i("object_type")), low))
    if q:
        uc_w.append(f"{i('securable_full_name')} ILIKE {d.bind(sqlq.like_pattern(q))}")
        ph = d.bind(sqlq.like_pattern(q))
        ws_w.append(f"({i('object_name')} ILIKE {ph} OR {i('object_id')} ILIKE {ph})")
    uc = (f"SELECT 'uc' AS domain, {i('securable_type')} AS securable_type, {i('securable_full_name')} AS securable, "
          f"{i('securable_full_name')} AS label, {d.text('NULL')} AS object_id, "
          f"max(CASE WHEN {i('is_ownership')} THEN {i('grantee')} END) AS owner, "
          f"sum(CASE WHEN {i('is_ownership')} THEN 0 ELSE 1 END) AS grant_count, "
          f"sum(CASE WHEN {i('is_sensitive')} AND NOT {i('is_ownership')} THEN 1 ELSE 0 END) AS sensitive_grant_count, "
          f"max({i('data_sensitivity')}) AS data_sensitivity, "
          f"max(CASE WHEN {i('is_sandbox')} THEN 1 ELSE 0 END) = 1 AS is_sandbox "
          f"FROM {d.table('uc_grants')} WHERE {' AND '.join(uc_w)} "
          f"GROUP BY {i('securable_type')}, {i('securable_full_name')}")
    ws = (f"SELECT 'workspace' AS domain, {i('object_type')} AS securable_type, {i('object_id')} AS securable, "
          f"coalesce(max({i('object_name')}), {i('object_id')}) AS label, {i('object_id')} AS object_id, "
          f"max(CASE WHEN {i('permission_level')} = 'IS_OWNER' THEN {i('principal_name')} END) AS owner, "
          f"sum(CASE WHEN {i('permission_level')} = 'IS_OWNER' THEN 0 ELSE 1 END) AS grant_count, "
          f"sum(CASE WHEN {i('is_sensitive')} AND {i('permission_level')} <> 'IS_OWNER' THEN 1 ELSE 0 END) "
          f"AS sensitive_grant_count, {d.text('NULL')} AS data_sensitivity, "
          f"max(CASE WHEN {i('is_sandbox')} THEN 1 ELSE 0 END) = 1 AS is_sandbox "
          f"FROM {d.table('workspace_acls')} WHERE {' AND '.join(ws_w)} GROUP BY {i('object_type')}, {i('object_id')}")
    parts = [p for dom, p in (("uc", uc), ("workspace", ws)) if domain in (None, "", dom)]
    order = (f"{i('sensitive_grant_count')} DESC NULLS LAST, {i('grant_count')} DESC NULLS LAST, "
             f"{d.sort_text(i('securable'))} ASC NULLS LAST, {d.sort_text(i('securable_type'))} ASC NULLS LAST")
    return f"SELECT * FROM ({' UNION ALL '.join(parts)}) s ORDER BY {order} LIMIT {int(limit)}"


def _py_securables(q: str | None, types: list[str], domain: str | None, limit: int) -> list[dict]:
    tl = {t.lower() for t in types}
    ql = (q or "").lower()
    acc: dict[tuple, dict] = {}
    if domain in (None, "", "uc"):
        for g in reader.fixture_rows("uc_grants"):
            if g.get("inherited_from") is not None:
                continue
            if tl and str(g.get("securable_type")).lower() not in tl:
                continue
            if ql and ql not in str(g.get("securable_full_name") or "").lower():
                continue
            k = ("uc", g["securable_type"], g["securable_full_name"])
            a = acc.setdefault(k, {"domain": "uc", "securable_type": g["securable_type"],
                                   "securable": g["securable_full_name"], "label": g["securable_full_name"],
                                   "object_id": None, "owner": None, "grant_count": 0, "sensitive_grant_count": 0,
                                   "data_sensitivity": None, "is_sandbox": False})
            if g.get("is_ownership"):
                a["owner"] = max(filter(None, [a["owner"], g.get("grantee")]), default=None)
            else:
                a["grant_count"] += 1
                if g.get("is_sensitive"):
                    a["sensitive_grant_count"] += 1
            if g.get("data_sensitivity"):
                a["data_sensitivity"] = max(filter(None, [a["data_sensitivity"], g["data_sensitivity"]]))
            a["is_sandbox"] = a["is_sandbox"] or bool(g.get("is_sandbox"))
    if domain in (None, "", "workspace"):
        for x in reader.fixture_rows("workspace_acls"):
            if x.get("inherited"):
                continue
            if tl and str(x.get("object_type")).lower() not in tl:
                continue
            if ql and ql not in str(x.get("object_name") or "").lower() and ql not in str(x.get("object_id") or "").lower():
                continue
            k = ("workspace", x["object_type"], x["object_id"])
            a = acc.setdefault(k, {"domain": "workspace", "securable_type": x["object_type"], "securable": x["object_id"],
                                   "label": None, "object_id": x["object_id"], "owner": None, "grant_count": 0,
                                   "sensitive_grant_count": 0, "data_sensitivity": None, "is_sandbox": False})
            if x.get("object_name"):
                a["label"] = max(filter(None, [a["label"], x["object_name"]]))
            if x.get("permission_level") == "IS_OWNER":
                a["owner"] = max(filter(None, [a["owner"], x.get("principal_name")]), default=None)
            else:
                a["grant_count"] += 1
                if x.get("is_sensitive"):
                    a["sensitive_grant_count"] += 1
            a["is_sandbox"] = a["is_sandbox"] or bool(x.get("is_sandbox"))
    rows = list(acc.values())
    for r in rows:
        r["label"] = r["label"] or r["securable"]
    order = [Order("sensitive_grant_count", True), Order("grant_count", True), Order("securable"), Order("securable_type")]
    return sqlq.sort_rows(rows, order)[:limit]


def securables(*, q: str | None = None, type: str | None = None, domain: str | None = None,
               limit: int = 100) -> tuple[dict, reader.ReadResult]:
    limit = sqlq.clamp_limit(limit, 100, 500)
    types = _csv(type)
    qq = (q or "").strip()[:200] or None
    dom = (domain or "").strip().lower() or None
    if dom not in (None, "uc", "workspace"):
        raise BadRequest("domain must be uc or workspace", code="invalid_filter")
    pg_sql, wh_sql, params = _both(lambda d: _securables_sql(d, qq, types, dom, limit))
    res = reader.read_sql(sqlq._key("securables", pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql, params=params,  # noqa: SLF001
                          fixture=lambda: _py_securables(qq, types, dom, limit), types=SECURABLE_TYPES)
    res.table = "uc_grants"
    return {"items": res.rows, "total": len(res.rows)}, res
