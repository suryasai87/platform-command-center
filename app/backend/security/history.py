"""History: snapshots, the merged change timeline (snapshot diffs + audit events), snapshot-to-snapshot diffs over the
warehouse ``hist_*`` tables, and the privilege-event feed."""
from __future__ import annotations

from typing import Any

from backend.core import reader
from backend.core.errors import BadRequest
from backend.core.jsonutil import clean, loads, parse_ts
from backend.security import sqlq
from backend.security.common import aligned, with_notes
from backend.security.sqlq import And, Cmp, Eq, In, InLower, Or, Order, Search

CHANGE_KINDS = ("GRANT", "REVOKE", "ADMIN_ADD", "ADMIN_REMOVE", "GROUP_ADD", "GROUP_REMOVE", "OWNER_CHANGE",
                "ACL_CHANGE", "IDENTITY_CREATE", "IDENTITY_DEACTIVATE", "TOKEN_CREATE", "OTHER")
DOMAINS = ("uc_grant", "workspace_acl", "group_membership", "admin", "entitlement", "ownership")
# audit change kinds → the perm_changes domain they belong to (for the domain filter on the merged timeline)
KIND_DOMAIN = {"GRANT": "uc_grant", "REVOKE": "uc_grant", "ADMIN_ADD": "admin", "ADMIN_REMOVE": "admin",
               "GROUP_ADD": "group_membership", "GROUP_REMOVE": "group_membership", "OWNER_CHANGE": "ownership",
               "ACL_CHANGE": "workspace_acl"}
MAX_WINDOW = 10_000


def _ts(value: str | None, name: str) -> str | None:
    if not value:
        return None
    if parse_ts(value) is None:
        raise BadRequest(f"{name} must be an ISO-8601 date or timestamp", code="invalid_filter")
    return value


def snapshots(limit: int = 100) -> tuple[dict, reader.ReadResult]:
    res = reader.read_table("perm_snapshots", order_by="collected_at desc", limit=sqlq.clamp_limit(limit))
    items = [{**r, "counts": loads(r.get("counts"), {})} for r in res.rows]
    return {"items": items, "total": len(items)}, res


def _event_item(r: dict) -> dict:
    added, removed = loads(r.get("privileges_added"), []), loads(r.get("privileges_removed"), [])
    return {"at": r.get("event_time"), "kind": "audit_event", "change_kind": r.get("change_kind"),
            "change_type": None, "domain": KIND_DOMAIN.get(str(r.get("change_kind"))),
            "principal": r.get("target_principal"), "principal_key": None, "securable_type": r.get("securable_type"),
            "securable": r.get("securable"), "privilege": None, "privileges": {"added": added, "removed": removed},
            "actor": r.get("actor"), "event_id": r.get("event_id"), "change_id": None,
            "is_sensitive": bool(r.get("is_sensitive")), "is_sandbox": bool(r.get("is_sandbox")),
            "action_name": f"{r.get('service_name')}.{r.get('action_name')}", "status_code": r.get("status_code")}


def _change_item(r: dict) -> dict:
    return {"at": r.get("detected_at"), "kind": "snapshot_diff", "change_type": r.get("change_type"),
            "change_kind": None, "domain": r.get("domain"), "principal": r.get("principal_name"),
            "principal_key": r.get("principal_key"), "securable_type": r.get("securable_type"),
            "securable": r.get("securable"), "privilege": r.get("privilege"), "privileges": None,
            "actor": r.get("actor"), "event_id": r.get("audit_event_id"), "change_id": r.get("change_id"),
            "is_sensitive": bool(r.get("is_sensitive")), "is_sandbox": bool(r.get("is_sandbox")),
            "event_time": r.get("event_time"), "from_snapshot": r.get("from_snapshot"),
            "to_snapshot": r.get("to_snapshot")}


def changes(*, principal: str | None = None, securable: str | None = None, domain: str | None = None,
            sensitive: bool | None = None, since: str | None = None, until: str | None = None,
            kind: str | None = None, limit: int = 100, offset: int = 0) -> tuple[dict, reader.ReadResult]:
    limit, offset = sqlq.clamp_limit(limit), sqlq.clamp_offset(offset)
    since, until = _ts(since, "since"), _ts(until, "until")
    domains = [d.strip() for d in (domain or "").split(",") if d.strip()]
    if any(d not in DOMAINS for d in domains):
        raise BadRequest(f"unknown domain in {domain!r} (one of {', '.join(DOMAINS)})", code="invalid_filter")
    kinds = [k.strip() for k in (kind or "").split(",") if k.strip()]
    pc_parts: list[sqlq.Cond] = []
    ev_parts: list[sqlq.Cond] = []
    if principal:
        p = principal.strip()
        bare = p.split(":", 1)[1] if ":" in p and p.split(":", 1)[0] in ("USER", "GROUP", "SP", "UNKNOWN") else p
        pc_parts.append(Or(Eq("principal_key", p), InLower("principal_name", [bare])))
        ev_parts.append(Or(InLower("target_principal", [bare, p]), InLower("actor", [bare])))
    if securable:
        pc_parts.append(Eq("securable", securable.strip()))
        ev_parts.append(Eq("securable", securable.strip()))
    if domains:
        pc_parts.append(In("domain", domains))
        ev_kinds = [k for k, d in KIND_DOMAIN.items() if d in domains]
        ev_parts.append(In("change_kind", ev_kinds))
    if sensitive is not None:
        pc_parts.append(Eq("is_sensitive", bool(sensitive)))
        ev_parts.append(Eq("is_sensitive", bool(sensitive)))
    if since:
        pc_parts.append(Cmp("detected_at", ">=", since))
        ev_parts.append(Cmp("event_time", ">=", since))
    if until:
        pc_parts.append(Cmp("detected_at", "<=", until))
        ev_parts.append(Cmp("event_time", "<=", until))
    want_pc = not kinds or "snapshot_diff" in kinds
    want_ev = not kinds or "audit_event" in kinds
    window = min(offset + limit, MAX_WINDOW)
    pc_cond, ev_cond = And(*pc_parts), And(*ev_parts)
    fetch: dict[str, Any] = {}
    if want_pc:
        fetch["pc"] = lambda: sqlq.select("history.pc", "perm_changes", cond=pc_cond,
                                          order=[Order("detected_at", True), Order("change_id")], limit=window)
        fetch["pc_n"] = lambda: sqlq.counts("history.pc", "perm_changes", cond=pc_cond)
    if want_ev:
        fetch["ev"] = lambda: sqlq.select("history.ev", "privilege_events", cond=ev_cond,
                                          order=[Order("event_time", True), Order("event_id")], limit=window)
        fetch["ev_n"] = lambda: sqlq.counts("history.ev", "privilege_events", cond=ev_cond)
    out = reader.parallel(fetch)
    items: list[dict] = []
    reads: list[reader.ReadResult] = []
    notes: list[str | None] = []
    total = 0
    facets = {"kind": {"snapshot_diff": 0, "audit_event": 0}}
    base = out.get("pc") or out.get("ev")
    if "pc" in out:
        items += [_change_item(r) for r in out["pc"].rows]
        total += out["pc_n"][0]
        facets["kind"]["snapshot_diff"] = out["pc_n"][0]
        reads.append(out["pc"])
    if "ev" in out:
        ev_rows, note = aligned(base, out["ev"], "privilege_events") if base is not out["ev"] else (out["ev"].rows, None)
        notes.append(note)
        if note is None:
            items += [_event_item(r) for r in ev_rows]
            total += out["ev_n"][0]
            facets["kind"]["audit_event"] = out["ev_n"][0]
            reads.append(out["ev"])
    items.sort(key=lambda r: (str(r.get("at") or ""), str(r.get("change_id") or r.get("event_id") or "")), reverse=True)
    page = items[offset: offset + limit]
    return {"items": clean(page), "total": total, "facets": facets}, with_notes(reader.combine(*reads), *notes)


def events(*, since: str | None = None, until: str | None = None, change_kind: str | None = None,
           sensitive: bool | None = None, actor: str | None = None, q: str | None = None, sandbox: bool | None = None,
           limit: int = 100, offset: int = 0) -> tuple[dict, reader.ReadResult]:
    since, until = _ts(since, "since"), _ts(until, "until")
    parts: list[sqlq.Cond] = []
    kinds = [k.strip().upper() for k in (change_kind or "").split(",") if k.strip()]
    if any(k not in CHANGE_KINDS for k in kinds):
        raise BadRequest(f"unknown change_kind in {change_kind!r}", code="invalid_filter")
    if kinds:
        parts.append(In("change_kind", kinds))
    if sensitive is not None:
        parts.append(Eq("is_sensitive", bool(sensitive)))
    if actor:
        parts.append(InLower("actor", [actor.strip()]))
    if since:
        parts.append(Cmp("event_time", ">=", since))
    if until:
        parts.append(Cmp("event_time", "<=", until))
    if q and q.strip():
        parts.append(Search(("target_principal", "securable", "actor", "action_name"), q.strip()[:200]))
    if sandbox is not None:
        parts.append(Eq("is_sandbox", bool(sandbox)))
    rows, total, facets, res = sqlq.page("events", "privilege_events", cond=And(*parts),
                                         order=[Order("event_time", True), Order("event_id")],
                                         limit=sqlq.clamp_limit(limit), offset=sqlq.clamp_offset(offset),
                                         facets=("change_kind", "is_sensitive"))
    items = [{**r, "privileges_added": loads(r.get("privileges_added"), []),
              "privileges_removed": loads(r.get("privileges_removed"), []),
              "request_params": loads(r.get("request_params"), {})} for r in rows]
    return {"items": items, "total": total, "facets": facets}, res


# ---------------------------------------------------------------------------------------------- diff (warehouse)

DIFF_LIMIT = 500
# perm_changes vocabulary (what the items carry) → how the diff is computed
HIST_DOMAINS = {"uc_grant": ("hist_uc_grants", "grant_key"), "ownership": ("hist_uc_grants", "grant_key"),
                "workspace_acl": ("hist_workspace_acls", "acl_key")}
CHANGE_DOMAINS = ("group_membership", "admin", "entitlement")          # no hist_* table → perm_changes between them
DIFF_ALIASES = {"uc": ["uc_grant", "ownership"], "uc_grants": ["uc_grant"], "workspace": ["workspace_acl"],
                "workspace_acls": ["workspace_acl"], "ws": ["workspace_acl"], "acl": ["workspace_acl"],
                "all": [*HIST_DOMAINS, *CHANGE_DOMAINS]}


def diff_domains(value: str | None) -> list[str]:
    """Both vocabularies: ``uc`` / ``workspace`` / ``all`` and the perm_changes domains (comma list allowed)."""
    out: list[str] = []
    for v in [x.strip().lower() for x in (value or "all").split(",") if x.strip()] or ["all"]:
        names = DIFF_ALIASES.get(v, [v])
        for n in names:
            if n not in HIST_DOMAINS and n not in CHANGE_DOMAINS:
                raise BadRequest(f"unknown domain {v!r} (uc, workspace, all, {', '.join([*HIST_DOMAINS, *CHANGE_DOMAINS])})",
                                 code="invalid_filter")
            if n not in out:
                out.append(n)
    return out


def _diff_sql(domain: str, include_inherited: bool) -> str:
    t, k = HIST_DOMAINS[domain]
    if domain in ("uc_grant", "ownership"):
        sel = (f"'{domain}' AS domain, x.securable_type AS securable_type, x.securable_full_name AS securable, "
               f"x.grantee AS principal, x.principal_key AS principal_key, x.privilege AS privilege, "
               f"x.inherited_from AS inherited_from, x.is_sensitive AS is_sensitive, x.is_sandbox AS is_sandbox, "
               f"x.grant_key AS row_key")
        own = "coalesce(is_ownership, false)" if domain == "ownership" else "NOT coalesce(is_ownership, false)"
        filt = f" AND {own}" + ("" if include_inherited or domain == "ownership" else " AND inherited_from IS NULL")
    else:
        sel = ("'workspace_acl' AS domain, x.object_type AS securable_type, coalesce(x.object_name, x.object_id) "
               "AS securable, x.principal_name AS principal, x.principal_key AS principal_key, "
               "x.permission_level AS privilege, x.inherited_from_object AS inherited_from, "
               "x.is_sensitive AS is_sensitive, x.is_sandbox AS is_sandbox, x.acl_key AS row_key")
        filt = "" if include_inherited else " AND NOT coalesce(inherited, false)"
    a = f"(SELECT * FROM {{uc}}.`{t}` WHERE snapshot_id = :from_snapshot{filt})"
    b = f"(SELECT * FROM {{uc}}.`{t}` WHERE snapshot_id = :to_snapshot{filt})"
    return (f"SELECT 'ADDED' AS change_type, {sel} FROM {b} x LEFT ANTI JOIN {a} y ON x.{k} = y.{k} "
            f"UNION ALL SELECT 'REMOVED' AS change_type, {sel} FROM {a} x LEFT ANTI JOIN {b} y ON x.{k} = y.{k}")


def _py_diff(domain: str, frm: str, to: str, include_inherited: bool) -> list[dict]:
    t, k = HIST_DOMAINS[domain]
    rows = reader.fixture_rows(t)

    def keep(r: dict) -> bool:
        if domain == "uc_grant":
            return not r.get("is_ownership") and (include_inherited or r.get("inherited_from") is None)
        if domain == "ownership":
            return bool(r.get("is_ownership"))
        return include_inherited or not r.get("inherited")

    a = {r[k]: r for r in rows if r.get("snapshot_id") == frm and keep(r)}
    b = {r[k]: r for r in rows if r.get("snapshot_id") == to and keep(r)}

    def item(ct: str, x: dict) -> dict:
        if domain in ("uc_grant", "ownership"):
            return {"change_type": ct, "domain": domain, "securable_type": x["securable_type"],
                    "securable": x["securable_full_name"], "principal": x["grantee"], "principal_key": x["principal_key"],
                    "privilege": x["privilege"], "inherited_from": x.get("inherited_from"),
                    "is_sensitive": bool(x.get("is_sensitive")), "is_sandbox": bool(x.get("is_sandbox")), "row_key": x[k]}
        return {"change_type": ct, "domain": "workspace_acl", "securable_type": x["object_type"],
                "securable": x.get("object_name") or x["object_id"], "principal": x.get("principal_name"),
                "principal_key": x["principal_key"], "privilege": x["permission_level"],
                "inherited_from": x.get("inherited_from_object"), "is_sensitive": bool(x.get("is_sensitive")),
                "is_sandbox": bool(x.get("is_sandbox")), "row_key": x[k]}

    return [item("ADDED", b[x]) for x in b if x not in a] + [item("REMOVED", a[x]) for x in a if x not in b]


DIFF_ORDER = [Order("change_type"), Order("is_sensitive", True), Order("securable"), Order("privilege"), Order("row_key")]


def _hist_diff(d: str, frm: str, to: str, include_inherited: bool) -> reader.ReadResult:
    sql = (f"SELECT *, count(*) OVER (PARTITION BY change_type) AS n_type FROM ({_diff_sql(d, include_inherited)}) z "
           f"ORDER BY change_type, is_sensitive DESC, securable, privilege, row_key LIMIT {DIFF_LIMIT}")

    def fx() -> list[dict]:
        rows = _py_diff(d, frm, to, include_inherited)
        n = {"ADDED": sum(1 for r in rows if r["change_type"] == "ADDED"),
             "REMOVED": sum(1 for r in rows if r["change_type"] == "REMOVED")}
        return [{**r, "n_type": n[r["change_type"]]} for r in sqlq.sort_rows(rows, DIFF_ORDER)[:DIFF_LIMIT]]

    res = reader.read_sql(f"sec.diff.{d}.{int(include_inherited)}", pg_sql=None, wh_sql=sql,
                          params={"from_snapshot": frm, "to_snapshot": to}, fixture=fx)
    res.table = HIST_DOMAINS[d][0]
    return res


def _changes_diff(domains: list[str], frm: str, to: str) -> tuple[list[dict], int, int, reader.ReadResult]:
    cond = And(In("domain", domains), Cmp("to_snapshot", ">", frm), Cmp("to_snapshot", "<=", to))
    out = reader.parallel({
        "rows": lambda: sqlq.select("diff.changes", "perm_changes", cond=cond,
                                    order=[Order("change_type"), Order("is_sensitive", True), Order("securable"),
                                           Order("privilege"), Order("change_id")], limit=DIFF_LIMIT),
        "n": lambda: sqlq.counts("diff.changes", "perm_changes", cond=cond, facets=("change_type",)),
    })
    _total, fac, n_res = out["n"]
    items = [{"change_type": r["change_type"], "domain": r["domain"], "securable_type": r["securable_type"],
              "securable": r["securable"], "principal": r["principal_name"], "principal_key": r["principal_key"],
              "privilege": r["privilege"], "inherited_from": None, "is_sensitive": bool(r.get("is_sensitive")),
              "is_sandbox": bool(r.get("is_sandbox")), "row_key": r["change_id"]} for r in out["rows"].rows]
    ct = fac.get("change_type", {})
    return items, int(ct.get("ADDED", 0)), int(ct.get("REMOVED", 0)), reader.combine(out["rows"], n_res)


def diff(*, from_snapshot: str | None = None, to_snapshot: str | None = None, domain: str | None = None,
         include_inherited: bool = False) -> tuple[dict, reader.ReadResult]:
    domains = diff_domains(domain)
    snaps_res = reader.read_table("perm_snapshots", columns=["snapshot_id", "collected_at", "status"],
                                  order_by="collected_at desc", limit=200)
    ids = [s["snapshot_id"] for s in snaps_res.rows]
    for v in (from_snapshot, to_snapshot):
        if v and (not v.strip().isdigit() or len(v.strip()) != 14):
            raise BadRequest("from_snapshot and to_snapshot must be snapshot ids (yyyyMMddHHmmss)",
                             code="invalid_snapshot", extra={"snapshots": ids[:20]})
    to = (to_snapshot or (ids[0] if ids else "")).strip()
    frm = (from_snapshot or (ids[1] if len(ids) > 1 else "")).strip()
    base = {"from_snapshot": frm or None, "to_snapshot": to or None, "domain": domain or "all", "domains": domains,
            "include_inherited": include_inherited, "limit": DIFF_LIMIT}
    if not frm or not to:
        return ({**base, "added": 0, "removed": 0, "items": [], "by_domain": {}, "snapshots": ids[:20]},
                with_notes(snaps_res, "a diff needs two snapshots — fewer are available"))
    if frm > to:
        frm, to = to, frm
        base.update(from_snapshot=frm, to_snapshot=to)
    fetch: dict[str, Any] = {d: (lambda d=d: _hist_diff(d, frm, to, include_inherited)) for d in domains
                             if d in HIST_DOMAINS}
    change_domains = [d for d in domains if d in CHANGE_DOMAINS]
    if change_domains:
        fetch["_changes"] = lambda: _changes_diff(change_domains, frm, to)
    out = reader.parallel(fetch)
    items: list[dict] = []
    added = removed = 0
    by_domain: dict[str, dict[str, int]] = {}
    reads: list[reader.ReadResult] = []
    for d in domains:
        if d in HIST_DOMAINS:
            res = out[d]
            reads.append(res)
            counts = {"ADDED": 0, "REMOVED": 0}
            for r in res.rows:
                counts[r.get("change_type")] = int(r.get("n_type") or 0)
                items.append({k: v for k, v in r.items() if k != "n_type"})
            by_domain[d] = {"added": counts["ADDED"], "removed": counts["REMOVED"]}
            added += counts["ADDED"]
            removed += counts["REMOVED"]
    if change_domains:
        c_items, c_add, c_rem, c_res = out["_changes"]
        reads.append(c_res)
        items += c_items
        for d in change_domains:
            by_domain[d] = {"added": sum(1 for i in c_items if i["domain"] == d and i["change_type"] == "ADDED"),
                            "removed": sum(1 for i in c_items if i["domain"] == d and i["change_type"] == "REMOVED")}
        added += c_add
        removed += c_rem
    items = sqlq.sort_rows(items, DIFF_ORDER)[:DIFF_LIMIT]
    data = {**base, "added": added, "removed": removed, "by_domain": by_domain, "items": clean(items),
            "truncated": added + removed > len(items)}
    res = reader.combine(*reads)
    res.table = "hist_uc_grants"
    return data, res
