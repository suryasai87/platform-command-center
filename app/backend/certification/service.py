"""Certification campaigns: materialise → activate → decide (keep / revoke / modify) → close. All audited."""
from __future__ import annotations

import datetime as dt
import logging
import re
from typing import Any

from psycopg.types.json import Jsonb

from backend.core import audit, lakebase, reader, writes
from backend.core.errors import BadRequest, Conflict, Forbidden, NotFound, StoreUnavailable
from backend.core.identity import is_email, normalise_email
from backend.core.jsonutil import clean, parse_ts

log = logging.getLogger("pcc.certification")
MAX_ITEMS = 2000
DECISIONS = ("keep", "revoke", "modify")
TIERS = ("admin", "owner", "manage", "elevated", "standard")
PRINCIPAL_TYPES = ("USER", "GROUP", "SERVICE_PRINCIPAL")
SCOPE_KEYS = ("securable_prefix", "privilege_tier", "principal_type", "sensitive_only", "privileged_only", "principal_keys")
MAX_PRINCIPAL_KEYS = 200
CAMPAIGN_COLS = ("campaign_id", "name", "scope", "created_by", "created_at", "due_at", "status", "item_count",
                 "decided_count", "version", "updated_at", "reviewer", "source", "as_of", "closed_by", "closed_at",
                 "activated_at")
ITEM_COLS = ("item_id", "campaign_id", "principal_key", "principal_name", "principal_type", "securable_type", "securable",
             "privilege", "path", "reviewer", "decision", "decided_by", "decided_at", "comment", "request_id",
             "is_sensitive", "is_sandbox", "grant_key", "version", "updated_at")


def _validate_scope(scope: dict | None) -> dict:
    scope = dict(scope or {})
    extra = sorted(set(scope) - set(SCOPE_KEYS))
    if extra:
        raise BadRequest(f"unknown scope field(s): {', '.join(extra)}", code="invalid_scope")
    out: dict[str, Any] = {}
    if scope.get("securable_prefix"):
        p = str(scope["securable_prefix"]).strip().strip("`").lower()
        if len(p) < 2 or not re.fullmatch(r"[a-z0-9_\-.]+", p):
            raise BadRequest("securable_prefix must be a catalog / schema / table name prefix", code="invalid_scope")
        out["securable_prefix"] = p
    if scope.get("privilege_tier"):
        t = str(scope["privilege_tier"]).lower()
        if t not in TIERS:
            raise BadRequest(f"privilege_tier must be one of {', '.join(TIERS)}", code="invalid_scope")
        out["privilege_tier"] = t
    if scope.get("principal_type"):
        t = str(scope["principal_type"]).upper()
        if t not in PRINCIPAL_TYPES:
            raise BadRequest(f"principal_type must be one of {', '.join(PRINCIPAL_TYPES)}", code="invalid_scope")
        out["principal_type"] = t
    if scope.get("principal_keys") is not None:
        keys = scope["principal_keys"]
        if not isinstance(keys, list) or not all(isinstance(k, str) and ":" in k for k in keys):
            raise BadRequest("principal_keys must be a list of principal keys (USER:<email>, SP:<application id>, "
                             "GROUP:<name>)", code="invalid_scope")
        keys = sorted({k.strip() for k in keys if k.strip()})
        if not keys or len(keys) > MAX_PRINCIPAL_KEYS:
            raise BadRequest(f"principal_keys must hold 1–{MAX_PRINCIPAL_KEYS} keys", code="invalid_scope")
        out["principal_keys"] = keys
    for k in ("sensitive_only", "privileged_only"):
        if scope.get(k) is not None:
            if not isinstance(scope[k], bool):
                raise BadRequest(f"{k} must be true or false", code="invalid_scope")
            out[k] = scope[k]
    if not (out.get("securable_prefix") or out.get("privileged_only") or out.get("privilege_tier") or out.get("principal_keys")):
        raise BadRequest("a campaign needs a securable_prefix, privilege_tier, principal_keys or privileged_only scope "
                         f"(the estate holds hundreds of thousands of grants; at most {MAX_ITEMS} items per campaign)",
                         code="invalid_scope")
    return out


def _like_escape(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def materialise(scope: dict) -> tuple[list[dict], str, str | None]:
    """Direct, non-ownership UC grants matching the scope. → (rows, source, as_of). Never synthetic (503)."""
    pg_where = ["g.inherited_from IS NULL", "NOT coalesce(g.is_ownership, false)"]
    wh_where = ["g.inherited_from IS NULL", "NOT coalesce(g.is_ownership, false)"]
    params: dict[str, Any] = {"limit": MAX_ITEMS + 1}
    pg_join = wh_join = ""
    if scope.get("securable_prefix"):
        params["prefix"] = _like_escape(scope["securable_prefix"])
        pg_where.append("g.securable_full_name LIKE %(prefix)s")
        wh_where.append("g.securable_full_name LIKE :prefix")
    if scope.get("principal_type"):
        params["ptype"] = scope["principal_type"]
        pg_where.append("g.grantee_type = %(ptype)s")
        wh_where.append("g.grantee_type = :ptype")
    if scope.get("principal_keys"):
        names = [f"pk{i}" for i in range(len(scope["principal_keys"]))]
        params.update(dict(zip(names, scope["principal_keys"])))
        pg_where.append("g.principal_key IN (" + ", ".join(f"%({n})s" for n in names) + ")")
        wh_where.append("g.principal_key IN (" + ", ".join(f":{n}" for n in names) + ")")
    if scope.get("sensitive_only"):
        pg_where.append("g.is_sensitive")
        wh_where.append("g.is_sensitive")
    if scope.get("privilege_tier"):
        params["tier"] = scope["privilege_tier"]
        pg_join = " JOIN {serving}.principals p ON p.principal_key = g.principal_key"
        pg_where.append("p.privilege_tier = %(tier)s")
        wh_join = " JOIN {uc}.principals p ON p.principal_key = g.principal_key"
        wh_where.append("p.privilege_tier = :tier")
    if scope.get("privileged_only"):
        pg_where.append("g.principal_key IN (SELECT principal_key FROM {serving}.privileged_identities)")
        wh_where.append("g.principal_key IN (SELECT principal_key FROM {uc}.privileged_identities)")
    cols = ("g.grant_key, g.securable_type, g.securable_full_name, g.grantee, g.principal_key, g.grantee_type, g.privilege, "
            "g.grantor, g.is_sensitive, g.is_sandbox, g.data_sensitivity, g.collected_at")
    res = reader.read_sql(
        "certification.materialise",
        pg_sql=f"SELECT {cols} FROM {{serving}}.uc_grants g{pg_join} WHERE {' AND '.join(pg_where)} "
               "ORDER BY g.securable_full_name, g.grantee, g.privilege LIMIT %(limit)s",
        wh_sql=f"SELECT {cols} FROM {{uc}}.uc_grants g{wh_join} WHERE {' AND '.join(wh_where)} "
               "ORDER BY g.securable_full_name, g.grantee, g.privilege LIMIT :limit",
        params=params)
    if res.source == "synthetic":
        raise StoreUnavailable("the grant snapshot (uc_grants) is not available from Lakebase or the warehouse — a campaign "
                               f"is never built from synthetic data ({res.degraded_reason})", code="snapshot_unavailable")
    return res.rows, res.source, res.as_of


def create_campaign(user: Any, *, name: str, scope: dict | None, due_at: str | None, reviewer: str | None,
                    request: Any = None) -> dict:
    nm = " ".join((name or "").split())
    if len(nm) < 3:
        raise BadRequest("a campaign name is required", code="validation")
    sc = _validate_scope(scope)
    due = parse_ts(due_at) if due_at else None
    if due_at and due is None:
        raise BadRequest("due_at must be an ISO date / timestamp", code="validation")
    rev = normalise_email(reviewer) or None
    if rev and not is_email(rev):
        raise BadRequest(f"reviewer must be an email address (got {reviewer!r})", code="invalid_email")
    writes.guard_write(user, roles=("security_admin",))
    rows, source, as_of = materialise(sc)
    if len(rows) > MAX_ITEMS:
        raise BadRequest(f"the scope matches more than {MAX_ITEMS} direct grants — narrow it (prefix, principal type, "
                         "sensitive only)", code="scope_too_broad")
    if not rows:
        raise BadRequest("the scope matches no direct grants in the latest snapshot", code="empty_scope")
    with writes.transaction() as conn:
        camp = lakebase.fetch_all(
            conn, "INSERT INTO cert_campaign (name, scope, created_by, due_at, status, item_count, reviewer, source, as_of) "
                  "VALUES (%s, %s, %s, %s, 'draft', %s, %s, %s, %s) RETURNING campaign_id",
            (nm, Jsonb(sc), user.email.lower(), due.replace(tzinfo=dt.timezone.utc) if due else None, 0, rev, source, as_of))
        cid = camp[0]["campaign_id"]
        n = 0
        with conn.cursor() as cur:
            for r in rows:
                path = [{"kind": "principal", "label": r.get("grantee"), "detail": r.get("grantee_type")},
                        {"kind": "grant", "label": f"{r.get('privilege')} on {str(r.get('securable_type') or '').lower()} "
                                                   f"{r.get('securable_full_name')}",
                         "detail": f"granted directly{' by ' + r['grantor'] if r.get('grantor') else ''}"}]
                cur.execute("INSERT INTO cert_item (campaign_id, principal_key, principal_name, principal_type, securable_type, "
                            "securable, privilege, path, reviewer, is_sensitive, is_sandbox, grant_key) VALUES "
                            "(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                            (cid, r.get("principal_key") or f"UNKNOWN:{r.get('grantee')}", r.get("grantee"),
                             r.get("grantee_type"), r.get("securable_type"), r.get("securable_full_name"), r.get("privilege"),
                             Jsonb(path), rev, bool(r.get("is_sensitive")), bool(r.get("is_sandbox")), r.get("grant_key")))
                n += cur.rowcount
        conn.execute("UPDATE cert_campaign SET item_count = %s WHERE campaign_id = %s", (n, cid))
        audit.record(user.email, "certification.create", "campaign", cid,
                     {"name": nm, "scope": sc, "items": n, "source": source, "as_of": as_of, "reviewer": rev},
                     request=request, conn=conn)
        out = _campaign(conn, cid)
    return clean(out)


def _campaign(conn: Any, cid: str, *, lock: bool = False) -> dict:
    rows = lakebase.fetch_all(conn, f"SELECT {', '.join(CAMPAIGN_COLS)} FROM cert_campaign WHERE campaign_id = %s"
                              + (" FOR UPDATE" if lock else ""), (cid,))
    if not rows:
        raise NotFound(f"no certification campaign {cid}")
    return rows[0]


def _progress(conn: Any, cid: str) -> dict:
    rows = lakebase.fetch_all(conn, "SELECT decision, count(*) AS n FROM cert_item WHERE campaign_id = %s GROUP BY decision",
                              (cid,))
    by = {d: 0 for d in ("pending", *DECISIONS)}
    for r in rows:
        by[r["decision"]] = int(r["n"])
    total = sum(by.values())
    return {"total": total, "decided": total - by["pending"], **by,
            "pct": round(100.0 * (total - by["pending"]) / total, 1) if total else 0.0}


def list_campaigns() -> dict:
    with lakebase.transaction() as conn:
        rows = lakebase.fetch_all(conn, f"SELECT {', '.join(CAMPAIGN_COLS)} FROM cert_campaign ORDER BY created_at DESC LIMIT 500")
        for r in rows:
            r["progress"] = _progress(conn, r["campaign_id"])
    return {"items": clean(rows), "total": len(rows)}


def get_campaign(cid: str, *, decision: str | None = None, q: str | None = None, limit: int = 1000, offset: int = 0) -> dict:
    with lakebase.transaction() as conn:
        camp = _campaign(conn, cid)
        clauses, params = ["campaign_id = %s"], [cid]
        if decision in ("pending", *DECISIONS):
            clauses.append("decision = %s")
            params.append(decision)
        if q:
            clauses.append("(principal_name ILIKE %s OR securable ILIKE %s OR privilege ILIKE %s)")
            params += [f"%{q}%"] * 3
        items = lakebase.fetch_all(conn, f"SELECT {', '.join(ITEM_COLS)} FROM cert_item WHERE {' AND '.join(clauses)} "
                                         "ORDER BY is_sensitive DESC, securable, principal_name, privilege LIMIT %s OFFSET %s",
                                   (*params, max(1, min(int(limit), 2000)), max(0, int(offset))))
        progress = _progress(conn, cid)
    return {"campaign": clean(camp), "items": clean(items), "progress": progress}


def _transition(cid: str, user: Any, *, to: str, request: Any, reason: str | None = None) -> dict:
    writes.guard_write(user, roles=("security_admin",))
    with writes.transaction() as conn:
        camp = _campaign(conn, cid, lock=True)
        allowed = {"active": ("draft",), "closed": ("active", "draft")}[to]
        if camp["status"] not in allowed:
            raise Conflict(f"the campaign is {camp['status']} — cannot move it to {to}", code="invalid_state")
        if to == "active" and int(camp["item_count"] or 0) == 0:
            raise Conflict("the campaign has no items", code="empty_campaign")
        if to == "active":
            conn.execute("UPDATE cert_campaign SET status = 'active', activated_at = now(), version = version + 1, "
                         "updated_at = now() WHERE campaign_id = %s", (cid,))
        else:
            conn.execute("UPDATE cert_campaign SET status = 'closed', closed_by = %s, closed_at = now(), version = version + 1, "
                         "updated_at = now() WHERE campaign_id = %s", (user.email.lower(), cid))
        prog = _progress(conn, cid)
        audit.record(user.email, f"certification.{'activate' if to == 'active' else 'close'}", "campaign", cid,
                     {"from": camp["status"], "to": to, "progress": prog,
                      "reason": " ".join((reason or "").split()) or None}, request=request, conn=conn)
        out = _campaign(conn, cid)
    return {**clean(out), "progress": prog}


def activate(cid: str, user: Any, *, reason: str | None = None, request: Any = None) -> dict:
    return _transition(cid, user, to="active", request=request, reason=reason)


def close(cid: str, user: Any, *, reason: str | None = None, request: Any = None) -> dict:
    return _transition(cid, user, to="closed", request=request, reason=reason)


def _item(conn: Any, cid: str, item_id: str, *, lock: bool = False) -> dict:
    rows = lakebase.fetch_all(conn, f"SELECT {', '.join(ITEM_COLS)} FROM cert_item WHERE item_id = %s AND campaign_id = %s"
                              + (" FOR UPDATE" if lock else ""), (item_id, cid))
    if not rows:
        raise NotFound(f"no item {item_id} in campaign {cid}")
    return rows[0]


def _check_decide(conn: Any, cid: str, item: dict, user: Any) -> dict:
    camp = _campaign(conn, cid)
    if camp["status"] != "active":
        raise Conflict(f"the campaign is {camp['status']} — decisions are taken while it is active", code="invalid_state")
    reviewer = (item.get("reviewer") or camp.get("reviewer") or "").lower()
    if not (user.can("security_admin") or (reviewer and reviewer == user.email.lower())):
        raise Forbidden("only the item's reviewer or a security admin can decide", code="forbidden",
                        extra={"required_roles": ["security_admin"]})
    if item["decision"] != "pending":
        raise Conflict(f"the item is already decided ({item['decision']})", code="already_decided")
    return camp


def _record_decision(conn: Any, cid: str, item_id: str, user: Any, decision: str, comment: str | None,
                     request_id: str | None, request: Any) -> None:
    conn.execute("UPDATE cert_item SET decision = %s, decided_by = %s, decided_at = now(), comment = %s, request_id = %s, "
                 "version = version + 1, updated_at = now() WHERE item_id = %s",
                 (decision, user.email.lower(), comment, request_id, item_id))
    conn.execute("UPDATE cert_campaign SET decided_count = (SELECT count(*) FROM cert_item WHERE campaign_id = %s AND "
                 "decision <> 'pending'), version = version + 1, updated_at = now() WHERE campaign_id = %s", (cid, cid))
    audit.record(user.email, "certification.decide", "cert_item", item_id,
                 {"campaign_id": cid, "decision": decision, "comment": comment, "request_id": request_id},
                 request=request, conn=conn)


def decide(cid: str, item_id: str, user: Any, *, decision: str, comment: str | None, request: Any = None) -> dict:
    d = (decision or "").strip().lower()
    if d not in DECISIONS:
        raise BadRequest(f"decision must be one of {', '.join(DECISIONS)}", code="invalid_decision")
    text = " ".join((comment or "").split()) or None
    if d in ("revoke", "modify") and (not text or len(text) < 3):
        raise BadRequest(f"a comment is required to {d} access", code="comment_required")
    writes.guard_write(user)
    with lakebase.transaction() as conn:
        item = _item(conn, cid, item_id)
        _check_decide(conn, cid, item, user)
    if d != "revoke":
        with writes.transaction() as conn:
            item = _item(conn, cid, item_id, lock=True)
            _check_decide(conn, cid, item, user)
            _record_decision(conn, cid, item_id, user, d, text, None, request)
            out = _item(conn, cid, item_id)
        return {**clean(out), "request": None}
    from backend.remediation import catalogue as cat
    from backend.remediation import service

    stype = str(item.get("securable_type") or "").upper()
    if stype not in cat.UC_SECURABLE_TYPES:
        raise BadRequest(f"cannot revoke on securable type {stype!r}", code="invalid_params")
    params = {"securable_type": stype, "securable_full_name": item["securable"], "principal": item["principal_name"],
              "privileges": [item["privilege"]]}

    def link(conn: Any, req: dict) -> None:
        locked = _item(conn, cid, item_id, lock=True)
        _check_decide(conn, cid, locked, user)
        _record_decision(conn, cid, item_id, user, "revoke", text, req["request_id"], request)

    req = service.create_request(user, origin_type="certification", origin_id=item_id, action_type="uc_revoke",
                                 params=params, reason=f"certification revoke: {text}", request=request, check_role=False,
                                 on_created=link)
    with lakebase.transaction() as conn:
        out = _item(conn, cid, item_id)
    return {**clean(out), "request": req}


def bulk_decide(cid: str, item_ids: list[str], user: Any, *, decision: str, comment: str | None,
                request: Any = None) -> dict:
    if not item_ids or len(item_ids) > 500:
        raise BadRequest("item_ids must hold 1–500 ids", code="validation")
    if (decision or "").lower() not in DECISIONS:
        raise BadRequest(f"decision must be one of {', '.join(DECISIONS)}", code="invalid_decision")
    writes.guard_write(user)
    done, errors = [], []
    for iid in dict.fromkeys(item_ids):
        try:
            done.append(decide(cid, iid, user, decision=decision, comment=comment, request=request))
        except (BadRequest, Conflict, Forbidden, NotFound) as exc:
            errors.append({"item_id": iid, "detail": exc.detail, "code": exc.code})
    return {"decided": len(done), "errors": errors, "items": done,
            "request_ids": [d["request_id"] for d in done if d.get("request_id")]}
