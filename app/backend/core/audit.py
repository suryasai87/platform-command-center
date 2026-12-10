"""Tamper-evident audit trail — ``pcc.audit_log`` (``contracts/app_store.md``).

One append-only, hash-chained row per app action that matters (role changes, alert triage, requests, approvals,
executions, exports, configuration edits)::

    hash = sha256( prev_hash || canonical_json(row without hash) )

* ``row without hash`` = ``{seq, at, actor, actor_roles, action, subject_type, subject_id, detail, ip, user_agent,
  prev_hash}``; ``at`` is ISO-8601 UTC with microseconds (``2026-12-09T10:11:12.123456Z``), ``actor_roles`` sorted,
  ``detail`` normalised by ``jsonutil.canonical`` (what is hashed is exactly what jsonb stores and returns).
* The first row's ``prev_hash`` is 64 zeros (``GENESIS``).
* Inserts are serialised with ``pg_advisory_xact_lock`` so the chain never forks; ``seq`` is taken after the lock.
* UPDATE / DELETE / TRUNCATE on ``audit_log`` raise (trigger in migration 001) — for everyone, incl. the owner.
* ``record(..., conn=conn)`` writes inside the caller's transaction, so the audit row commits or rolls back with
  the change it describes; without ``conn`` it opens its own governed transaction.
* ``verify_chain()`` recomputes the chain (``GET /api/audit/verify``, backend-workflow track).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
from typing import Any, Sequence

from psycopg import sql
from psycopg.types.json import Jsonb

from backend.core.config import get_settings
from backend.core.errors import BadRequest
from backend.core.jsonutil import canonical, canonical_json, clean, iso_ts

log = logging.getLogger("pcc.audit")

GENESIS = "0" * 64
AUDIT_LOCK_KEY = 7_420_261_209          # pg_advisory_xact_lock key serialising audit inserts
HASHED_FIELDS = ("seq", "at", "actor", "actor_roles", "action", "subject_type", "subject_id", "detail", "ip",
                 "user_agent", "prev_hash")
VERIFY_BATCH = 2000


def _t() -> sql.Composed:
    return sql.SQL("{}.{}").format(sql.Identifier(get_settings().app_schema), sql.Identifier("audit_log"))


def _ts(value: Any) -> str:
    """Canonical timestamp text of ``at`` (UTC, microseconds)."""
    if isinstance(value, str):
        return value
    if value.tzinfo is not None:
        value = value.astimezone(dt.timezone.utc).replace(tzinfo=None)
    return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def payload(row: dict) -> dict:
    """The hashed part of a row (``HASHED_FIELDS``), canonicalised."""
    return {
        "seq": int(row["seq"]),
        "at": _ts(row["at"]),
        "actor": row["actor"],
        "actor_roles": sorted(row.get("actor_roles") or []),
        "action": row["action"],
        "subject_type": row["subject_type"],
        "subject_id": row["subject_id"],
        "detail": canonical(row.get("detail") if row.get("detail") is not None else {}),
        "ip": row.get("ip"),
        "user_agent": row.get("user_agent"),
        "prev_hash": row["prev_hash"],
    }


def row_hash(row: dict) -> str:
    """``sha256(prev_hash || canonical_json(row without hash))`` as lowercase hex."""
    p = payload(row)
    return hashlib.sha256((p["prev_hash"] + canonical_json(p)).encode("utf-8")).hexdigest()


def _client_ip(request: Any) -> str | None:
    if request is None:
        return None
    headers = getattr(request, "headers", None)
    fwd = headers.get("x-forwarded-for") if headers is not None else None
    if fwd:
        return fwd.split(",")[0].strip()[:64] or None
    client = getattr(request, "client", None)
    return getattr(client, "host", None)


def _user_agent(request: Any) -> str | None:
    headers = getattr(request, "headers", None) if request is not None else None
    ua = headers.get("user-agent") if headers is not None else None
    return ua[:300] if ua else None


def _roles_for(actor: str) -> list[str]:
    from backend.core import roles
    from backend.core.identity import is_email

    if not is_email(actor):
        return []           # system actors (e.g. "system:alerts-poller") hold no in-app role
    try:
        return sorted(roles.roles_of(actor))
    except Exception:  # noqa: BLE001
        return []


def record(actor: str, action: str, subject_type: str, subject_id: str, detail: Any = None, *,
           request: Any = None, conn: Any = None, actor_roles: Sequence[str] | None = None) -> int:
    """Append one audit row and return its ``seq``.

    ``actor``: user email or ``system:<component>``; ``action``: dotted verb (``role.grant``, ``alert.status``,
    ``request.execute`` …); ``detail``: JSON-able dict (reasons, before/after, flags such as ``BREAK_GLASS``).
    ``request``: the FastAPI request (client ip + user agent). ``conn``: write inside the caller's transaction."""
    if not actor or not action or not subject_type or subject_id is None or str(subject_id) == "":
        raise BadRequest("audit rows need actor, action, subject_type and subject_id", code="audit_invalid")
    if conn is None:
        from backend.core import writes

        with writes.transaction() as c:
            return _insert(c, actor, action, subject_type, str(subject_id), detail, request, actor_roles)
    return _insert(conn, actor, action, subject_type, str(subject_id), detail, request, actor_roles)


def _insert(conn: Any, actor: str, action: str, subject_type: str, subject_id: str, detail: Any, request: Any,
            actor_roles: Sequence[str] | None) -> int:
    actor = actor.strip().lower() if "@" in actor else actor.strip()
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))
    last = conn.execute(sql.SQL("SELECT hash FROM {} ORDER BY seq DESC LIMIT 1").format(_t())).fetchone()
    prev_hash = last[0] if last else GENESIS
    seq_name = sql.Identifier(get_settings().app_schema, "audit_log").as_string(conn)
    seq = int(conn.execute("SELECT nextval(pg_get_serial_sequence(%s, 'seq'))", (seq_name,)).fetchone()[0])
    row = {
        "seq": seq, "at": dt.datetime.now(dt.timezone.utc), "actor": actor,
        "actor_roles": sorted(actor_roles) if actor_roles is not None else _roles_for(actor),
        "action": action, "subject_type": subject_type, "subject_id": subject_id,
        "detail": canonical(detail if detail is not None else {}), "ip": _client_ip(request),
        "user_agent": _user_agent(request), "prev_hash": prev_hash,
    }
    h = row_hash(row)
    conn.execute(
        sql.SQL("INSERT INTO {} (seq, at, actor, actor_roles, action, subject_type, subject_id, detail, ip, user_agent, "
                "prev_hash, hash) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)").format(_t()),
        (seq, row["at"], actor, row["actor_roles"], action, subject_type, subject_id, Jsonb(row["detail"]),
         row["ip"], row["user_agent"], prev_hash, h))
    return seq


def verify_chain(since_seq: int | None = None) -> dict:
    """Recompute the chain from ``since_seq`` (default: the start). Never raises for a broken chain — it reports::

        {"ok": bool, "checked": n, "first_bad_seq": int | None, "reason": str | None,
         "last_seq": int | None, "last_hash": str | None, "verified_at": "...Z"}

    Raises StoreUnavailable when Lakebase is unreachable."""
    from backend.core import lakebase

    cols = sql.SQL(", ").join(sql.Identifier(c) for c in (*HASHED_FIELDS, "hash"))
    checked, first_bad, reason, last_seq, last_hash = 0, None, None, None, None
    with lakebase.connection() as conn:
        with conn.transaction():
            prev_hash = GENESIS
            if since_seq is not None:
                r = conn.execute(sql.SQL("SELECT hash FROM {} WHERE seq < %s ORDER BY seq DESC LIMIT 1").format(_t()),
                                 (int(since_seq),)).fetchone()
                prev_hash = r[0] if r else GENESIS
            stmt = sql.SQL("SELECT {} FROM {}").format(cols, _t())
            params: tuple = ()
            if since_seq is not None:
                stmt = stmt + sql.SQL(" WHERE seq >= %s")
                params = (int(since_seq),)
            stmt = stmt + sql.SQL(" ORDER BY seq")
            with conn.cursor(name="pcc_audit_verify") as cur:
                cur.itersize = VERIFY_BATCH
                cur.execute(stmt, params or None)
                names = [*HASHED_FIELDS, "hash"]
                for values in cur:
                    row = dict(zip(names, values))
                    checked += 1
                    if row["prev_hash"] != prev_hash:
                        first_bad, reason = int(row["seq"]), "prev_hash does not match the previous row (a row was removed, inserted or reordered)"
                        break
                    if row_hash(row) != row["hash"]:
                        first_bad, reason = int(row["seq"]), "hash does not match the row content (the row was changed)"
                        break
                    prev_hash = row["hash"]
                    last_seq, last_hash = int(row["seq"]), row["hash"]
    return {"ok": first_bad is None, "checked": checked, "first_bad_seq": first_bad, "reason": reason,
            "last_seq": last_seq, "last_hash": last_hash, "verified_at": iso_ts(dt.datetime.now(dt.timezone.utc))}


def recent(limit: int = 100, *, subject_type: str | None = None, subject_id: str | None = None,
           actor: str | None = None, before_seq: int | None = None) -> list[dict]:
    """Newest first (``limit`` clamped to 1…1000). Raises StoreUnavailable when Lakebase is unreachable."""
    from backend.core import lakebase

    limit = max(1, min(int(limit or 100), 1000))
    clauses, params = [], []
    for col, val in (("subject_type", subject_type), ("subject_id", subject_id), ("actor", actor)):
        if val:
            clauses.append(sql.SQL("{} = %s").format(sql.Identifier(col)))
            params.append(val)
    if before_seq is not None:
        clauses.append(sql.SQL("seq < %s"))
        params.append(int(before_seq))
    where = sql.SQL(" WHERE ") + sql.SQL(" AND ").join(clauses) if clauses else sql.SQL("")
    stmt = sql.SQL("SELECT seq, at, actor, actor_roles, action, subject_type, subject_id, detail, ip, user_agent, "
                   "prev_hash, hash FROM {}{} ORDER BY seq DESC LIMIT {}").format(_t(), where, sql.Literal(limit))
    return clean(lakebase.app_query(stmt, params or None))
