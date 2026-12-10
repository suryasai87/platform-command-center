"""User picker for the "grant a role" dialog: people who signed in to the app (``pcc.user_seen``) + a SCIM search of
the workspace as the app service principal. Any e-mail domain may be granted a role; the picker only helps typing.

Never raises: a store or SCIM failure answers whatever the other source found, with ``degraded_reason`` saying why.
The SCIM filter value is sanitised (``"`` and ``\\`` stripped, length-capped) — it is a filter expression, not SQL.
"""
from __future__ import annotations

import concurrent.futures
import itertools
import logging
from typing import Any

from backend.core import config, lakebase
from backend.core.jsonutil import clean

log = logging.getLogger("pcc.admin.users")
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="pcc-scim")
SCIM_TIMEOUT_S = 6.0
LIMIT = 20


def sanitize(q: str | None) -> str:
    out = "".join(ch for ch in (q or "") if ch not in '"\\' and (ch.isprintable()))
    return " ".join(out.split())[:100]


def _seen(q: str) -> list[dict]:
    if q:
        pat = "%" + q.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        rows = lakebase.app_query(
            "SELECT email, display_name, last_seen_at FROM user_seen WHERE lower(email) LIKE %s "
            "OR lower(coalesce(display_name, '')) LIKE %s ORDER BY last_seen_at DESC LIMIT 20", (pat, pat))
    else:
        rows = lakebase.app_query("SELECT email, display_name, last_seen_at FROM user_seen "
                                  "ORDER BY last_seen_at DESC LIMIT 20")
    return clean(rows)


def _scim(q: str) -> list[dict]:
    w = config.workspace_client()
    flt = f'userName co "{q}" or displayName co "{q}"'
    users = itertools.islice(w.users.list(filter=flt, attributes="userName,displayName,active", count=LIMIT), LIMIT)
    out = []
    for u in users:
        name = (getattr(u, "user_name", None) or "").strip().lower()
        if name:
            out.append({"email": name, "display_name": getattr(u, "display_name", None),
                        "active": getattr(u, "active", None)})
    return out


def search(q: str | None) -> tuple[dict, str | None]:
    qq = sanitize(q)
    notes: list[str] = []
    seen: list[dict] = []
    scim: list[dict] = []
    fut = _pool.submit(_scim, qq) if qq else None
    try:
        seen = _seen(qq)
    except Exception as exc:  # noqa: BLE001
        notes.append(f"signed-in users unavailable ({str(getattr(exc, 'detail', exc))[:120]})")
    if fut is not None:
        try:
            scim = fut.result(timeout=SCIM_TIMEOUT_S)
        except concurrent.futures.TimeoutError:
            notes.append("workspace directory search timed out")
        except Exception as exc:  # noqa: BLE001
            notes.append(f"workspace directory search failed ({type(exc).__name__}: {str(exc)[:120]})")
    by_email: dict[str, dict[str, Any]] = {}
    for u in scim:
        by_email[u["email"]] = {"email": u["email"], "display_name": u.get("display_name"), "source": "scim",
                                "is_workspace_user": True, "active": u.get("active"), "last_seen_at": None}
    for u in seen:
        e = str(u["email"]).lower()
        if e in by_email:
            by_email[e]["last_seen_at"] = u.get("last_seen_at")
            by_email[e]["display_name"] = by_email[e]["display_name"] or u.get("display_name")
            continue
        # signed in to this app through the workspace's app proxy → a workspace identity
        by_email[e] = {"email": e, "display_name": u.get("display_name"), "source": "seen", "is_workspace_user": True,
                       "active": None, "last_seen_at": u.get("last_seen_at")}
    ql = qq.lower()

    def rank(u: dict) -> tuple:
        e, d = u["email"], str(u.get("display_name") or "").lower()
        return (0 if e == ql else 1 if e.startswith(ql) or d.startswith(ql) else 2, e)

    items = sorted(by_email.values(), key=rank)[:LIMIT]
    return {"items": items, "total": len(items), "q": qq}, ("; ".join(notes) or None)
