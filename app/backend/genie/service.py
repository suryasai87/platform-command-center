"""Ask Genie — the Conversation API as the app service principal. READ-ONLY: Genie answers, it never acts.

Flow of ``ask(question, conversation_id)``:

1. space id: ``PCC_GENIE_SPACE_ID`` (settings) → ``app_settings`` key ``genie_space_id`` (Lakebase ``pcc_serving``
   → gold, written by the collector's genie_space task);
2. ``POST …/start-conversation`` (or ``POST …/conversations/{id}/messages`` to continue), then poll
   ``GET …/messages/{id}`` until COMPLETED / FAILED / CANCELLED / QUERY_RESULT_EXPIRED or ``POLL_TIMEOUT_S``;
3. the query attachment's result (``GET …/attachments/{id}/query-result``); when it has no rows — a known quirk of
   service-principal callers — the attachment SQL is re-run on the warehouse (``core.warehouse.query``) wrapped as
   ``SELECT * FROM (<sql>) LIMIT 500`` after a read-only check (one statement, SELECT / WITH, no DDL / DML keyword).

Every failure becomes a labelled answer (status UNAVAILABLE / FAILED / TIMEOUT / ERROR) — never a 5xx. This module
imports nothing that can change the platform (a test checks it): the UI links to the matching app page instead.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from typing import Any

from backend.core import config, reader, warehouse
from backend.core.config import get_settings
from backend.core.jsonutil import clean

log = logging.getLogger("pcc.genie")

POLL_TIMEOUT_S = 90.0
RESUME_TIMEOUT_S = 20.0
POLL_INTERVALS_S = (1.0, 1.5, 2.0, 2.5, 3.0)
TERMINAL = {"COMPLETED", "FAILED", "CANCELLED", "QUERY_RESULT_EXPIRED"}
MAX_ROWS = 500
MAX_QUESTION = 2000
SPACE_TTL_S = 300.0
API = "/api/2.0/genie/spaces"

# shown when the space cannot list its own sample questions (same intent as the collector's genie_space task)
DEFAULT_QUESTIONS = [
    "What is our billed spend month to date and the projected month-end total?",
    "Which 5 products had the highest billed cost in the last 30 days?",
    "Show daily billed cost for the last 30 days",
    "Which optimization recommendations have the largest estimated monthly savings?",
    "Which identities drove the most billed cost in the last 30 days?",
    "How many open risk findings are there per severity and category?",
    "Which service principals are workspace admins?",
    "Which privileged identities have been dormant for more than 30 days?",
]

# gold table named in the answer SQL → the app page that investigates (and, through its workflow, remediates) it
RELATED_PAGES = [
    ("cost_anomalies", "/cost/anomalies", "Cost anomalies"),
    ("cost_forecast", "/cost/budgets", "Budgets & forecast"),
    ("optimization_recs", "/cost/optimization", "Optimisation"),
    ("compute_inventory", "/cost/optimization", "Optimisation"),
    ("job_cost", "/cost/optimization", "Optimisation"),
    ("cost_by_query", "/cost/explorer?group_by=warehouse", "Cost explorer"),
    ("cost_daily", "/cost/explorer", "Cost explorer"),
    ("risk_findings", "/security/findings", "Security findings"),
    ("privileged_identities", "/security/privileged", "Privileged access"),
    ("principals", "/security/access", "Access explorer"),
    ("uc_grants", "/security/access", "Access explorer"),
    ("workspace_acls", "/security/access", "Access explorer"),
    ("perm_changes", "/security/history", "Permission history"),
    ("privilege_events", "/security/history", "Permission history"),
]


# ---------------------------------------------------------------------------------------------- space

def resolve_space_id() -> tuple[str | None, str, str | None]:
    """→ (space id, where it came from, reason when missing)."""
    s = get_settings()
    if s.genie_space_id:
        return s.genie_space_id, "settings (PCC_GENIE_SPACE_ID)", None
    res = reader.read_sql("genie.space_id",
                          pg_sql="SELECT value, collected_at FROM {serving}.app_settings WHERE key = %(k)s",
                          wh_sql="SELECT value, collected_at FROM {uc}.app_settings WHERE key = :k",
                          params={"k": "genie_space_id"}, fixture=None)
    value = next((r.get("value") for r in res.rows if r.get("value")), None)
    if value:
        return str(value), f"app_settings ({res.source})", None
    return None, "none", ("no Genie space recorded yet — run the setup job's genie_space task (it writes app_settings "
                          f"key genie_space_id){'; ' + res.degraded_reason if res.degraded_reason else ''}")


_space_cache: dict[str, tuple[float, dict]] = {}
_space_lock = threading.Lock()


def _sample_questions(space: dict) -> list[str]:
    from backend.core.jsonutil import loads

    ser = loads(space.get("serialized_space"), None)
    out: list[str] = []
    if isinstance(ser, dict):
        for q in ((ser.get("config") or {}).get("sample_questions") or []):
            text = q.get("question")
            text = text[0] if isinstance(text, list) and text else text
            if isinstance(text, str) and text.strip():
                out.append(text.strip())
    return out


def space_info() -> dict:
    """``{available, space_id, title, description, sample_questions, url, reason}`` (never raises)."""
    sid, origin, reason = resolve_space_id()
    host = config.workspace_host()
    if not sid:
        return {"available": False, "space_id": None, "title": None, "description": None,
                "sample_questions": DEFAULT_QUESTIONS, "url": None, "space_id_source": origin, "reason": reason}
    with _space_lock:
        hit = _space_cache.get(sid)
    if hit and time.time() - hit[0] < SPACE_TTL_S:
        return dict(hit[1])
    w = config.workspace_client()
    space: dict = {}
    error = None
    for query in ({"include_serialized_space": "true"}, None):
        try:
            space = w.api_client.do("GET", f"{API}/{sid}", query=query) or {}
            break
        except Exception as exc:
            error = f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
    questions = _sample_questions(space) or DEFAULT_QUESTIONS
    info = {"available": bool(space), "space_id": sid, "title": space.get("title"),
            "description": space.get("description"), "warehouse_id": space.get("warehouse_id"),
            "sample_questions": questions, "url": f"{host}/genie/rooms/{sid}" if host else None,
            "space_id_source": origin,
            "reason": None if space else f"the Genie space could not be read as the app identity ({error})"}
    if space:
        with _space_lock:
            _space_cache[sid] = (time.time(), info)
    return dict(info)


def reset() -> None:
    with _space_lock:
        _space_cache.clear()


# ---------------------------------------------------------------------------------------------- read-only SQL guard

_LITERALS = re.compile(r"'(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\"|`[^`]*`", re.DOTALL)
_COMMENTS = re.compile(r"--[^\n]*|/\*.*?\*/", re.DOTALL)
_FORBIDDEN = re.compile(
    r"\b(insert|update|delete|merge|drop|create|alter|truncate|grant|revoke|call|copy|optimize|vacuum|refresh|msck|"
    r"restore|undrop|repair|cache|uncache|load|put|install|execute|exec|deny|export)\b", re.IGNORECASE)


def read_only_sql(sql: str | None) -> str | None:
    """The statement without trailing ``;`` if it is a single read-only SELECT / WITH, else None."""
    if not sql or not sql.strip():
        return None
    body = _COMMENTS.sub(" ", sql).strip()
    while body.endswith(";"):
        body = body[:-1].rstrip()
    probe = _LITERALS.sub("''", body)
    if ";" in probe:
        return None
    head = probe.lstrip("( \n\t").lower()
    if not (head.startswith("select") or head.startswith("with")):
        return None
    if _FORBIDDEN.search(probe):
        return None
    return body


# ---------------------------------------------------------------------------------------------- conversation

_INT = {"INT", "LONG", "SHORT", "BYTE", "INTEGER", "BIGINT", "SMALLINT", "TINYINT"}
_FLOAT = {"DOUBLE", "FLOAT", "DECIMAL", "REAL", "NUMERIC"}


def _coerce(value: Any, type_name: str) -> Any:
    if value is None:
        return None
    t = (type_name or "").upper()
    try:
        if t in _INT:
            return int(float(value))
        if t in _FLOAT:
            return float(value)
        if t == "BOOLEAN":
            return str(value).lower() in ("true", "1")
    except (TypeError, ValueError):
        return value
    return value


def _related(sql: str | None) -> list[dict]:
    if not sql:
        return []
    low = sql.lower()
    out, seen = [], set()
    for table, route, label in RELATED_PAGES:
        if re.search(rf"\b{table}\b", low) and route not in seen:
            seen.add(route)
            out.append({"route": route, "label": label, "table": table})
    return out[:3]


def _parse_message(msg: dict) -> dict:
    text_parts, sql, description, attachment_id, row_count, suggested = [], None, None, None, None, []
    for att in msg.get("attachments") or []:
        if att.get("text") and (att["text"].get("content") or "").strip():
            text_parts.append(att["text"]["content"].strip())
        q = att.get("query")
        if q and sql is None:
            sql = q.get("query")
            description = q.get("description")
            attachment_id = att.get("attachment_id") or att.get("id")
            row_count = (q.get("query_result_metadata") or {}).get("row_count")
        sq = att.get("suggested_questions")
        if sq:
            qs = sq.get("questions") if isinstance(sq, dict) else sq
            suggested += [x for x in (qs or []) if isinstance(x, str)]
    err = msg.get("error")
    if isinstance(err, dict):
        err = err.get("error") or err.get("message") or str(err)
    return {"text": "\n\n".join(text_parts) or None, "sql": sql, "description": description,
            "attachment_id": attachment_id, "row_count": row_count, "suggested": suggested, "error": err}


def _answer(status: str, text: str | None, *, conversation_id: str | None = None, message_id: str | None = None,
            sql: str | None = None, description: str | None = None, columns: list | None = None,
            column_types: list | None = None, rows: list | None = None, row_count: int | None = None,
            rows_source: str | None = None, suggested: list[str] | None = None, space: dict | None = None,
            elapsed_ms: int | None = None, note: str | None = None) -> dict:
    rows = rows or []
    return clean({
        "conversation_id": conversation_id, "message_id": message_id, "status": status, "text": text, "sql": sql,
        "description": description, "columns": columns or [], "column_types": column_types or [],
        "rows": rows[:MAX_ROWS], "row_count": row_count if row_count is not None else len(rows),
        "truncated": len(rows) > MAX_ROWS or (row_count is not None and row_count > min(len(rows), MAX_ROWS)),
        "rows_source": rows_source, "suggested_questions": (suggested or (space or {}).get("sample_questions")
                                                            or DEFAULT_QUESTIONS)[:6],
        "related_pages": _related(sql), "space_id": (space or {}).get("space_id"),
        "space_url": (space or {}).get("url"), "elapsed_ms": elapsed_ms, "note": note,
        "read_only": True,
    })


def _poll(w: Any, sid: str, cid: str, mid: str, timeout_s: float) -> dict:
    deadline = time.monotonic() + timeout_s
    i = 0
    msg: dict = {}
    while True:
        msg = w.api_client.do("GET", f"{API}/{sid}/conversations/{cid}/messages/{mid}") or {}
        if msg.get("status") in TERMINAL:
            return msg
        if time.monotonic() >= deadline:
            return {**msg, "status": msg.get("status") or "SUBMITTED", "_timeout": True}
        time.sleep(min(POLL_INTERVALS_S[min(i, len(POLL_INTERVALS_S) - 1)], max(0.0, deadline - time.monotonic())))
        i += 1


def _result(w: Any, sid: str, cid: str, mid: str, parsed: dict) -> tuple[list, list, list, int | None, str | None, str | None]:
    """→ (columns, types, rows, row_count, rows_source, note)."""
    columns: list = []
    types: list = []
    rows: list = []
    note = None
    if parsed["attachment_id"]:
        try:
            res = w.api_client.do("GET", f"{API}/{sid}/conversations/{cid}/messages/{mid}/attachments/"
                                         f"{parsed['attachment_id']}/query-result") or {}
            sr = res.get("statement_response") or {}
            cols = ((sr.get("manifest") or {}).get("schema") or {}).get("columns") or []
            columns = [c.get("name") for c in cols]
            types = [str(c.get("type_name") or "STRING").upper() for c in cols]
            data = (sr.get("result") or {}).get("data_array") or []
            rows = [[_coerce(v, types[i] if i < len(types) else "STRING") for i, v in enumerate(r)] for r in data]
            total = (sr.get("manifest") or {}).get("total_row_count")
            if rows:
                return columns, types, rows, total if total is not None else len(rows), "genie", None
        except Exception as exc:
            note = f"Genie query result unavailable ({type(exc).__name__}: {' '.join(str(exc).split())[:160]})"
    sql = read_only_sql(parsed["sql"])
    if parsed["sql"] and sql is None:
        return columns, types, [], parsed["row_count"], None, "the generated SQL was not re-run: it is not a single read-only SELECT"
    if not sql:
        return columns, types, [], parsed["row_count"], None, note
    try:
        recs = warehouse.query(f"SELECT * FROM ({sql}) AS genie_answer LIMIT {MAX_ROWS}", timeout_s=50)
    except Exception as exc:
        why = f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
        return columns, types, [], parsed["row_count"], None, f"re-running the answer SQL on the warehouse failed ({why})"
    if recs:
        columns = list(recs[0].keys())
        types = types if len(types) == len(columns) else []
    rows = [[r.get(c) for c in columns] for r in recs]
    if not rows:
        return columns, types, [], 0, "warehouse_rerun", ("the answer has no rows (confirmed by re-running the "
                                                          "read-only SQL on the SQL warehouse)")
    return columns, types, rows, len(rows), "warehouse_rerun", (
        "Genie returned the SQL without rows (a known service-principal quirk); the read-only SQL was re-run on the "
        f"SQL warehouse (LIMIT {MAX_ROWS})")


def _finish(w: Any, sid: str, cid: str, mid: str, msg: dict, space: dict, t0: float) -> dict:
    parsed = _parse_message(msg)
    elapsed = int((time.monotonic() - t0) * 1000)
    status = msg.get("status") or "UNKNOWN"
    if msg.get("_timeout"):
        return _answer("TIMEOUT", "Genie is still working on this question. Check again in a moment (the answer is "
                                  "kept in the conversation) or open it in Genie.", conversation_id=cid, message_id=mid,
                       sql=parsed["sql"], suggested=parsed["suggested"], space=space, elapsed_ms=elapsed)
    if status != "COMPLETED":
        reason = parsed["error"] or status.replace("_", " ").lower()
        return _answer(status, f"Genie could not answer this question ({reason}).", conversation_id=cid,
                       message_id=mid, sql=parsed["sql"], suggested=parsed["suggested"], space=space, elapsed_ms=elapsed)
    columns, types, rows, row_count, rows_source, note = _result(w, sid, cid, mid, parsed)
    text = parsed["text"] or parsed["description"] or ("Here is the result." if rows else None)
    return _answer("COMPLETED", text, conversation_id=cid, message_id=mid, sql=parsed["sql"],
                   description=parsed["description"], columns=columns, column_types=types, rows=rows,
                   row_count=row_count, rows_source=rows_source, suggested=parsed["suggested"], space=space,
                   elapsed_ms=int((time.monotonic() - t0) * 1000), note=note)


def ask(question: str, conversation_id: str | None = None) -> dict:
    """Ask (or continue) a conversation. Never raises for Genie / warehouse problems."""
    t0 = time.monotonic()
    try:
        space = space_info()
    except Exception as exc:
        space = {"available": False, "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
    sid = space.get("space_id")
    if not sid or not space.get("available"):
        return _answer("UNAVAILABLE", f"Genie is not available: {space.get('reason') or 'no space configured'}",
                       conversation_id=conversation_id, space=space)
    w = config.workspace_client()
    cid, mid = conversation_id, None
    try:
        if conversation_id:
            res = w.api_client.do("POST", f"{API}/{sid}/conversations/{conversation_id}/messages",
                                  body={"content": question}) or {}
            mid = res.get("message_id") or res.get("id") or (res.get("message") or {}).get("id")
        else:
            res = w.api_client.do("POST", f"{API}/{sid}/start-conversation", body={"content": question}) or {}
            cid = res.get("conversation_id") or (res.get("conversation") or {}).get("id")
            mid = res.get("message_id") or (res.get("message") or {}).get("id")
        if not cid or not mid:
            return _answer("ERROR", "Genie did not return a conversation / message id.", conversation_id=cid,
                           space=space, elapsed_ms=int((time.monotonic() - t0) * 1000))
        msg = _poll(w, sid, cid, mid, POLL_TIMEOUT_S)
        return _finish(w, sid, cid, mid, msg, space, t0)
    except Exception as exc:
        log.warning("genie ask failed: %s", exc)
        return _answer("ERROR", f"Genie could not answer this question ({type(exc).__name__}: "
                                f"{' '.join(str(exc).split())[:200]}).", conversation_id=cid, message_id=mid,
                       space=space, elapsed_ms=int((time.monotonic() - t0) * 1000))


def resume(conversation_id: str, message_id: str) -> dict:
    """Check a message that timed out earlier (short poll)."""
    t0 = time.monotonic()
    space = space_info()
    sid = space.get("space_id")
    if not sid or not space.get("available"):
        return _answer("UNAVAILABLE", f"Genie is not available: {space.get('reason') or 'no space configured'}",
                       conversation_id=conversation_id, message_id=message_id, space=space)
    w = config.workspace_client()
    try:
        msg = _poll(w, sid, conversation_id, message_id, RESUME_TIMEOUT_S)
        return _finish(w, sid, conversation_id, message_id, msg, space, t0)
    except Exception as exc:
        return _answer("ERROR", f"Genie could not be reached ({type(exc).__name__}: {' '.join(str(exc).split())[:200]}).",
                       conversation_id=conversation_id, message_id=message_id, space=space)
