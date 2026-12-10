"""Alert persistence — upsert on ``dedupe_key``, alert events, audit enrichment, notifications, reads.

Every alert carries the contract fields: identity (+ type), resource (+ type), the exact privilege, the granting
actor, the event time, the permission source, the risk class, a plain-English potential impact and the evidence.
"""
from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import re
import urllib.request
from typing import Any

from psycopg.types.json import Jsonb

from backend.core import config, lakebase
from backend.core.jsonutil import clean, parse_ts

log = logging.getLogger("pcc.alerts.store")

OPEN_STATES = ("open", "acknowledged", "in_review", "remediating")
PENDING_ACTOR = "pending audit correlation"
ENRICH_WINDOW_H = 2
ALERT_COLS = ("alert_id", "dedupe_key", "category", "rule_id", "severity", "title", "identity", "identity_type",
              "resource_type", "resource", "privilege", "granting_actor", "event_time", "detected_at", "source",
              "permission_source", "risk_class", "impact", "evidence", "status", "assignee", "request_id", "is_sandbox",
              "version", "updated_at")
LIST_COLS = tuple(c for c in ALERT_COLS if c != "evidence")
INSERT_COLS = ("dedupe_key", "category", "rule_id", "severity", "title", "identity", "identity_type", "resource_type",
               "resource", "privilege", "granting_actor", "event_time", "source", "permission_source", "risk_class",
               "impact", "evidence", "is_sandbox")
SEVERITIES = ("critical", "high", "medium", "low")


def policy(conn: Any, key: str, default: Any = None) -> Any:
    rows = lakebase.fetch_all(conn, "SELECT value FROM policy WHERE key = %s", (key,))
    return rows[0]["value"] if rows else default


def insert_alert(conn: Any, alert: dict, *, actor: str = "system:alerts-poller") -> dict | None:
    """INSERT … ON CONFLICT (dedupe_key) DO NOTHING. → the new row, or None when it already existed."""
    vals = []
    for c in INSERT_COLS:
        v = alert.get(c)
        if c == "evidence":
            v = Jsonb(clean(v or {}))
        elif c == "event_time" and v is not None and not isinstance(v, dt.datetime):
            v = parse_ts(v)
            v = v.replace(tzinfo=dt.timezone.utc) if v else None
        elif c == "is_sandbox":
            v = bool(v)
        vals.append(v)
    rows = lakebase.fetch_all(
        conn, f"INSERT INTO alert ({', '.join(INSERT_COLS)}) VALUES ({', '.join(['%s'] * len(INSERT_COLS))}) "
              f"ON CONFLICT (dedupe_key) DO NOTHING RETURNING {', '.join(ALERT_COLS)}", tuple(vals))
    if not rows:
        return None
    row = rows[0]
    add_event(conn, row["alert_id"], actor, "created",
              {"source": row["source"], "rule_id": row["rule_id"], "severity": row["severity"]})
    return row


def add_event(conn: Any, alert_id: str, actor: str, kind: str, detail: dict | None = None) -> None:
    conn.execute("INSERT INTO alert_event (alert_id, actor, kind, detail) VALUES (%s, %s, %s, %s)",
                 (alert_id, actor, kind, Jsonb(clean(detail or {}))))


def _norm(v: Any) -> str:
    return str(v or "").strip().lower()


def enrich_from_event(conn: Any, ev: dict, privileges: list[str]) -> list[str]:
    """Attach an audit event (actor / event_time / event_id) to fast-lane alerts for the same principal + securable +
    privilege detected within ±2 h. → enriched alert ids."""
    t = parse_ts(ev.get("event_time"))
    if t is None or not privileges:
        return []
    t = t.replace(tzinfo=dt.timezone.utc)
    lo, hi = t - dt.timedelta(hours=ENRICH_WINDOW_H), t + dt.timedelta(hours=ENRICH_WINDOW_H)
    rows = lakebase.fetch_all(
        conn, "SELECT alert_id, evidence FROM alert WHERE source = 'fast_lane' AND granting_actor = %s "
              "AND lower(identity) = %s AND lower(resource) = %s AND upper(privilege) = ANY(%s) "
              "AND detected_at BETWEEN %s AND %s FOR UPDATE",
        (PENDING_ACTOR, _norm(ev.get("target_principal")), _norm(ev.get("securable")),
         [p.upper() for p in privileges], lo, hi))
    out = []
    for r in rows:
        evidence = dict(r["evidence"] or {})
        evidence["audit_event"] = {k: ev.get(k) for k in ("event_id", "event_time", "service_name", "action_name", "actor",
                                                          "actor_type", "source_ip", "status_code")}
        conn.execute("UPDATE alert SET granting_actor = %s, event_time = %s, evidence = %s, version = version + 1, "
                     "updated_at = now() WHERE alert_id = %s",
                     (ev.get("actor") or "unknown", t, Jsonb(clean(evidence)), r["alert_id"]))
        add_event(conn, r["alert_id"], "system:alerts-poller", "enriched",
                  {"event_id": ev.get("event_id"), "actor": ev.get("actor"), "event_time": clean(t)})
        out.append(r["alert_id"])
    return out


def find_audit_twin(conn: Any, identity: str, resource: str, privilege: str, at: dt.datetime) -> dict | None:
    """An audit-sourced alert for the same change within ±2 h (the fast lane then attaches to it instead of duplicating)."""
    rows = lakebase.fetch_all(
        conn, "SELECT alert_id, evidence FROM alert WHERE source = 'audit' AND lower(identity) = %s AND lower(resource) = %s "
              "AND upper(coalesce(privilege, '')) LIKE %s AND coalesce(event_time, detected_at) BETWEEN %s AND %s "
              "ORDER BY detected_at DESC LIMIT 1 FOR UPDATE",
        (_norm(identity), _norm(resource), f"%{(privilege or '').upper()}%",
         at - dt.timedelta(hours=ENRICH_WINDOW_H), at + dt.timedelta(hours=ENRICH_WINDOW_H)))
    return rows[0] if rows else None


# ---------------------------------------------------------------------------------------------- notifications

def notify(conn: Any, alerts: list[dict]) -> dict:
    """In-app notification rows always; Slack webhooks only when a channel with a secret is configured."""
    if not alerts:
        return {"in_app": 0, "slack": 0, "failed": 0}
    channels = lakebase.fetch_all(conn, "SELECT channel_id, kind, target, enabled, secret_ref FROM notification_channel "
                                        "WHERE enabled")
    sent = {"in_app": 0, "slack": 0, "failed": 0}
    for a in alerts:
        for ch in channels:
            if ch["kind"] == "in_app":
                conn.execute("INSERT INTO notification (alert_id, channel_id, status) VALUES (%s, %s, 'sent')",
                             (a["alert_id"], ch["channel_id"]))
                sent["in_app"] += 1
            elif ch["kind"] == "slack_webhook" and ch.get("secret_ref") and a.get("severity") in ("critical", "high"):
                status, err = _slack(ch, a)
                conn.execute("INSERT INTO notification (alert_id, channel_id, status, error) VALUES (%s, %s, %s, %s)",
                             (a["alert_id"], ch["channel_id"], status, err))
                sent["slack" if status == "sent" else "failed"] += 1
                add_event(conn, a["alert_id"], "system:alerts-poller", "notified",
                          {"channel": ch["channel_id"], "kind": "slack_webhook", "status": status, "error": err})
    return sent


def _slack(channel: dict, alert: dict) -> tuple[str, str | None]:
    ref = str(channel.get("secret_ref") or "")
    scope, _, key = ref.partition("/")
    if not scope or not key:
        return "skipped", "secret_ref must be '<scope>/<key>'"
    try:
        sec = config.workspace_client().api_client.do("GET", "/api/2.0/secrets/get", query={"scope": scope, "key": key}) or {}
        url = base64.b64decode(sec.get("value") or "").decode("utf-8").strip()
        if not re.match(r"^https://hooks\.slack\.com/", url):
            return "skipped", "the secret is not a Slack incoming-webhook URL"
        text = (f":rotating_light: *{alert['severity'].upper()}* {alert['title']}\n"
                f"identity `{alert.get('identity')}` · resource `{alert.get('resource')}` · privilege `{alert.get('privilege')}`")
        req = urllib.request.Request(url, data=json.dumps({"text": text}).encode("utf-8"),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 — https Slack webhook only (checked above)
            return ("sent", None) if 200 <= resp.status < 300 else ("failed", f"HTTP {resp.status}")
    except Exception as exc:  # noqa: BLE001
        return "failed", f"{type(exc).__name__}: {str(exc)[:200]}"


# ---------------------------------------------------------------------------------------------- reads

def principal_key(identity: str | None, identity_type: str | None) -> str | None:
    """``SP:<application id>`` / ``USER:<email>`` / ``GROUP:<name>`` (the key the access explorer uses)."""
    if not identity:
        return None
    t = (identity_type or "").upper()
    if t == "SERVICE_PRINCIPAL":
        return f"SP:{identity}"
    if t == "USER":
        return f"USER:{identity.lower()}"
    if t == "GROUP":
        return f"GROUP:{identity}"
    return f"UNKNOWN:{identity}"


def with_keys(row: dict) -> dict:
    out = clean(row)
    out["principal_key"] = principal_key(row.get("identity"), row.get("identity_type"))
    return out


def list_alerts(*, category: str | None = None, severity: str | None = None, status: str | None = None,
                source: str | None = None, q: str | None = None, since: str | None = None, sandbox: bool | None = None,
                limit: int = 100, offset: int = 0, sort: str | None = None) -> dict:
    clauses, params = [], []
    for col, val in (("category", category), ("severity", severity), ("status", status), ("source", source)):
        if val:
            vals = [x.strip() for x in val.split(",") if x.strip()]
            if col == "status" and vals == ["active"]:
                vals = list(OPEN_STATES)
            clauses.append(f"{col} = ANY(%s)")
            params.append(vals)
    if q:
        clauses.append("(title ILIKE %s OR identity ILIKE %s OR resource ILIKE %s OR privilege ILIKE %s OR alert_id = %s)")
        params += [f"%{q}%"] * 4 + [q]
    if since:
        ts = parse_ts(since)
        if ts:
            clauses.append("detected_at >= %s")
            params.append(ts.replace(tzinfo=dt.timezone.utc))
    if sandbox is not None:
        clauses.append("is_sandbox = %s")
        params.append(bool(sandbox))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    order = "detected_at DESC"
    if sort:
        col, desc = sort.lstrip("-"), sort.startswith("-")
        if col in LIST_COLS:
            order = f"{col} {'DESC' if desc else 'ASC'} NULLS LAST" if col != "severity" else (
                "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END"
                + (" DESC" if desc else "") + ", detected_at DESC")
    limit = max(1, min(int(limit or 100), 1000))
    rows = lakebase.app_query(f"SELECT {', '.join(LIST_COLS)} FROM alert{where} ORDER BY {order} LIMIT %s OFFSET %s",
                              (*params, limit, max(0, int(offset or 0))))
    total = lakebase.app_query(f"SELECT count(*) AS n FROM alert{where}", tuple(params) or None)
    facets: dict[str, dict] = {}
    for col in ("severity", "status", "category", "source"):
        facets[col] = {r["k"]: int(r["n"]) for r in lakebase.app_query(
            f"SELECT {col} AS k, count(*) AS n FROM alert{where} GROUP BY {col}", tuple(params) or None)}
    return {"items": [with_keys(r) for r in rows], "total": int(total[0]["n"]) if total else 0, "facets": facets}


def get_alert(alert_id: str) -> dict | None:
    rows = lakebase.app_query(f"SELECT {', '.join(ALERT_COLS)} FROM alert WHERE alert_id = %s", (alert_id,))
    return rows[0] if rows else None


def events(alert_id: str) -> list[dict]:
    return clean(lakebase.app_query("SELECT event_id, alert_id, at, actor, kind, detail FROM alert_event "
                                    "WHERE alert_id = %s ORDER BY at, event_id", (alert_id,)))


def summary() -> dict:
    rows = lakebase.app_query("SELECT severity, count(*) AS n, max(detected_at) AS latest FROM alert "
                              "WHERE status = ANY(%s) GROUP BY severity", (list(OPEN_STATES),))
    by = {s: 0 for s in SEVERITIES}
    latest = None
    for r in rows:
        by[r["severity"]] = int(r["n"])
        if r["latest"] and (latest is None or r["latest"] > latest):
            latest = r["latest"]
    return {"open": sum(by.values()), "critical": by["critical"], "high": by["high"], "by_severity": by,
            "latest_at": clean(latest)}
