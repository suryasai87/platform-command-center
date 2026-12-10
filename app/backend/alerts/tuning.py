"""Which audit events become alerts — lookback, relevance gates and the one-time retirement of backfill noise
(rule tuning 2026-12-09).

**Lookback** (``pcc.policy.alert_lookback_hours``, default 24): a privilege / provisioning event becomes an alert only
if its ``event_time`` is within the lookback — never from a historical backfill, whatever its ``collected_at``.
Day-granular cost candidates (a spend anomaly's ``usage_date``) count from the END of their day.

**Relevance** (``pcc.policy.alert_relevance`` + the rule key ``group_relevant``):

* a group add / remove is relevant only for a privileged group — one that holds a sensitive privilege, ownership or
  admin role per ``pcc_serving.privileged_identities`` / ``principal_capabilities`` — a fast-lane-watched group or a
  sandbox ledger group (``admins`` is an admin grant, see ``poller.expand_event``); ordinary group adds stay in the
  event timeline only;
* an ACCOUNT-level (``workspace_id = '0'``) non-Unity-Catalog event alerts only when its target principal is known to
  this workspace (``principals.source = 'workspace_scim'``) or its group is relevant — except the change kinds in
  ``exempt_change_kinds`` (``ADMIN_ADD``: an account-admin grant is always critical).
Reference sets are read through the reader (Lakebase → warehouse) and NEVER from the synthetic tier; when one is not
available the gate treats membership as unknown → not relevant, and the cycle summary says which basis was missing.

**Retirement** (``retire_backfill``): once per deployment (marker in ``pcc.poller_status.state.retirements``), OPEN
audit / provisioning alerts that the current rules would not raise, or whose event is older than the lookback, are
set to ``dismissed`` with an alert event, plus ONE ``core.audit`` entry with the counts. Acknowledged / in-review /
remediating / remediated alerts and every sandbox alert are never touched.
"""
from __future__ import annotations

import datetime as dt
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

from psycopg.types.json import Jsonb

from backend.core import audit, lakebase, reader
from backend.core.jsonutil import clean, loads, parse_ts
from backend.alerts import rules
from backend.remediation import catalogue as cat

log = logging.getLogger("pcc.alerts.tuning")

DEFAULT_LOOKBACK_H = 24
TUNING_ID = "rule-tuning-2026-12-09"
RETIRE_NOTE = "retired: historical backfill / below alert threshold (rule tuning 2026-12-09)"
DEFAULT_RELEVANCE = {
    "account_level_non_uc": "workspace_principals_or_privileged_groups",
    "exempt_change_kinds": ["ADMIN_ADD"],
    "privileged_group_capabilities": ["WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER",
                                      "GRANT_MANAGER", "SECRET_MANAGER", "EXTERNAL_DATA_ADMIN", "PROD_DATA_WRITER"],
}
GROUP_KINDS = ("GROUP_ADD", "GROUP_REMOVE")
SYSTEM_ACTOR = "system:alerts-poller"


def lookback_hours(policies: dict) -> float:
    try:
        v = float(policies.get("alert_lookback_hours"))
    except (TypeError, ValueError):
        v = DEFAULT_LOOKBACK_H
    return max(1.0, min(24.0 * 90, v))


def cutoff(policies: dict, now: dt.datetime | None = None) -> dt.datetime:
    return (now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(hours=lookback_hours(policies))


def _aware(t: Any) -> dt.datetime | None:
    p = t if isinstance(t, dt.datetime) else parse_ts(t)
    if p is None:
        return None
    return p if p.tzinfo else p.replace(tzinfo=dt.timezone.utc)


def within(event_time: Any, limit: dt.datetime, *, day_granular: bool = False) -> bool:
    """Is the event recent enough? Unknown event time → not recent (it cannot be shown to be live)."""
    t = _aware(event_time)
    if t is None:
        return False
    if day_granular and (t.hour, t.minute, t.second, t.microsecond) == (0, 0, 0, 0):
        t = t + dt.timedelta(days=1)            # a daily figure is "as of" the end of its day
    return t >= limit


def relevance_policy(policies: dict) -> dict:
    out = dict(DEFAULT_RELEVANCE)
    out.update({k: v for k, v in (policies.get("alert_relevance") or {}).items() if v is not None})
    return out


# ---------------------------------------------------------------------------------------------- event normalisation

ADMINS_GROUP = "admins"
ADMIN_FLOOR = {"rule_id": "ALR-SEC-001", "title": "Admin role granted (workspace / metastore / account)",
               "severity": "critical", "floor": True}
NEVER_BURST = ("ADMIN_ADD",)
MEMBER_KINDS = ("ADMIN_ADD", "ADMIN_REMOVE", "GROUP_ADD", "GROUP_REMOVE")


def expand_event(ev: dict) -> list[dict]:
    """Normalise one privilege event for alerting:

    * a member added to / removed from the workspace ``admins`` group IS an admin grant / removal — ``GROUP_ADD`` into
      ``admins`` becomes ``ADMIN_ADD`` (the collector already does this; the poller does it again so an older collector
      or a hand-loaded row can never downgrade it to a plain group change);
    * ``addPrincipalsToGroup`` events naming several members (comma-separated ``target_principal``) become one event
      per member (one alert per identity, dedupe ``pe:<event_id>:<member>``)."""
    kind = str(ev.get("change_kind") or "")
    out = dict(ev)
    if kind in ("GROUP_ADD", "GROUP_REMOVE") and str(ev.get("securable") or "").strip().lower() == ADMINS_GROUP:
        out["_normalised_from"] = kind
        out["change_kind"] = "ADMIN_ADD" if kind == "GROUP_ADD" else "ADMIN_REMOVE"
        if kind == "GROUP_ADD":
            out["is_sensitive"] = True
            out["privileges_added"] = '["WORKSPACE_ADMIN"]'
    members = [m.strip() for m in str(ev.get("target_principal") or "").split(",") if m.strip()]
    if out["change_kind"] in MEMBER_KINDS and len(members) > 1:
        return [{**out, "target_principal": m, "_member": m, "_members": members} for m in members]
    return [out]



# ---------------------------------------------------------------------------------------------- reference sets

@dataclass
class Relevance:
    privileged_groups: set[str] | None = None        # lower-cased group names; None = not available
    workspace_principals: set[str] | None = None     # lower-cased userName / application id / group name
    watched_groups: set[str] = field(default_factory=set)
    sandbox_groups: set[str] = field(default_factory=set)
    basis: dict = field(default_factory=dict)
    _loader: Callable[[], set[str] | None] | None = None

    def group_relevant(self, group: str | None) -> bool:
        g = (group or "").strip().lower()
        if not g:
            return False
        return g in self.watched_groups or g in self.sandbox_groups or g in (self.privileged_groups or set())

    def principal_known(self, principal: str | None) -> bool:
        if self.workspace_principals is None and self._loader is not None:
            self.workspace_principals = self._loader()
            self._loader = None
        return (principal or "").strip().lower() in (self.workspace_principals or set())


def _real_rows(key: str, pg_sql: str, wh_sql: str | None, params: dict | None = None) -> tuple[list[dict] | None, str]:
    try:
        res = reader.read_sql(key, pg_sql=pg_sql, wh_sql=wh_sql, params=params)
    except Exception as exc:  # noqa: BLE001
        return None, f"unavailable ({type(exc).__name__})"
    if res.source == "synthetic":
        return None, f"unavailable ({res.degraded_reason or 'no real tier'})"
    return res.rows, f"{res.source}, as of {res.as_of}"


def load_relevance(policies: dict, *, ledger: Any = None) -> Relevance:
    """Reference sets for the gates (privileged groups now, workspace principals lazily on first use)."""
    pol = relevance_policy(policies)
    caps = [str(c).upper() for c in pol.get("privileged_group_capabilities") or []]
    names = [f"c{i}" for i in range(len(caps))]
    in_caps = ", ".join(f"%({n})s" for n in names) or "NULL"
    in_caps_wh = ", ".join(f":{n}" for n in names) or "NULL"
    rows, basis = _real_rows(
        "alerts.privileged_groups",
        pg_sql="SELECT DISTINCT lower(principal_name) AS g FROM {serving}.privileged_identities WHERE principal_type = 'GROUP' "
               f"UNION SELECT DISTINCT lower(principal_name) FROM {{serving}}.principal_capabilities "
               f"WHERE principal_type = 'GROUP' AND capability IN ({in_caps})",
        wh_sql="SELECT DISTINCT lower(principal_name) AS g FROM {uc}.privileged_identities WHERE principal_type = 'GROUP' "
               f"UNION SELECT DISTINCT lower(principal_name) FROM {{uc}}.principal_capabilities "
               f"WHERE principal_type = 'GROUP' AND capability IN ({in_caps_wh})",
        params=dict(zip(names, caps)))
    rel = Relevance(privileged_groups={str(r["g"]) for r in rows if r.get("g")} if rows is not None else None)
    rel.basis["privileged_groups"] = basis
    try:
        watched = lakebase.app_query(
            "SELECT lower(w.target) AS t, lower(s.state ->> 'group') AS g FROM watch_item w LEFT JOIN fast_lane_state s "
            "ON s.watch_id = w.watch_id WHERE w.enabled AND w.kind IN ('group_members', 'admins_group')")
        rel.watched_groups = {x for r in watched for x in (r.get("t"), r.get("g")) if x}
    except Exception as exc:  # noqa: BLE001
        rel.basis["watched_groups"] = f"unavailable ({type(exc).__name__})"
    if ledger is not None and getattr(ledger, "usable", False):
        for r in ledger.rows:
            if str(r.get("resource_type") or "").upper() == "WORKSPACE_GROUP":
                rel.sandbox_groups |= {str(r.get("resource_name") or "").lower(), str(r.get("resource_id") or "").lower()}

    def principals() -> set[str] | None:
        prow, pbasis = _real_rows(
            "alerts.workspace_principals",
            pg_sql="SELECT lower(name) AS n, lower(application_id) AS a FROM {serving}.principals WHERE source = 'workspace_scim'",
            wh_sql="SELECT lower(name) AS n, lower(application_id) AS a FROM {uc}.principals WHERE source = 'workspace_scim'")
        rel.basis["workspace_principals"] = pbasis
        if prow is None:
            return None
        return {x for r in prow for x in (r.get("n"), r.get("a")) if x}

    rel._loader = principals  # noqa: SLF001
    return rel


# ---------------------------------------------------------------------------------------------- the decision

def suppressed_by(policies: dict, ev: dict, kind: str) -> str | None:
    """``pcc.policy.alert_suppressions`` (known automation): the reason when the event's actor is listed, else None.
    Admin grants are never suppressed."""
    if kind == "ADMIN_ADD":
        return None
    actor = str(ev.get("actor") or "").strip().lower()
    if not actor:
        return None
    for s in ((policies.get("alert_suppressions") or {}).get("actors") or []):
        if not isinstance(s, dict) or str(s.get("actor") or "").strip().lower() != actor:
            continue
        kinds = {str(k).upper() for k in (s.get("change_kinds") or [])}
        if kinds and kind.upper() not in kinds:
            continue
        return f"suppressed: known automation ({s.get('reason') or 'listed in alert_suppressions'})"
    return None


def privileges_of(ev: dict) -> list[str]:
    return [str(x).upper() for x in (loads(ev.get("privileges_added"), []) or [])]


def decide(ev: dict, *, policies: dict, rel: Relevance, limit: dt.datetime,
           classify: Callable[[dict, list[str]], str | None] | None = None) -> tuple[dict | None, dict, list[str], str | None]:
    """→ (rule hit | None, rule-event, privileges added, why it was suppressed | None) for ONE expanded event."""
    privs = privileges_of(ev)
    kind = str(ev.get("change_kind") or "")
    target = str(ev.get("target_principal") or "")
    if ev.get("status_code") not in (None, 200):
        return None, {}, privs, "the API call failed (no change happened)"
    if not within(ev.get("event_time"), limit):
        return None, {}, privs, "older than the alert lookback (historical / backfilled event)"
    why_suppressed = suppressed_by(policies, ev, kind)
    if why_suppressed:
        return None, {}, privs, why_suppressed
    pol = relevance_policy(policies)
    group_rel = rel.group_relevant(ev.get("securable")) if kind in GROUP_KINDS else None
    account_level = str(ev.get("workspace_id") or "") == "0" and ev.get("service_name") != "unityCatalog"
    if account_level and pol.get("account_level_non_uc") == "workspace_principals_or_privileged_groups" \
            and kind not in {str(k).upper() for k in pol.get("exempt_change_kinds") or []}:
        if not (group_rel or rel.principal_known(target)):
            return None, {}, privs, "account-level event for a principal / group unrelated to this workspace"
    broad = {x.lower() for x in ((policies.get("broad_grantees") or {}).get("names") or ["account users", "users"])}
    event = {"change_kind": kind, "is_sensitive": bool(ev.get("is_sensitive")), "broad_grantee": target.lower() in broad,
             "privileges": privs, "data_sensitivity": None, "securable_type": ev.get("securable_type"),
             "principal_type": cat.principal_type_of(target), "group_relevant": bool(group_rel)}
    if kind == "GRANT" and set(privs) & cat.GRANT_MANAGEMENT_PRIVILEGES and classify is not None:
        event["data_sensitivity"] = classify(ev, privs)
    hit = rules.match(policies.get("alert_rules"), event)
    if hit is None and kind == "ADMIN_ADD":
        hit = dict(ADMIN_FLOOR)              # admin grants always alert, even if the policy lost its rule
    if hit is None:
        why = "group without privileged access (not watched, not sandbox)" if kind in GROUP_KINDS and not group_rel else \
            "no alert rule matches"
        return None, event, privs, why
    return hit, event, privs, None


# ---------------------------------------------------------------------------------------------- one-time retirement

def _event_rows(event_ids: list[str]) -> dict[str, dict]:
    if not event_ids:
        return {}
    out: dict[str, dict] = {}
    for i in range(0, len(event_ids), 500):
        chunk = event_ids[i:i + 500]
        rows = lakebase.serving_query(
            "SELECT event_id, event_time, workspace_id, service_name, action_name, actor, actor_type, target_principal, "
            "securable_type, securable, privileges_added, privileges_removed, change_kind, is_sensitive, status_code, "
            "is_sandbox FROM privilege_events WHERE event_id = ANY(%s)", (chunk,))
        out.update({r["event_id"]: r for r in rows})
    return out


def retire_backfill(policies: dict, *, rel: Relevance, actor: str = SYSTEM_ACTOR) -> dict:
    """Dismiss open audit / provisioning alerts the tuned rules would not raise (idempotent). → counts."""
    from backend.alerts import sensitivity

    limit = cutoff(policies)
    open_rows = lakebase.app_query(
        "SELECT alert_id, source, rule_id, severity, identity, event_time, detected_at, evidence, version FROM alert "
        "WHERE status = 'open' AND NOT is_sandbox AND source IN ('audit', 'provisioning')")
    events = _event_rows(sorted({str((r.get("evidence") or {}).get("event_id")) for r in open_rows
                                 if r["source"] == "audit" and (r.get("evidence") or {}).get("event_id")}))
    retire: list[tuple[dict, str]] = []
    kept = 0
    for r in open_rows:
        ev_time = r.get("event_time") or (r.get("evidence") or {}).get("event_time")
        if not within(ev_time, limit):
            retire.append((r, "older than the alert lookback"))
            continue
        if r["source"] != "audit":
            kept += 1
            continue
        evidence = r.get("evidence") or {}
        raw = events.get(str(evidence.get("event_id")))
        if raw is None:
            kept += 1                                   # cannot re-evaluate an aged-out event — leave it to a human
            continue
        member = r.get("identity")
        cands = [e for e in expand_event(raw) if str(e.get("target_principal") or "") == str(member)] or expand_event(raw)[:1]
        hit, _event, _privs, why = decide(
            cands[0], policies=policies, rel=rel, limit=limit,
            classify=lambda e, _p: (sensitivity.classify(e.get("securable_type"), e.get("securable"), None) or {}).get(
                "data_sensitivity"))
        if hit is None:
            retire.append((r, why or "below the alert threshold"))
        else:
            kept += 1
    by_rule: dict[str, int] = {}
    by_reason: dict[str, int] = {}
    if retire:
        grouped: dict[str, list[str]] = {}
        for r, why in retire:
            grouped.setdefault(why, []).append(r["alert_id"])
        with lakebase.transaction() as conn:
            for why, ids in grouped.items():               # set-based: thousands of rows in a few statements
                for i in range(0, len(ids), 1000):
                    done = lakebase.fetch_all(
                        conn, "UPDATE alert SET status = 'dismissed', version = version + 1, updated_at = now() "
                              "WHERE alert_id = ANY(%s) AND status = 'open' AND NOT is_sandbox RETURNING alert_id, rule_id",
                        (ids[i:i + 1000],))
                    if not done:
                        continue
                    conn.execute("INSERT INTO alert_event (alert_id, actor, kind, detail) "
                                 "SELECT unnest(%s::text[]), %s, 'status', %s",
                                 ([d["alert_id"] for d in done], actor,
                                  Jsonb({"from": "open", "to": "dismissed", "note": RETIRE_NOTE, "reason": why,
                                         "tuning": TUNING_ID})))
                    for d in done:
                        by_rule[str(d["rule_id"])] = by_rule.get(str(d["rule_id"]), 0) + 1
                    by_reason[why] = by_reason.get(why, 0) + len(done)
            n = sum(by_rule.values())
            if n:
                audit.record(actor, "alert.retire", "alert_batch", TUNING_ID,
                             {"dismissed": n, "by_rule": by_rule, "by_reason": by_reason, "note": RETIRE_NOTE,
                              "lookback_hours": lookback_hours(policies), "kept_open": kept,
                              "scope": "open, non-sandbox audit / provisioning alerts only"}, conn=conn)
    return {"dismissed": sum(by_rule.values()), "kept_open": kept, "by_rule": by_rule, "by_reason": by_reason,
            "evaluated": len(open_rows), "basis": clean(rel.basis)}


def mark_done(result: dict) -> None:
    with lakebase.transaction() as conn:
        conn.execute("UPDATE poller_status SET state = jsonb_set(coalesce(state, '{}'::jsonb), '{retirements}', "
                     "coalesce(state -> 'retirements', '{}'::jsonb) || %s) WHERE name = 'alerts'",
                     (Jsonb({TUNING_ID: {**clean(result), "at": clean(dt.datetime.now(dt.timezone.utc))}}),))


def already_done() -> bool:
    rows = lakebase.app_query("SELECT state -> 'retirements' -> %s AS r FROM poller_status WHERE name = 'alerts'", (TUNING_ID,))
    return bool(rows and rows[0].get("r"))
