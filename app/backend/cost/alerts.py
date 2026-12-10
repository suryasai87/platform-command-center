"""Cost alert candidates for the alerts poller (backend-workflow imports ``cost_alert_candidates``).

Three rules, each candidate shaped like a ``pcc.alert`` row (category ``cost``) with a stable ``dedupe_key`` so the
poller's ``ON CONFLICT (dedupe_key)`` never raises the same alert twice:

| rule_id      | source     | dedupe_key                                   | fires when |
|--------------|------------|----------------------------------------------|------------|
| COST-ANOM-001| cost_rule  | ``cost:anomaly:<anomaly_id>``                 | a spend anomaly ≥ ``policy.cost_alert_thresholds.anomaly_min_severity`` (default high) in the last ``anomaly_lookback_days`` (default 7) |
| COST-BUD-001 | budget     | ``cost:budget:<budget_id>:<YYYY-MM>:<threshold>`` | billed MTD reaches a budget threshold (% of the amount) |
| COST-BUD-002 | budget     | ``cost:budget-forecast:<budget_id>:<YYYY-MM>`` | the month-end projection (estimate) reaches the amount before billed spend does |

``build_candidates`` is pure (tested); ``cost_alert_candidates`` reads the inputs through ``core.reader`` and the app
store, drops keys that already exist in ``pcc.alert`` and never raises (an empty list on any failure). It never
writes anything.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Iterable, Mapping

from backend.core import reader
from backend.core.jsonutil import loads, parse_date
from backend.cost import budgets, store
from backend.cost import mappings as mapping_mod
from backend.cost.basis import BILLED_METHOD
from backend.cost.common import SEVERITY_RANK
from backend.cost.common import today as today_fn

log = logging.getLogger("pcc.cost.alerts")

DEFAULT_POLICY = {"anomaly_min_severity": "high", "anomaly_lookback_days": 7}
ALERT_KEYS = ("dedupe_key", "category", "rule_id", "severity", "title", "identity", "identity_type", "resource_type",
              "resource", "event_time", "source", "risk_class", "impact", "evidence", "is_sandbox")


def _usd(v: Any) -> str:
    try:
        return f"${float(v):,.2f}"
    except (TypeError, ValueError):
        return "$—"


def _threshold_severity(t: float) -> str:
    return "high" if t >= 100 else ("medium" if t >= 80 else "low")


def anomaly_candidate(a: Mapping[str, Any]) -> dict:
    scope_type, key = a.get("scope_type"), a.get("scope_key")
    label = a.get("scope_label") or key
    actual, expected = a.get("actual_cost"), a.get("expected_cost")
    delta = (float(actual or 0) - float(expected or 0))
    dev = a.get("deviation_pct")
    dev_s = f" ({dev:+.0f}%)" if isinstance(dev, (int, float)) else ""
    day = a.get("usage_date")
    return {
        "dedupe_key": f"cost:anomaly:{a['anomaly_id']}", "category": "cost", "rule_id": "COST-ANOM-001",
        "severity": a.get("severity") or "medium",
        "title": f"Spend anomaly: {scope_type} {label} billed {_usd(actual)} on {day} vs {_usd(expected)} expected",
        "identity": key if scope_type == "identity" else None,
        "identity_type": ("SERVICE_PRINCIPAL" if key and "@" not in str(key) else "USER") if scope_type == "identity" else None,
        "resource_type": scope_type, "resource": key,
        "event_time": f"{day}T00:00:00Z" if day else None, "source": "cost_rule", "risk_class": "spend_anomaly",
        "impact": (f"{_usd(actual)} billed vs {_usd(expected)} expected{dev_s}: +{_usd(delta)} on {day} — basis billed "
                   f"({BILLED_METHOD}); expected = trailing 28-day median (estimate), robust z = {a.get('z_score')}"),
        "evidence": {"anomaly_id": a["anomaly_id"], "usage_date": day, "scope_type": scope_type, "scope_key": key,
                     "scope_label": label, "actual_cost": actual, "expected_cost": expected, "z_score": a.get("z_score"),
                     "mad": a.get("mad"), "deviation_pct": dev, "top_drivers": loads(a.get("top_drivers"), []),
                     "basis": {"actual_cost": "billed", "expected_cost": "estimate"}},
        "is_sandbox": False,
    }


def budget_candidates(b: Mapping[str, Any], status: Mapping[str, Any], now: dt.datetime) -> list[dict]:
    if not status:
        return []
    month = status.get("month")
    name = b.get("name")
    scope = b["scope_type"] + (f" {b.get('scope_value')}" if b.get("scope_value") else "")
    amount = float(b.get("amount_usd") or 0.0)
    spent, projected = status.get("spent_mtd"), status.get("projected_month_end")
    out = []
    evidence = {"budget_id": b["budget_id"], "name": name, "scope_type": b["scope_type"],
                "scope_value": b.get("scope_value"), "amount_usd": amount, "month": month, "spent_mtd": spent,
                "projected_month_end": projected, "pct_spent": status.get("pct_spent"),
                "pct_projected": status.get("pct_projected"), "projected_breach_date": status.get("projected_breach_date"),
                "method": status.get("method"), "basis": {"spent_mtd": "billed", "projected_month_end": "estimate"}}
    for t in status.get("thresholds_crossed") or []:
        tv = float(t)
        t_s = str(int(tv)) if tv.is_integer() else str(tv)
        out.append({
            "dedupe_key": f"cost:budget:{b['budget_id']}:{month}:{t_s}", "category": "cost", "rule_id": "COST-BUD-001",
            "severity": _threshold_severity(tv),
            "title": f"Budget {name} reached {t_s}% ({_usd(spent)} of {_usd(amount)}) in {month}",
            "identity": None, "identity_type": None, "resource_type": "budget", "resource": b["budget_id"],
            "event_time": now.replace(microsecond=0).isoformat() + "Z", "source": "budget",
            "risk_class": "budget_threshold",
            "impact": (f"{_usd(spent)} billed month to date ({status.get('pct_spent')}% of the {_usd(amount)} {scope} "
                       f"budget) — basis billed ({BILLED_METHOD}); projected month end {_usd(projected)} (estimate)"),
            "evidence": {**evidence, "threshold_pct": tv}, "is_sandbox": False})
    breached = amount > 0 and float(spent or 0) >= amount
    if not breached and amount > 0 and projected is not None and float(projected) >= amount:
        out.append({
            "dedupe_key": f"cost:budget-forecast:{b['budget_id']}:{month}", "category": "cost", "rule_id": "COST-BUD-002",
            "severity": "medium",
            "title": f"Budget {name} is projected to exceed {_usd(amount)} in {month}"
                     + (f" (around {status['projected_breach_date']})" if status.get("projected_breach_date") else ""),
            "identity": None, "identity_type": None, "resource_type": "budget", "resource": b["budget_id"],
            "event_time": now.replace(microsecond=0).isoformat() + "Z", "source": "budget",
            "risk_class": "budget_forecast",
            "impact": (f"projected month end {_usd(projected)} vs a {_usd(amount)} {scope} budget — basis estimate "
                       f"({status.get('method')}); {_usd(spent)} billed so far"),
            "evidence": evidence, "is_sandbox": False})
    return out


def build_candidates(anomalies: Iterable[Mapping[str, Any]], budget_rows: Iterable[Mapping[str, Any]],
                     statuses: Mapping[str, Mapping[str, Any]], *, today: dt.date, now: dt.datetime | None = None,
                     policy: Mapping[str, Any] | None = None, existing: Iterable[str] = ()) -> list[dict]:
    """Pure: candidates from anomaly rows + budgets with their status, minus ``existing`` dedupe keys."""
    pol = {**DEFAULT_POLICY, **{k: v for k, v in (policy or {}).items() if v is not None}}
    min_rank = SEVERITY_RANK.get(str(pol["anomaly_min_severity"]).lower(), SEVERITY_RANK["high"])
    lookback = int(pol.get("anomaly_lookback_days") or 7)
    lo = today - dt.timedelta(days=lookback)
    now = now or dt.datetime.now(dt.UTC).replace(tzinfo=None)
    seen = set(existing)
    out: list[dict] = []
    for a in anomalies:
        d = parse_date(a.get("usage_date"))
        if d is None or d < lo or SEVERITY_RANK.get(str(a.get("severity")).lower(), 9) > min_rank:
            continue
        out.append(anomaly_candidate(a))
    for b in budget_rows:
        if b.get("active", True):
            out.extend(budget_candidates(b, statuses.get(b["budget_id"]) or {}, now))
    unique, keys = [], set()
    for c in out:
        if c["dedupe_key"] in seen or c["dedupe_key"] in keys:
            continue
        keys.add(c["dedupe_key"])
        unique.append({k: c.get(k) for k in ALERT_KEYS})
    return unique


def _policy() -> dict:
    read = store.app_read("policy", "SELECT value FROM policy WHERE key = 'cost_alert_thresholds'")
    value = loads(read.rows[0]["value"], {}) if read.rows else {}
    return value if isinstance(value, dict) else {}


def cost_alert_candidates() -> list[dict]:
    """Alert candidates for this poller cycle (never raises; never writes)."""
    try:
        today = today_fn()
        pol = {**DEFAULT_POLICY, **{k: v for k, v in _policy().items() if v is not None}}
        lookback = int(pol.get("anomaly_lookback_days") or 7)
        anomalies = reader.read_table("cost_anomalies", since=("usage_date", today - dt.timedelta(days=lookback)))
        if anomalies.source == "synthetic":
            anomaly_rows: list[dict] = []   # never alert on the synthetic estate
        else:
            anomaly_rows = anomalies.rows
        budget_read = budgets.list_budgets()
        rows = [budgets._normalise(r) for r in budget_read.rows]
        statuses: dict[str, dict] = {}
        if rows:
            m, _ = mapping_mod.current()
            statuses, used = budgets.compute_statuses(rows, today, m)
            if any(r.source == "synthetic" for r in used[:1]):
                statuses = {}               # budget spend must be real to alert on it
        candidates = build_candidates(anomaly_rows, rows, statuses, today=today, policy=pol)
        if not candidates:
            return []
        existing = store.app_read("alert", "SELECT dedupe_key FROM alert WHERE dedupe_key = ANY(%s)",
                                  ([c["dedupe_key"] for c in candidates],))
        have = {r["dedupe_key"] for r in existing.rows}
        return [c for c in candidates if c["dedupe_key"] not in have]
    except Exception:
        log.warning("cost_alert_candidates failed", exc_info=True)
        return []
