"""Optimisation recs ⋈ rec_state (savings = estimate; NULL = not quantified) + the governed state endpoint, and the
cost alert candidates for the poller (dedupe keys, policy, shape = pcc.alert)."""
from __future__ import annotations

import datetime as dt
import json

import pytest
from conftest import as_user, needs_pg
from cost_testkit import FIN_USER, VIEWER, audit_rows, grant_finops, load_serving
from psycopg import sql


def test_savings_summary_never_counts_null_as_zero():
    from backend.cost.recs import savings_summary

    items = [{"rec_id": "a", "est_monthly_savings": 100.0, "state": {"status": "open"}},
             {"rec_id": "b", "est_monthly_savings": None, "state": {"status": "open"}},
             {"rec_id": "c", "est_monthly_savings": 50.0, "state": {"status": "dismissed"}}]
    s = savings_summary(items)
    assert s["total_est_monthly_savings"]["amount"] == 100.0 and s["total_est_monthly_savings"]["basis"] == "estimate"
    assert s["quantified"] == 1 and s["not_quantified"] == 1 and s["active"] == 2


def test_optimization_list_facets_and_state_overlay(client):
    d = client.get("/api/cost/optimization?limit=3").json()["data"]
    assert d["total"] == 10 and len(d["items"]) == 3
    assert all(i["state"]["status"] == "open" for i in d["items"])
    assert d["facets"]["severity"]["high"] == 2 and d["facets"]["status"] == {"open": 10}
    assert d["column_basis"] == {"est_monthly_savings": "estimate"}
    assert d["savings"]["total_est_monthly_savings"]["basis"] == "estimate"
    sev = [i["severity"] for i in d["items"]]
    assert sev[0] == "high"
    assert client.get("/api/cost/optimization?rec_type=IDLE_CLUSTER").json()["data"]["total"] == 1
    assert client.get("/api/cost/optimization?status=bogus").status_code == 400


def test_rec_state_without_store_is_503(client):
    rid = client.get("/api/cost/optimization").json()["data"]["items"][0]["rec_id"]
    assert client.post(f"/api/cost/optimization/{rid}/state", json={"status": "nope"}).status_code == 400
    assert client.post(f"/api/cost/optimization/{rid}/state", json={"status": "dismissed"}).status_code == 400  # note
    assert client.post(f"/api/cost/optimization/{rid}/state", json={"status": "dismissed", "note": "not ours"}).status_code == 503


@needs_pg
def test_rec_state_is_governed_and_audited(client, local_lakebase):
    d = client.get("/api/cost/optimization").json()["data"]
    rec = next(i for i in d["items"] if i["rec_type"] == "NO_AUTOTERMINATION")
    before = d["savings"]["total_est_monthly_savings"]["amount"]
    body = {"status": "dismissed", "note": "GPU dev box is required 24x7"}
    assert client.post(f"/api/cost/optimization/{rec['rec_id']}/state", json=body, headers=as_user(VIEWER)).status_code == 403
    grant_finops(local_lakebase)
    assert client.post("/api/cost/optimization/not-a-rec/state", json=body, headers=as_user(FIN_USER)).status_code == 404
    r = client.post(f"/api/cost/optimization/{rec['rec_id']}/state", json=body, headers=as_user(FIN_USER))
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "dismissed" and r.json()["version"] == 1
    r = client.post(f"/api/cost/optimization/{rec['rec_id']}/state", json={**body, "version": 5}, headers=as_user(FIN_USER))
    assert r.status_code == 409 and r.json()["code"] == "stale"
    after = client.get("/api/cost/optimization").json()["data"]
    assert after["facets"]["status"] == {"open": 9, "dismissed": 1}
    assert round(before - after["savings"]["total_est_monthly_savings"]["amount"], 2) == rec["est_monthly_savings"]
    got = client.get("/api/cost/optimization?status=dismissed").json()["data"]["items"]
    assert [g["rec_id"] for g in got] == [rec["rec_id"]] and got[0]["state"]["updated_by"] == FIN_USER
    a = audit_rows(local_lakebase, "recommendation.state")
    assert len(a) == 1 and a[0][2] == rec["rec_id"] and a[0][4]["after"]["status"] == "dismissed"


# ---------------------------------------------------------------------------------------------- alert candidates

ANOM = {"anomaly_id": "a1", "usage_date": "2026-12-05", "scope_type": "workspace", "scope_key": "123",
        "scope_label": "ws-prod", "actual_cost": 1500.0, "expected_cost": 300.0, "mad": 20.0, "z_score": 7.2,
        "deviation_pct": 400.0, "severity": "critical", "top_drivers": json.dumps([{"key": "x", "delta_usd": 1200}])}


def _budget(bid="b1", amount=1000.0, thresholds=(50, 80, 100)):
    return {"budget_id": bid, "name": "Platform", "scope_type": "account", "scope_value": None, "amount_usd": amount,
            "thresholds": list(thresholds), "active": True}


def test_candidates_dedupe_keys_and_policy():
    from backend.cost.alerts import ALERT_KEYS, build_candidates

    today = dt.date(2026, 12, 8)
    anomalies = [ANOM, {**ANOM, "anomaly_id": "a2", "severity": "medium"},
                 {**ANOM, "anomaly_id": "a3", "usage_date": "2026-11-20"},           # outside the 7-day lookback
                 {**ANOM, "anomaly_id": "a4", "severity": "high", "scope_type": "identity", "scope_key": "sp-uuid"}]
    statuses = {"b1": {"month": "2026-12", "spent_mtd": 850.0, "projected_month_end": 1400.0, "pct_spent": 85.0,
                       "pct_projected": 140.0, "thresholds_crossed": [50, 80], "projected_breach_date": "2026-12-11",
                       "method": "MTD billed + forecast remainder (x)"},
                "b2": {"month": "2026-12", "spent_mtd": 2000.0, "projected_month_end": 2600.0, "pct_spent": 200.0,
                       "thresholds_crossed": [100], "projected_breach_date": "2026-12-04", "method": "m"}}
    out = build_candidates(anomalies, [_budget(), _budget("b2")], statuses, today=today,
                           existing=["cost:budget:b1:2026-12:50"])
    keys = [c["dedupe_key"] for c in out]
    assert keys == ["cost:anomaly:a1", "cost:anomaly:a4", "cost:budget:b1:2026-12:80",
                    "cost:budget-forecast:b1:2026-12", "cost:budget:b2:2026-12:100"]
    assert all(set(c) == set(ALERT_KEYS) and c["category"] == "cost" for c in out)
    a1, a4 = out[0], out[1]
    assert a1["source"] == "cost_rule" and a1["rule_id"] == "COST-ANOM-001" and a1["severity"] == "critical"
    assert "basis billed" in a1["impact"] and "$1,500.00" in a1["impact"] and a1["evidence"]["top_drivers"][0]["key"] == "x"
    assert a4["identity"] == "sp-uuid" and a4["identity_type"] == "SERVICE_PRINCIPAL"
    bud = {c["dedupe_key"]: c for c in out}
    assert bud["cost:budget:b1:2026-12:80"]["severity"] == "medium" and bud["cost:budget:b2:2026-12:100"]["severity"] == "high"
    fc = bud["cost:budget-forecast:b1:2026-12"]
    assert fc["rule_id"] == "COST-BUD-002" and fc["source"] == "budget" and "basis estimate" in fc["impact"]
    assert "cost:budget-forecast:b2:2026-12" not in bud            # already breached → no forecast alert
    loose = build_candidates(anomalies, [], {}, today=today, policy={"anomaly_min_severity": "medium",
                                                                    "anomaly_lookback_days": 30})
    assert {c["dedupe_key"] for c in loose} == {"cost:anomaly:a1", "cost:anomaly:a2", "cost:anomaly:a3", "cost:anomaly:a4"}


def test_candidates_never_alert_on_the_synthetic_estate():
    from backend.cost.alerts import cost_alert_candidates

    assert cost_alert_candidates() == []          # offline: every live tier fails → synthetic → no alerts, no raise


@needs_pg
def test_candidates_from_live_tables_insert_into_pcc_alert(local_lakebase, monkeypatch):
    from backend.core import reader
    from backend.cost import alerts, store

    load_serving(local_lakebase, "cost_anomalies")
    load_serving(local_lakebase, "cost_daily")
    load_serving(local_lakebase, "cost_forecast")
    monkeypatch.setattr(alerts, "today_fn", lambda: dt.date(2026, 12, 8))
    s = sql.Identifier(local_lakebase.app_schema)
    local_lakebase.query(sql.SQL("INSERT INTO {}.budget (budget_id, name, scope_type, amount_usd, created_by) "
                                 "VALUES ('bud1', 'Account', 'account', 1000, 'test')").format(s))
    reader.invalidate()
    store.invalidate()
    out = alerts.cost_alert_candidates()
    keys = {c["dedupe_key"] for c in out}
    crit = {f"cost:anomaly:{r['anomaly_id']}" for r in reader.fixture_rows("cost_anomalies") if r["severity"] == "critical"}
    assert crit <= keys and len(crit) == 3
    assert {"cost:budget:bud1:2026-12:50", "cost:budget:bud1:2026-12:80", "cost:budget:bud1:2026-12:100"} <= keys
    cols = ["dedupe_key", "category", "rule_id", "severity", "title", "identity", "identity_type", "resource_type",
            "resource", "event_time", "source", "risk_class", "impact", "evidence", "is_sandbox"]
    for c in out:   # the poller can insert every candidate as-is (CHECK constraints, column names)
        local_lakebase.query(
            sql.SQL("INSERT INTO {}.alert ({}) VALUES ({})").format(
                s, sql.SQL(", ").join(sql.Identifier(k) for k in cols), sql.SQL(", ").join(sql.Placeholder() * len(cols))),
            tuple(json.dumps(c[k]) if k == "evidence" else c[k] for k in cols))
    assert alerts.cost_alert_candidates() == []      # everything is alerted now → nothing new


@pytest.mark.parametrize("thresholds,spent,expected", [([50, 80, 100], 790.0, ["50"]), ([75.5], 800.0, ["75.5"])])
def test_threshold_keys_are_stable_text(thresholds, spent, expected):
    from backend.cost.alerts import budget_candidates

    st = {"month": "2026-12", "spent_mtd": spent, "projected_month_end": spent, "thresholds_crossed":
          [t for t in thresholds if spent >= 1000 * t / 100]}
    out = budget_candidates(_budget(thresholds=thresholds), st, dt.datetime(2026, 12, 8, 6))
    assert [c["dedupe_key"].rsplit(":", 1)[1] for c in out] == expected
