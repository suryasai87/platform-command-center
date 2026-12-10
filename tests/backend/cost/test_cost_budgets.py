"""Budgets: projection maths (pure), status (scope filters, thresholds, projected breach date, state) and the
governed CRUD — 400 → 503 → 403 → 409, versioned, audited (local Postgres)."""
from __future__ import annotations

import datetime as dt

import pytest
from conftest import DEPLOYER, as_user, needs_pg
from cost_testkit import FIN_USER, VIEWER, approx, audit_rows, grant_finops

D = dt.date


# ---------------------------------------------------------------------------------------------- pure maths

def test_projection_uses_scope_forecast_remainder():
    from backend.cost.projection import project

    today = D(2026, 12, 10)
    actual = {D(2026, 12, d): 100.0 for d in range(1, 11)}
    actual[D(2026, 12, 10)] = 40.0                                 # today is partial
    fc = {D(2026, 12, d): 110.0 for d in range(10, 32)}
    p = project(actual, today, forecast=fc, forecast_method="dow-seasonal linear trend, 56-day fit")
    assert p.mtd == 940.0
    assert p.remainder == (110 - 40) + 110 * 21                    # rest of today + 21 future days
    assert p.projected == 940 + 70 + 2310
    assert "forecast remainder (dow-seasonal" in p.method
    assert p.breach_date(1000.0) == D(2026, 12, 10)                # 900 by the 9th, then today's 110 → 1010
    assert p.breach_date(10_000.0) is None


def test_projection_share_and_run_rate_fallbacks():
    from backend.cost.projection import project

    today = D(2026, 12, 10)
    total = {today - dt.timedelta(days=k): 1000.0 for k in range(60)}
    scope = {d: 250.0 for d in total}                               # 25 % of the account
    total_fc = {D(2026, 12, d): 1000.0 for d in range(10, 32)}
    p = project(scope, today, total_actual=total, total_forecast=total_fc)
    assert "25.0% share" in p.method
    assert approx(p.remainder, 0 + 250 * 21)                        # today already ≥ its share of the forecast
    rr = project(scope, today)                                      # no forecast at all → 7-day run-rate
    assert "run-rate" in rr.method and approx(rr.remainder, 250 * 21)


def test_status_thresholds_and_states():
    from backend.cost.budgets import status_of
    from backend.cost.projection import Projection

    today = D(2026, 12, 10)
    path = [(D(2026, 12, d), 100.0, "actual" if d <= 10 else "forecast") for d in range(1, 32)]
    proj = Projection(mtd=1000.0, remainder=2100.0, projected=3100.0, method="m", cut=today, path=path)
    st = status_of({"amount_usd": 2000, "thresholds": [50, 80, 100]}, proj, today)
    assert st["state"] == "at_risk" and st["thresholds_crossed"] == [50]
    assert st["projected_breach_date"] == "2026-12-20" and st["pct_spent"] == 50.0 and st["pct_projected"] == 155.0
    st = status_of({"amount_usd": 900, "thresholds": [50, 80, 100]}, proj, today)
    assert st["state"] == "breached" and st["thresholds_crossed"] == [50, 80, 100]
    assert st["projected_breach_date"] == "2026-12-09"              # the day the actuals crossed it
    st = status_of({"amount_usd": 5000, "thresholds": [50]}, proj, today)
    assert st["state"] == "ok" and st["thresholds_crossed"] == [] and st["projected_breach_date"] is None
    assert st["basis"] == {"spent_mtd": "billed", "projected_month_end": "estimate"}


@pytest.mark.parametrize("scope_type,value,ok", [
    ("account", None, True), ("workspace", "123", True), ("workspace", "prod", False), ("product", "sql", True),
    ("tag", "project=claims", True), ("tag", "claims", False), ("tag", "colour=red", False), ("team", None, False),
    ("galaxy", "x", False)])
def test_scope_validation(scope_type, value, ok):
    from backend.core.errors import BadRequest
    from backend.cost.budgets import validate_scope

    if ok:
        out = validate_scope(scope_type, value)
        assert out == (value.upper() if scope_type == "product" else value)
    else:
        with pytest.raises(BadRequest):
            validate_scope(scope_type, value)


# ---------------------------------------------------------------------------------------------- status on the estate

def _mtd(pred):
    from backend.core import reader

    return sum(r["billed_cost"] for r in reader.fixture_rows("cost_daily")
               if "2026-12-01" <= r["usage_date"] <= "2026-12-08" and pred(r))


def test_scope_filters_drive_spent_mtd():
    from backend.core import reader
    from backend.cost import budgets
    from backend.cost.dims import Mappings

    reader.force_tier("synthetic")
    today = D(2026, 12, 8)
    rows = [{"budget_id": "a", "scope_type": "account", "scope_value": None, "amount_usd": 1_000_000, "thresholds": [50]},
            {"budget_id": "w", "scope_type": "workspace", "scope_value": "7001000000000002", "amount_usd": 100, "thresholds": [50, 100]},
            {"budget_id": "p", "scope_type": "product", "scope_value": "SQL", "amount_usd": 1e9, "thresholds": [80]},
            {"budget_id": "b", "scope_type": "business_unit", "scope_value": "Clinical Research", "amount_usd": 1e9, "thresholds": [80]},
            {"budget_id": "t", "scope_type": "tag", "scope_value": "project=claims", "amount_usd": 1e9, "thresholds": [80]}]
    st, used = budgets.compute_statuses(rows, today, Mappings())
    assert approx(st["a"]["spent_mtd"], _mtd(lambda r: True), 0.05)
    assert approx(st["w"]["spent_mtd"], _mtd(lambda r: r["workspace_id"] == "7001000000000002"), 0.05)
    assert approx(st["p"]["spent_mtd"], _mtd(lambda r: r["billing_origin_product"] == "SQL"), 0.05)
    assert approx(st["b"]["spent_mtd"], _mtd(lambda r: r["tag_business_unit"] == "Clinical Research"), 0.05)
    assert approx(st["t"]["spent_mtd"], _mtd(lambda r: r["tag_project"] == "claims"), 0.05)
    assert st["w"]["state"] == "breached" and st["w"]["thresholds_crossed"] == [50, 100]
    assert "forecast remainder" in st["p"]["method"] and "share" in st["b"]["method"]
    assert all(r.source == "synthetic" for r in used)


# ---------------------------------------------------------------------------------------------- governed CRUD

GOOD = {"name": "Platform December", "scope_type": "account", "amount_usd": 50000, "thresholds": [50, 80, 100],
        "reason": "monthly platform budget"}


def test_create_without_store_is_503_after_400(client):
    assert client.post("/api/cost/budgets", json={**GOOD, "amount_usd": -1}).status_code == 400
    r = client.post("/api/cost/budgets", json=GOOD)
    assert r.status_code == 503, r.text


@needs_pg
def test_budget_crud_order_versioning_and_audit(client, local_lakebase, monkeypatch):
    # 400 first — even for a viewer
    r = client.post("/api/cost/budgets", json={**GOOD, "scope_type": "tag", "scope_value": "nope"}, headers=as_user(VIEWER))
    assert r.status_code == 400 and r.json()["code"] == "bad_scope"
    # 403 for a viewer with a valid body
    r = client.post("/api/cost/budgets", json=GOOD, headers=as_user(VIEWER))
    assert r.status_code == 403 and r.json()["required_roles"] == ["finops_admin"]
    # finops_admin creates
    grant_finops(local_lakebase)
    r = client.post("/api/cost/budgets", json=GOOD, headers=as_user(FIN_USER))
    assert r.status_code == 200, r.text
    b = r.json()
    assert b["version"] == 1 and b["thresholds"] == [50, 80, 100] and b["created_by"] == FIN_USER
    assert b["status"]["state"] in ("ok", "at_risk", "breached") and b["status"]["basis"]["spent_mtd"] == "billed"
    # 409 duplicate active name (case-insensitive)
    r = client.post("/api/cost/budgets", json={**GOOD, "name": "platform december"}, headers=as_user(FIN_USER))
    assert r.status_code == 409 and r.json()["code"] == "duplicate_name"
    # list shows the live status
    items = client.get("/api/cost/budgets").json()["data"]["items"]
    assert [i["budget_id"] for i in items] == [b["budget_id"]]
    assert items[0]["spent_mtd"] == items[0]["status"]["spent_mtd"] > 0
    # update with a stale version → 409; with the right one → version 2
    r = client.put(f"/api/cost/budgets/{b['budget_id']}", json={"version": 7, "amount_usd": 1}, headers=as_user(FIN_USER))
    assert r.status_code == 409 and r.json()["code"] == "stale" and r.json()["version"] == 1
    r = client.put(f"/api/cost/budgets/{b['budget_id']}", json={"version": 1, "amount_usd": 100, "scope_type": "product",
                                                                "scope_value": "sql", "reason": "narrow"},
                   headers=as_user(FIN_USER))
    assert r.status_code == 200, r.text
    u = r.json()
    assert u["version"] == 2 and u["scope_value"] == "SQL" and u["amount_usd"] == 100.0
    assert u["status"]["state"] == "breached"
    # 404 unknown id; kiosk → 503 before the role check
    assert client.put("/api/cost/budgets/nope", json={"version": 1, "amount_usd": 5}, headers=as_user(FIN_USER)).status_code == 404
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    from backend.core import config

    config.reset_settings()
    r = client.request("DELETE", f"/api/cost/budgets/{b['budget_id']}", json={"reason": "cleanup"}, headers=as_user(VIEWER))
    assert r.status_code == 503 and r.json()["code"] == "kiosk"
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "true")
    config.reset_settings()
    # delete needs a reason; then soft-deletes; a second delete is 409
    assert client.request("DELETE", f"/api/cost/budgets/{b['budget_id']}", json={"reason": ""},
                          headers=as_user(FIN_USER)).status_code == 400
    r = client.request("DELETE", f"/api/cost/budgets/{b['budget_id']}", json={"reason": "test cleanup"},
                       headers=as_user(FIN_USER))
    assert r.status_code == 200 and r.json()["active"] is False
    assert client.request("DELETE", f"/api/cost/budgets/{b['budget_id']}", json={"reason": "again"},
                          headers=as_user(FIN_USER)).status_code == 409
    assert client.get("/api/cost/budgets").json()["data"]["items"] == []
    assert len(client.get("/api/cost/budgets?include_inactive=true").json()["data"]["items"]) == 1
    # the same name can be reused once the old budget is inactive
    assert client.post("/api/cost/budgets", json=GOOD, headers=as_user(DEPLOYER)).status_code == 200
    actions = [a[0] for a in audit_rows(local_lakebase) if a[0].startswith("budget.")]
    assert actions == ["budget.create", "budget.update", "budget.delete", "budget.create"]
    upd = audit_rows(local_lakebase, "budget.update")[0]
    assert upd[4]["before"]["amount_usd"] == 50000 and upd[4]["after"]["amount_usd"] == 100 and upd[4]["reason"] == "narrow"


@needs_pg
def test_budget_name_index_is_reported_by_health(local_lakebase):
    from backend.core import migrations
    from backend.cost import REQUIRED

    assert migrations.self_check(REQUIRED) == []
