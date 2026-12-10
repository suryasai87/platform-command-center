"""Chargeback (direct vs proportional — allocations sum to the billed total), the labour estimate and the logged
CSV export."""
from __future__ import annotations

import pytest
from conftest import as_user, needs_pg
from cost_testkit import VIEWER, approx


def _month_billed():
    from backend.core import reader

    return sum(r["billed_cost"] for r in reader.fixture_rows("cost_daily") if "2026-12-01" <= r["usage_date"] <= "2026-12-08")


def test_cents_allocation_is_exact():
    from backend.cost.chargeback import _cents_allocation

    parts = _cents_allocation(1001, [1.0, 1.0, 1.0])
    assert sum(parts) == 1001 and sorted(parts) == [333, 334, 334]
    assert _cents_allocation(500, [0.0, 0.0]) == [0, 0]
    assert sum(_cents_allocation(123457, [3.3, 1.1, 0.01, 7.0])) == 123457


def test_direct_chargeback_keeps_unattributed_separate(client):
    d = client.get("/api/cost/chargeback?dimension=business_unit&month=2026-12").json()["data"]
    assert d["allocation"] == "direct" and d["month"] == "2026-12"
    assert d["unattributed_billed"] > 0
    assert all(r["allocated_shared"] == 0 for r in d["rows"])
    assert approx(sum(r["total"] for r in d["rows"]) + d["unattributed_billed"], _month_billed(), 0.02)
    assert d["check"]["rows_total"] == d["check"]["billed_total"]
    assert d["column_basis"] == {"direct_billed": "billed", "allocated_shared": "allocated", "total": "allocated",
                                 "labour_estimate": "estimate"}
    assert d["total"]["billed"]["basis"] == "billed" and d["total"]["allocated"] is None


def test_proportional_allocation_sums_to_the_total(client):
    d = client.get("/api/cost/chargeback?dimension=business_unit&month=2026-12&allocation=proportional").json()["data"]
    un = d["unattributed_before_allocation"]
    assert un > 0 and d["unattributed_billed"] == 0
    total = sum(r["total"] for r in d["rows"])
    assert round(total, 2) == round(_month_billed(), 2) == d["check"]["billed_total"]        # exact to the cent
    assert round(sum(r["allocated_shared"] for r in d["rows"]), 2) == round(un, 2)
    direct = sum(r["direct_billed"] for r in d["rows"])
    for r in d["rows"]:
        assert approx(r["allocated_shared"], un * r["direct_billed"] / direct, 0.011)
        assert approx(r["total"], r["direct_billed"] + r["allocated_shared"], 0.001)
    assert "proportional" in d["method"] and "allocated_shared = unattributed × direct / Σ direct" in d["method"]
    assert d["total"]["allocated"]["basis"] == "allocated" and d["total"]["allocated"]["method"] == d["method"]
    assert abs(sum(r["share_pct"] for r in d["rows"]) - 100) < 0.05


@pytest.mark.parametrize("qs", ["dimension=sku", "allocation=fair", "month=2026-13", "month=2099-01"])
def test_chargeback_validation_is_400(client, qs):
    assert client.get(f"/api/cost/chargeback?{qs}").status_code == 400


@needs_pg
def test_labour_estimate_uses_the_rate_card(client, local_lakebase):
    from backend.core import reader
    from backend.cost import store

    store.invalidate()
    d = client.get("/api/cost/labor?month=2026-12").json()["data"]
    hours = {r["principal_name"]: r for r in reader.fixture_rows("labor_activity") if r["month"] == "2026-12"}
    ava = next(r for r in d["rows"] if r["principal_name"] == "Ava Chen")
    # admins without their own rate card row use the platform_admin rate (said in rate_role)
    assert ava["role"] == "metastore_admin" and ava["rate"] == 120.0 and ava["rate_role"] == "platform_admin"
    assert approx(ava["estimate"], hours["Ava Chen"]["active_hours"] * 120.0)
    op = next(r for r in d["rows"] if r["role"] == "operator")
    assert op["rate"] == 75.0 and op["rate_role"] == "operator"
    assert approx(d["total"], sum(r["estimate"] for r in d["rows"]))
    assert d["basis"] == "estimate" and d["total_money"]["basis"] == "estimate" and "rate_card" in d["method"]
    assert d["support_effort"]["status"] == "not_available" and d["support_effort"]["integration_required"]
    assert d["months"][0] == "2026-12"
    cb = client.get("/api/cost/chargeback?dimension=identity&month=2026-12&labour=true").json()["data"]
    row = next(r for r in cb["rows"] if r["key"] == "ava.chen@northwind-health.example")
    assert approx(row["labour_estimate"], ava["estimate"])
    assert cb["labour"]["per_key"] is True and cb["labour"]["total"]["basis"] == "estimate"
    other = client.get("/api/cost/chargeback?dimension=team&month=2026-12&labour=true").json()["data"]
    assert other["labour"]["per_key"] is False and "labour_estimate" not in other["rows"][0]


def test_labour_without_rate_store_is_not_invented(client):
    d = client.get("/api/cost/labor?month=2026-12").json()["data"]
    assert d["rows"] and all(r["rate"] is None and r["estimate"] is None for r in d["rows"])
    assert d["roles_without_rate"] and d["total"] == 0.0


def test_export_cannot_be_logged_without_the_store(client):
    r = client.get("/api/cost/chargeback/export?format=csv&dimension=workspace&month=2026-12")
    assert r.status_code == 503
    assert client.get("/api/cost/chargeback/export?format=xlsx").status_code == 400


@needs_pg
def test_csv_export_is_logged_and_audited(client, local_lakebase):
    r = client.get("/api/cost/chargeback/export?format=csv&dimension=business_unit&month=2026-12&allocation=proportional",
                   headers=as_user(VIEWER))
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    text = r.text.splitlines()
    assert text[0].startswith("# source: synthetic")
    assert text[1].startswith("month,dimension,allocation,key,label,direct_billed_usd (billed),allocated_shared_usd (allocated)")
    assert any(line.startswith("# method,") for line in text)
    export_id = r.headers["x-export-id"]
    logged = local_lakebase.query(f'SELECT actor, kind, filters, row_count FROM "{local_lakebase.app_schema}".export_log '
                                  "WHERE export_id = %s", (export_id,))
    assert logged and logged[0][0] == VIEWER and logged[0][1] == "cost.chargeback" and logged[0][3] > 0
    assert logged[0][2]["allocation"] == "proportional"
    audited = local_lakebase.query(f'SELECT action, subject_id FROM "{local_lakebase.app_schema}".audit_log '
                                   "WHERE action = 'export.csv'")
    assert audited == [("export.csv", export_id)]


def test_client_export_log_requires_the_store(client):
    assert client.post("/api/cost/exports", json={"kind": "cost.explorer", "row_count": -1}).status_code == 400
    assert client.post("/api/cost/exports", json={"kind": "Bad Kind!", "row_count": 3}).status_code == 400
    assert client.post("/api/cost/exports", json={"kind": "cost.explorer", "row_count": 3}).status_code == 503


@needs_pg
def test_client_export_is_logged_for_viewers(client, local_lakebase, monkeypatch):
    r = client.post("/api/cost/exports", json={"kind": "inventory", "filters": {"idle": True, "resource_type": "CLUSTER"},
                                               "row_count": 42}, headers=as_user(VIEWER))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["kind"] == "cost.inventory" and out["row_count"] == 42 and out["logged"] is True
    row = local_lakebase.query(f'SELECT actor, kind, filters, row_count FROM "{local_lakebase.app_schema}".export_log '
                               "WHERE export_id = %s", (out["export_id"],))
    assert row == [(VIEWER, "cost.inventory", {"idle": True, "resource_type": "CLUSTER"}, 42)]
    assert local_lakebase.query(f'SELECT count(*) FROM "{local_lakebase.app_schema}".audit_log WHERE action = %s '
                                "AND subject_id = %s", ("export.csv", out["export_id"]))[0][0] == 1
    # on Databricks Apps a request without the proxy identity is anonymous → 403 (after 400 / 503)
    from backend.core import config

    monkeypatch.setenv("DATABRICKS_APP_NAME", "pcc-test")
    config.reset_settings()
    r = client.post("/api/cost/exports", json={"kind": "cost.jobs", "row_count": 1})
    assert r.status_code == 403
