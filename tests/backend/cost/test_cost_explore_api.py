"""/api/cost/explore + /api/overview/cost over the synthetic estate (every live tier fails offline): grouping,
filters, unattributed share, the cost_mapping overlay, the series fold, and money labelled with its basis."""
from __future__ import annotations

from collections import defaultdict

import pytest
from conftest import needs_pg
from cost_testkit import approx


def _fixture_sum(pred, lo="2026-11-09", hi="2026-12-08", col="billed_cost"):
    from backend.core import reader

    return sum(r[col] for r in reader.fixture_rows("cost_daily") if lo <= r["usage_date"] <= hi and pred(r))


def test_explore_by_product_rows_total_unattributed(client):
    body = client.get("/api/cost/explore?group_by=product").json()
    assert body["source"] == "synthetic"
    d = body["data"]
    assert (d["from"], d["to"]) == ("2026-11-09", "2026-12-08")      # the synthetic estate's own last 30 days
    assert approx(d["total"]["billed_cost"], _fixture_sum(lambda r: True), 0.05)
    assert approx(sum(r["billed_cost"] for r in d["rows"]) + d["unattributed"]["billed_cost"], d["total"]["billed_cost"], 0.05)
    assert abs(sum(r["share_pct"] for r in d["rows"]) + d["unattributed"]["share_pct"] - 100) < 0.1
    sql = next(r for r in d["rows"] if r["key"] == "SQL")
    assert approx(sql["billed_cost"], _fixture_sum(lambda r: r["billing_origin_product"] == "SQL"), 0.05)
    assert sql["delta_pct_vs_prev"] is not None
    assert d["column_basis"]["billed_cost"] == "billed" and d["column_basis"]["list_cost"] == "list"
    assert [r["billed_cost"] for r in d["rows"]] == sorted((r["billed_cost"] for r in d["rows"]), reverse=True)


def test_explore_identity_filtered_by_product(client):
    d = client.get("/api/cost/explore?group_by=identity&product=SQL").json()["data"]
    expected = defaultdict(float)
    from backend.core import reader

    for r in reader.fixture_rows("cost_daily"):
        if "2026-11-09" <= r["usage_date"] <= "2026-12-08" and r["billing_origin_product"] == "SQL":
            expected[r["identity"]] += r["billed_cost"]
    assert {r["key"] for r in d["rows"]} == set(expected)
    for r in d["rows"]:
        assert approx(r["billed_cost"], expected[r["key"]], 0.05)
        assert r["identity_type"] in ("USER", "SERVICE_PRINCIPAL")
    assert d["filters"] == {"product": ["SQL"]}


def test_explore_business_unit_unattributed_share_and_series_fold(client):
    d = client.get("/api/cost/explore?group_by=business_unit&top=2&grain=week").json()["data"]
    untagged = _fixture_sum(lambda r: r["tag_business_unit"] is None)
    assert untagged > 0
    assert approx(d["unattributed"]["billed_cost"], untagged, 0.05)
    assert approx(d["unattributed"]["share_pct"], untagged / d["total"]["billed_cost"] * 100, 0.02)
    keys = {s["key"] for s in d["series"]}
    assert keys >= {"__other__", "__unattributed__"} and len(keys - {"__other__", "__unattributed__"}) == 2
    assert {k["key"] for k in d["series_keys"]} == keys
    assert all(s["date"] <= "2026-12-08" for s in d["series"])
    # the series covers the whole window: Σ series == total
    assert approx(sum(s["billed_cost"] for s in d["series"]), d["total"]["billed_cost"], 0.1)


def test_explore_unattributed_filter_and_resource_key(client):
    d = client.get("/api/cost/explore?group_by=resource&business_unit=__none__").json()["data"]
    assert {r["key"] for r in d["rows"]} == {"CLUSTER:1208-061500-nwhshared", "VECTOR_SEARCH:vs-policy-docs"}
    assert {r["resource_type"] for r in d["rows"]} == {"CLUSTER", "VECTOR_SEARCH"}
    d2 = client.get("/api/cost/explore?group_by=identity&resource=SQL_WAREHOUSE:a1b2c3d4e5f60001").json()["data"]
    assert [r["key"] for r in d2["rows"]] == ["liam.okafor@northwind-health.example"]


def test_explore_basis_list_and_window(client):
    d = client.get("/api/cost/explore?group_by=workspace&basis=list&from=2026-12-01&to=2026-12-08&limit=2").json()["data"]
    assert d["basis"] == "list" and len(d["rows"]) == 2 and d["truncated"] is True
    assert d["previous"] == {"from": "2026-11-23", "to": "2026-11-30"}
    assert d["rows"][0]["list_cost"] >= d["rows"][1]["list_cost"]
    assert d["rows"][0]["label"].startswith("nwh-")


@pytest.mark.parametrize("qs", ["group_by=nope", "grain=hour", "basis=net", "from=2026-13-01", "from=2026-12-09&to=2026-12-01",
                                "from=2024-01-01&to=2026-12-01", "limit=0"])
def test_explore_validation_is_400(client, qs):
    r = client.get(f"/api/cost/explore?{qs}")
    assert r.status_code == 400, r.text
    assert r.json()["code"]


@needs_pg
def test_mapping_overlay_moves_spend_out_of_unattributed(client, local_lakebase):
    from backend.cost import store

    store.invalidate()
    before = client.get("/api/cost/explore?group_by=business_unit").json()["data"]
    local_lakebase.query(f'INSERT INTO "{local_lakebase.app_schema}".cost_mapping (kind, key, value, updated_by) VALUES '
                         "('workspace_bu', '7001000000000001', 'Shared Services', 'test'), "
                         "('tag_alias', 'business_unit:finance', 'Corporate Finance', 'test')")
    store.invalidate()
    after = client.get("/api/cost/explore?group_by=business_unit").json()["data"]
    shared = _fixture_sum(lambda r: r["resource_id"] == "1208-061500-nwhshared")
    assert approx(after["unattributed"]["billed_cost"], before["unattributed"]["billed_cost"] - shared, 0.05)
    keys = {r["key"]: r for r in after["rows"]}
    assert approx(keys["Shared Services"]["billed_cost"], shared, 0.05)
    assert "Corporate Finance" in keys and "Finance" not in keys
    assert "pcc.cost_mapping" in after["method"]
    assert approx(after["total"]["billed_cost"], before["total"]["billed_cost"], 0.05)


def test_overview_money_is_labelled(client):
    from backend.cost.basis import BASES

    for url in ("/api/overview/cost", "/api/cost/overview"):
        body = client.get(url).json()
        assert body["source"] == "synthetic" and body["degraded_reason"]
        d = body["data"]
        for k, basis in (("mtd", "billed"), ("mtd_list", "list"), ("prev_period", "billed"),
                         ("projected_month_end", "estimate"), ("savings_potential", "estimate"), ("discount", "billed")):
            assert set(d[k]) == {"amount", "basis", "method"} and d[k]["basis"] == basis and d[k]["method"], (url, k)
            assert d[k]["basis"] in BASES
        assert approx(d["mtd"]["amount"], _fixture_sum(lambda r: True, "2026-12-01", "2026-12-08"), 0.05)
        assert approx(d["prev_period"]["amount"], _fixture_sum(lambda r: True, "2026-11-01", "2026-11-08"), 0.05)
        assert approx(d["discount"]["amount"], d["mtd_list"]["amount"] - d["mtd"]["amount"], 0.02)
        assert d["projected_month_end"]["amount"] > d["mtd"]["amount"]
        assert len(d["trend_30d"]) == 30 and d["trend_30d"][-1]["date"] == "2026-12-08"
        assert d["cloud_infra"]["status"] == "not_available" and d["cloud_infra"]["integration_required"]
        assert d["anomalies_open"] == 3              # the three critical spike anomalies 5 days before the anchor
        assert d["by_product"][0]["billed_cost"] >= d["by_product"][-1]["billed_cost"]
        assert len(d["top_recs"]) == 5 and all("state" in r for r in d["top_recs"])
    ext = client.get("/api/cost/overview").json()["data"]
    assert ext["by_workspace"] and ext["top_resources"] and ext["top_identities"]
    assert {b["basis"] for b in ext["basis_legend"]} == set(BASES)


def test_overview_projection_matches_the_forecast_rule(client):
    """projected = MTD + max(0, forecast(cut) − actual(cut)) + Σ forecast(cut+1 … month end)."""
    from backend.core import reader

    d = client.get("/api/overview/cost").json()["data"]
    fc = {r["forecast_date"]: r["forecast_cost"] for r in reader.fixture_rows("cost_forecast") if r["scope_type"] == "total"}
    actual_cut = _fixture_sum(lambda r: True, "2026-12-08", "2026-12-08")
    rest = max(0.0, fc["2026-12-08"] - actual_cut) + sum(v for k, v in fc.items() if "2026-12-08" < k <= "2026-12-31")
    assert approx(d["projected_month_end"]["amount"], d["mtd"]["amount"] + rest, 0.05)
    assert "forecast remainder" in d["projected_month_end"]["method"]


def test_anomaly_cards_carry_their_scope_trend(client):
    from backend.core import reader

    d = client.get("/api/cost/anomalies").json()["data"]
    spike = next(a for a in d["items"] if a["scope_type"] == "resource" and a["scope_key"] == "ep-claims-triage")
    assert spike["severity"] == "critical" and d["items"][0]["severity"] == "critical"
    trend = {p["date"]: p["billed_cost"] for p in spike["trend"]}
    assert min(trend) == "2026-11-13" and max(trend) == "2026-12-08"          # −20 days … today (the anchor)
    daily = sum(r["billed_cost"] for r in reader.fixture_rows("cost_daily")
                if r["resource_id"] == "ep-claims-triage" and r["usage_date"] == "2026-12-03")
    assert approx(trend["2026-12-03"], daily) and trend["2026-12-03"] == max(trend.values())
    ws = next(a for a in d["items"] if a["scope_type"] == "workspace")
    assert len(ws["trend"]) == 26 and d["column_basis"]["trend"] == "billed"


@needs_pg
def test_anomaly_trend_join_postgres_equals_python(local_lakebase):
    import datetime as dt

    from backend.core import reader
    from backend.cost import engine
    from cost_testkit import load_serving

    load_serving(local_lakebase, "cost_daily")
    load_serving(local_lakebase, "cost_anomalies")
    kw = dict(since=dt.date(2026, 11, 1), until=dt.date(2026, 12, 8), where={}, days=20)
    reader.force_tier("lakebase")
    pg = engine.anomaly_trends(**kw)
    reader.force_tier("synthetic")
    py = engine.anomaly_trends(**kw)
    reader.force_tier(None)
    assert pg.source == "lakebase", pg.degraded_reason
    a = {(r["anomaly_id"], r["bucket"]): r["billed_cost"] for r in pg.rows}
    b = {(r["anomaly_id"], r["bucket"]): r["billed_cost"] for r in py.rows}
    assert a.keys() == b.keys() and len({k[0] for k in a}) == 5
    assert all(approx(a[k], b[k], 0.05) for k in a)


@needs_pg
def test_overview_estate_budget_is_account_scope_only(client, local_lakebase):
    from backend.cost import store

    s = local_lakebase.app_schema
    local_lakebase.query(f'INSERT INTO "{s}".budget (name, scope_type, scope_value, amount_usd, created_by) VALUES '
                         "('Estate', 'account', NULL, 40000, 't'), ('SQL', 'product', 'SQL', 1000, 't'), "
                         "('ML ws', 'workspace', '7001000000000002', 1000, 't')")
    store.invalidate()
    d = client.get("/api/overview/cost").json()["data"]
    b = d["budgets"]
    assert b["count"] == 3 and b["estate_budgets"] == 1 and b["estate_amount_usd"] == 40000.0
    assert approx(b["estate_spent_mtd"], d["mtd"]["amount"]) and approx(b["estate_pct_spent"], d["mtd"]["amount"] / 400, 0.01)
    assert b["breached"] == 2 and b["estate_state"] in ("ok", "at_risk")
    assert "amount_usd" not in b
