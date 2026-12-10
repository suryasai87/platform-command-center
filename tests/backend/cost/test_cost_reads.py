"""Reads never 5xx: every cost GET answers the labelled envelope when every tier fails, and still answers (contract
shaped, empty) when the view itself breaks. Table responses say the basis of their money columns."""
from __future__ import annotations

import pytest

GETS = [
    "/api/overview/cost", "/api/cost/overview", "/api/cost/dimensions", "/api/cost/explore?group_by=product",
    "/api/cost/explore?group_by=identity&product=SQL", "/api/cost/resources/CLUSTER/1208-061500-nwhshared",
    "/api/cost/queries", "/api/cost/jobs", "/api/cost/inventory?idle=true", "/api/cost/anomalies",
    "/api/cost/provisioning?unusual=true", "/api/cost/hourly", "/api/cost/forecast?scope_type=total",
    "/api/cost/forecast?scope_type=product&scope_key=SQL", "/api/cost/budgets", "/api/cost/optimization",
    "/api/cost/chargeback?dimension=workspace&allocation=proportional", "/api/cost/labor", "/api/cost/mappings",
    "/api/cost/rate-cards",
]
TABLES_WITH_MONEY = ["/api/cost/explore?group_by=product", "/api/cost/queries", "/api/cost/jobs", "/api/cost/inventory",
                     "/api/cost/anomalies", "/api/cost/provisioning", "/api/cost/hourly", "/api/cost/forecast",
                     "/api/cost/budgets", "/api/cost/optimization", "/api/cost/chargeback", "/api/cost/labor"]


@pytest.mark.parametrize("url", GETS)
def test_every_get_answers_when_every_tier_fails(client, url):
    r = client.get(url)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) >= {"source", "as_of", "degraded_reason", "data"}
    assert body["source"] in ("lakebase", "warehouse", "synthetic", "live")
    assert body["data"] is not None


@pytest.mark.parametrize("url", TABLES_WITH_MONEY)
def test_tables_label_the_basis_of_money_columns(client, url):
    from backend.cost.basis import BASES

    data = client.get(url).json()["data"]
    cb = data["column_basis"]
    assert cb and set(cb.values()) <= set(BASES), cb


@pytest.mark.parametrize("url", ["/api/overview/cost", "/api/cost/explore?group_by=team", "/api/cost/budgets",
                                 "/api/cost/chargeback?dimension=team", "/api/cost/labor", "/api/cost/anomalies"])
def test_a_broken_view_still_answers(client, monkeypatch, url):
    from backend.core import reader
    from backend.cost import engine

    def boom(*a, **k):
        raise RuntimeError("bug in a view")

    for name in ("aggregate", "explore_rows", "explore_series"):
        monkeypatch.setattr(engine, name, boom)
    monkeypatch.setattr(reader, "read_table", boom)
    r = client.get(url)
    assert r.status_code == 200, r.text
    assert r.json()["source"] == "synthetic" and "view unavailable" in r.json()["degraded_reason"]


def test_shipped_cost_code_has_no_personal_identifiers():
    from pathlib import Path

    root = Path(__file__).resolve().parents[3] / "app" / "backend"
    for pkg in ("cost", "genie"):
        for f in (root / pkg).rglob("*.py"):
            text = f.read_text(encoding="utf-8").lower()
            assert "suryasai" not in text and "@example-corp.com" not in text, f
    mig = (root / "core" / "migrations" / "301_cost.sql").read_text(encoding="utf-8").lower()
    assert "suryasai" not in mig
