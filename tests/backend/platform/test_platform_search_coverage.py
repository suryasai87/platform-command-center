"""Global search ranking / routes / tier honesty, and the coverage endpoint."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))

from conftest import as_user, needs_pg  # noqa: E402
from security_testkit import fixture_estate, load_serving  # noqa: E402

V = as_user("viewer@corp.example")


def _search(client, q: str) -> dict:
    res = client.get("/api/search", params={"q": q}, headers=V)
    assert res.status_code == 200
    return res.json()


def test_score_ranks_exact_prefix_word_contains():
    from backend.platform.search import _score

    assert _score("noah", "noah") == 100
    assert _score("noah.lindqvist@x.example", "noah") == 80
    assert _score("Workspace admin Noah Lindqvist inactive", "noah") == 60
    assert _score("anoah", "noah") == 40
    assert _score("zzz", "noah") == 0


def test_search_results_shape_order_and_routes(client):
    body = _search(client, "noah")
    results = body["data"]["results"]
    assert 0 < len(results) <= 25
    assert results[0]["kind"] == "principal" and results[0]["label"] == "Noah Lindqvist"
    assert results[0]["route"] == "/security/access?principal=USER:noah.lindqvist@northwind-health.example"
    assert all({"kind", "id", "label", "sublabel", "route"} <= set(r) for r in results)
    kinds = [r["kind"] for r in results]
    assert "finding" in kinds and kinds.index("principal") < kinds.index("finding")
    grp = _search(client, "platform-ops")["data"]["results"][0]
    assert grp["kind"] == "group" and grp["route"] == "/security/access?principal=GROUP:platform-ops"
    sec = next(r for r in _search(client, "northwind_clinical")["data"]["results"] if r["kind"] == "securable")
    assert sec["route"] == "/security/access?type=CATALOG&name=northwind_clinical"
    res = next(r for r in _search(client, "shared-analytics")["data"]["results"] if r["kind"] == "securable")
    assert res["route"].startswith("/security/access?type=cluster&name=")


def test_search_caps_at_25_and_needs_two_characters(client):
    assert len(_search(client, "e")["data"]["results"]) == 0
    assert len(_search(client, "ex")["data"]["results"]) <= 25
    many = _search(client, "northwind")["data"]["results"]
    assert len(many) == 25
    assert len({(r["kind"], r["id"]) for r in many}) == 25                       # de-duplicated


def test_search_is_safe_with_sql_metacharacters(client):
    for q in ("%%", "_x", "a'b", "a\\b", "'; DROP TABLE principals; --"):
        results = _search(client, q)["data"]["results"]
        assert isinstance(results, list)
        if q == "%%":
            assert results == []                                                     # % is literal, not a wildcard


@needs_pg
def test_search_drops_synthetic_sources_when_live_data_exists(client, local_lakebase):
    """principals live on Lakebase, risk_findings missing → no synthetic findings mixed into live results."""
    from backend.core import reader

    est = fixture_estate(("principals",))
    load_serving(local_lakebase, est)
    reader.force_tier("lakebase")
    body = _search(client, "noah")
    kinds = {r["kind"] for r in body["data"]["results"]}
    assert "principal" in kinds and "finding" not in kinds
    assert body["source"] == "lakebase" and "skipped" in (body["degraded_reason"] or "")


def test_coverage_summary(client):
    body = client.get("/api/coverage", headers=V).json()
    d = body["data"]
    assert d["summary"]["not_available"] >= 3 and sum(d["summary"].values()) == len(d["items"])
    assert d["items"][0]["domain"] == "security"
    assert any(g["source_key"] == "cloud_infra_cost" for g in d["integration_required"])
    sec = client.get("/api/coverage", params={"domain": "cost"}, headers=V).json()["data"]
    assert {i["domain"] for i in sec["items"]} == {"cost"}


@pytest.mark.parametrize("path", ["/api/health", "/api/me", "/api/platform/resources"])
def test_foundation_platform_endpoints_still_work(client, path):
    assert client.get(path, headers=V).status_code == 200
