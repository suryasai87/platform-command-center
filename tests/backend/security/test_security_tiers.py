"""The Postgres SQL (Lakebase tier) and the Python path (synthetic tier) answer IDENTICALLY for every security read —
the whole synthetic estate is loaded into a local PostgreSQL ``pcc_serving`` schema, each endpoint is called pinned to
``lakebase`` and pinned to ``synthetic``, and the ``data`` must match exactly. Also: reads never 5xx when every tier
fails, and synthetic rows are never mixed into a live view."""
from __future__ import annotations

import pytest

from conftest import as_user, needs_pg
from security_testkit import fixture_estate, load_serving

V = as_user("viewer@corp.example")
NOAH = "USER:noah.lindqvist@northwind-health.example"
ENDPOINTS = [
    "/api/security/principals?limit=7&sort=-risk_score",
    "/api/security/principals?admin=true&limit=50",
    "/api/security/principals?type=SP&dormant_days_gte=30",
    "/api/security/principals?q=ch&sort=name&offset=2&limit=5",
    "/api/security/principals?tier=admin,owner&active=true&sort=privilege_tier",
    f"/api/security/principals/{NOAH}",
    f"/api/security/principals/{NOAH}/access?limit=25",
    "/api/security/principals/GROUP:account users/access?limit=10&offset=5",
    "/api/security/principals/GROUP:data-engineers/access?securable_type=TABLE&sort=privilege",
    "/api/security/securables?limit=20",
    "/api/security/securables?q=finance",
    "/api/security/securables/access?type=CATALOG&name=northwind_clinical",
    "/api/security/securables/access?type=TABLE&name=northwind_clinical.patients.encounters",
    "/api/security/securables/access?type=cluster&name=1208-061500-nwhshared",
    "/api/security/privileged?limit=10",
    "/api/security/privileged?dormant=true",
    "/api/security/privileged?kind=WORKSPACE_ADMIN&sort=-dormant_days",
    "/api/security/findings",
    "/api/security/findings?severity=critical,high&sort=-last_seen_at",
    "/api/security/findings?category=SOD_VIOLATION",
    "/api/security/findings?q=sandbox&status=all",
    "/api/security/findings?limit=5&offset=10",
    "/api/security/sod",
    "/api/security/events?limit=5",
    "/api/security/events?change_kind=GRANT,ADMIN_ADD&sensitive=true",
    "/api/security/history/snapshots?limit=5",
    "/api/security/history/changes?limit=10",
    "/api/security/history/changes?principal=USER:omar.farouk@northwind-health.example",
    "/api/security/history/changes?domain=uc_grant&since=2026-11-30",
    "/api/overview/security",
    "/api/security/overview",
    "/api/security/compliance",
    "/api/search?q=sandbox",
    "/api/search?q=noah",
    "/api/coverage",
]


@needs_pg
@pytest.mark.parametrize("path", ENDPOINTS)
def test_lakebase_sql_and_synthetic_python_agree(path, client, local_lakebase):
    from backend.core import reader

    load_serving(local_lakebase, fixture_estate())
    reader.force_tier("lakebase")
    live = client.get(path, headers=V)
    reader.force_tier("synthetic")
    syn = client.get(path, headers=V)
    assert live.status_code == 200 and syn.status_code == 200
    lj, sj = live.json(), syn.json()
    assert lj["source"] == "lakebase", lj.get("degraded_reason")
    assert sj["source"] == "synthetic"
    assert lj["data"] == sj["data"]


# ---------------------------------------------------------------------------------------------- never 5xx

GETS = [p for p in ENDPOINTS] + [
    "/api/security/findings/1e15e14862d178cd7e5da26f74ebda66b235b972", "/api/security/history/diff",
    "/api/data-model", "/api/admin/approval-policy", "/api/admin/sod-rules", "/api/admin/monitored-workspaces",
    "/api/admin/watchlist", "/api/admin/jobs",
]


@pytest.mark.parametrize("path", GETS)
def test_reads_never_5xx_when_every_tier_fails(path, client, monkeypatch):
    """Lakebase down + warehouse failing (conftest default) AND the synthetic fixture raising → 200, labelled."""
    from backend.core import reader

    def broken(_table: str):
        raise RuntimeError("fixture tier broken (test)")

    monkeypatch.setattr(reader, "fixture_rows", broken)
    res = client.get(path, headers=V)
    assert res.status_code in (200, 404), res.text      # 404 only for an id that no tier can find
    body = res.json()
    if res.status_code == 200:
        assert {"source", "as_of", "degraded_reason", "data"} <= set(body)
        assert body["source"] in ("synthetic", "live", "lakebase", "warehouse")


def test_anonymous_cannot_read(client, monkeypatch):
    monkeypatch.setenv("DATABRICKS_APP_NAME", "pcc-test")       # on Apps a request without the header is anonymous
    from backend.core import config

    config.reset_settings()
    for path in ("/api/security/principals", "/api/search?q=ab", "/api/overview/security", "/api/data-model"):
        assert client.get(path).status_code == 403


@needs_pg
def test_synthetic_rows_are_never_mixed_into_a_live_view(client, local_lakebase):
    """risk_findings live (empty) + principal_capabilities missing → the SoD findings from the synthetic estate must
    NOT appear in the live findings list; the reason says why."""
    from backend.core import reader

    load_serving(local_lakebase, {"risk_findings": []})
    reader.force_tier("lakebase")
    body = client.get("/api/security/findings", headers=V).json()
    assert body["source"] == "lakebase"
    assert body["data"]["items"] == [] and body["data"]["total"] == 0
    assert "omitted rather than mixed with synthetic data" in body["degraded_reason"]
    ov = client.get("/api/overview/security", headers=V).json()
    assert ov["data"]["sod_violations"] == 0 and ov["data"]["admins"]["workspace"] is None
