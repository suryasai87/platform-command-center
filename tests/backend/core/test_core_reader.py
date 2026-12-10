"""core.reader — tier fallback (Lakebase → warehouse → synthetic), labelling, envelope, never raising."""
from __future__ import annotations

import pytest

from conftest import needs_pg


def test_both_stores_down_falls_back_to_synthetic_labelled():
    from backend.core import reader

    r = reader.read_table("risk_findings", where={"severity": "critical"}, order_by="first_seen_at desc", limit=5)
    assert r.source == "synthetic" and r.degraded
    assert "lakebase:" in r.degraded_reason and "warehouse:" in r.degraded_reason
    assert r.rows and all(x["severity"] == "critical" for x in r.rows)
    assert [x["first_seen_at"] for x in r.rows] == sorted((x["first_seen_at"] for x in r.rows), reverse=True)
    assert r.as_of == "2026-12-08T06:00:00Z"


def test_lakebase_down_warehouse_answers(fake_warehouse):
    from backend.core import reader

    calls = fake_warehouse(lambda sql, params: [
        {"finding_id": "f1", "severity": "high", "title": "From UC", "is_sandbox": "true", "collected_at": "2026-12-09T08:00:00.000Z",
         "unexpected": 1}])
    r = reader.read_table("risk_findings", where={"severity": ["high", "critical"], "is_sandbox": True}, limit=10)
    assert r.source == "warehouse" and r.degraded and r.degraded_reason.startswith("lakebase:")
    row = r.rows[0]
    assert row["title"] == "From UC" and row["is_sandbox"] is True and "unexpected" not in row
    assert set(row) == set(reader.catalog.spec("risk_findings").columns)
    assert r.as_of == "2026-12-09T08:00:00Z"                     # freshness = newest collected_at
    sql, params = calls[0]
    assert "`test_catalog`.`platform_cc`.`risk_findings`" in sql and "LIMIT 10" in sql
    assert params == {"w0_0": "high", "w0_1": "critical", "w1": True}


def test_warehouse_missing_table_is_not_an_outage(fake_warehouse):
    from backend.core import reader, warehouse
    from backend.core.breakers import BREAKERS

    def missing(sql, params):
        raise warehouse.WarehouseError("TABLE_OR_VIEW_NOT_FOUND", kind="not_found")

    fake_warehouse(missing)
    for _ in range(3):
        r = reader.read_table("coverage")
        assert r.source == "synthetic" and "TABLE_OR_VIEW_NOT_FOUND" in r.degraded_reason
    assert not BREAKERS["warehouse"].is_open()


def test_breaker_opens_after_two_transient_failures(fake_warehouse):
    from backend.core import reader, warehouse
    from backend.core.breakers import BREAKERS

    calls = fake_warehouse(lambda sql, params: (_ for _ in ()).throw(warehouse.WarehouseError("boom", kind="failed")))
    reader.read_table("coverage")
    reader.read_table("principals")
    assert BREAKERS["warehouse"].is_open()
    n = len(calls)
    r = reader.read_table("workspaces")
    assert len(calls) == n and "circuit open" in r.degraded_reason and r.source == "synthetic"


def test_pinned_tiers(fake_warehouse):
    from backend.core import reader

    fake_warehouse(lambda sql, params: [{"source_key": "x", "collected_at": "2026-12-09T00:00:00Z"}])
    reader.force_tier("synthetic")
    assert reader.read_table("coverage").source == "synthetic"
    reader.force_tier("warehouse")
    r = reader.read_table("coverage")
    assert r.source == "warehouse" and "pinned to warehouse" in r.degraded_reason
    reader.force_tier(None)
    with reader.tier_override("synthetic"):
        assert reader.read_table("coverage").source == "synthetic"
    with pytest.raises(ValueError):
        reader.force_tier("mainframe")


def test_history_table_home_is_the_warehouse(fake_warehouse):
    from backend.core import reader

    fake_warehouse(lambda sql, params: [{"grant_key": "g", "snapshot_id": "20261208060000"}])
    r = reader.read_table("hist_uc_grants", columns=["grant_key", "snapshot_id"])
    assert r.source == "warehouse" and not r.degraded and r.degraded_reason is None
    assert r.rows == [{"grant_key": "g", "snapshot_id": "20261208060000"}]


def test_unknown_table_or_column_is_a_programming_error():
    from backend.core import reader

    with pytest.raises(ValueError):
        reader.read_table("nope")
    with pytest.raises(ValueError):
        reader.read_table("principals", where={"password": "x"})
    with pytest.raises(ValueError):
        reader.read_table("principals", order_by="name; drop table x")


def test_columns_since_until_on_fixture():
    from backend.core import reader

    r = reader.read_table("cost_daily", columns=["usage_date", "billed_cost"], since=("usage_date", "2026-12-01"),
                          until=("usage_date", "2026-12-03"), order_by="usage_date")
    assert r.rows and set(r.rows[0]) == {"usage_date", "billed_cost"}
    assert {x["usage_date"] for x in r.rows} == {"2026-12-01", "2026-12-02", "2026-12-03"}


def test_aggregate_same_shape_on_fixture_and_warehouse(fake_warehouse):
    from backend.core import reader

    syn = reader.aggregate("cost_daily", group_by=["workspace_id"], measures={"billed": ("sum", "billed_cost"), "n": ("count", "*")})
    assert syn.source == "synthetic" and len(syn.rows) == 3 and all(isinstance(r["n"], int) for r in syn.rows)
    fake_warehouse(lambda sql, params: [{"workspace_id": "w", "billed": "12.5", "n": "4"}])
    wh = reader.aggregate("cost_daily", group_by=["workspace_id"], measures={"billed": ("sum", "billed_cost"), "n": ("count", "*")})
    assert wh.source == "warehouse" and wh.rows == [{"workspace_id": "w", "billed": 12.5, "n": 4}]
    with pytest.raises(ValueError):
        reader.aggregate("cost_daily", group_by=[], measures={"x": ("median", "billed_cost")})


def test_read_sql_fixture_and_never_raises(fake_warehouse):
    from backend.core import reader

    r = reader.read_sql("t.count", pg_sql="SELECT 1", wh_sql="SELECT 1 AS n FROM {uc}.x", params={"a": 1},
                        fixture=lambda: [{"n": 7}], types={"n": "INT"})
    assert r.source == "synthetic" and r.rows == [{"n": 7}] and "lakebase:" in r.degraded_reason

    def broken():
        raise RuntimeError("fixture bug")

    r2 = reader.read_sql("t.broken", pg_sql=None, wh_sql=None, fixture=broken)
    assert r2.source == "synthetic" and r2.rows == [] and "fixture bug" in r2.degraded_reason
    calls = fake_warehouse(lambda sql, params: [{"n": "3", "at": "2026-12-09 10:11:12.123"}])
    r3 = reader.read_sql("t.wh", pg_sql=None, wh_sql="SELECT n FROM {uc}.t WHERE a = :a", params={"a": 1}, types={"n": "INT"})
    assert r3.source == "warehouse" and r3.rows == [{"n": 3, "at": "2026-12-09T10:11:12Z"}]
    assert "`test_catalog`.`platform_cc`.t" in calls[0][0]


def test_envelope_and_combine():
    from backend.core import reader
    from backend.core.reader import ReadResult

    live = ReadResult([{"a": 1}], "lakebase", "2026-12-09T10:00:00Z", None, "principals", "lakebase")
    degraded = ReadResult([], "synthetic", "2026-12-08T06:00:00Z", "lakebase: down; warehouse: down", "uc_grants", "lakebase")
    env = reader.envelope(live)
    assert env == {"source": "lakebase", "as_of": "2026-12-09T10:00:00Z", "degraded_reason": None, "data": [{"a": 1}]}
    assert reader.envelope(live, {"k": 2})["data"] == {"k": 2}
    both = reader.combine(live, degraded)
    assert both.source == "synthetic" and both.as_of == "2026-12-08T06:00:00Z"
    assert both.degraded_reason.startswith("uc_grants: lakebase: down")
    assert reader.combine(live).source == "lakebase"


def test_safe_read_recomputes_on_synthetic_then_empty():
    from backend.core import reader
    from backend.core.errors import NotFound

    state = {"n": 0}

    def flaky():
        state["n"] += 1
        r = reader.read_table("workspaces")
        if reader.pinned_tier() != "synthetic":
            raise KeyError("bad live row")
        return {"count": len(r.rows)}, r

    env = reader.safe_read(flaky, lambda: {"count": 0})
    assert env["source"] == "synthetic" and env["data"] == {"count": 3} and "the live view failed" in env["degraded_reason"]

    def always_broken():
        raise RuntimeError("bug")

    env2 = reader.safe_read(always_broken, lambda: {"count": 0})
    assert env2["data"] == {"count": 0} and env2["source"] == "synthetic" and "view unavailable" in env2["degraded_reason"]

    def not_found():
        raise NotFound("no such alert")

    with pytest.raises(NotFound):
        reader.safe_read(not_found, lambda: None)


def test_cache_respects_ttl(monkeypatch, fake_warehouse):
    from backend.core import config, reader

    monkeypatch.setenv("PCC_CACHE_TTL_S", "60")
    config.reset_settings()
    calls = fake_warehouse(lambda sql, params: [{"source_key": "x"}])
    reader.read_table("coverage")
    reader.read_table("coverage")
    assert len(calls) == 1
    reader.invalidate("coverage")
    reader.read_table("coverage")
    assert len(calls) == 2


@needs_pg
def test_lakebase_tier_answers_from_serving_schema(local_lakebase):
    from backend.core import reader

    local_lakebase.query(f'CREATE SCHEMA "{local_lakebase.serving_schema}"')
    local_lakebase.query(f'CREATE TABLE "{local_lakebase.serving_schema}".coverage (source_key text PRIMARY KEY, domain text, '
                         'label text, status text, detail text, row_count bigint, last_collected_at timestamptz, '
                         'integration_required text, docs_url text, collected_at timestamptz)')
    local_lakebase.query(f'INSERT INTO "{local_lakebase.serving_schema}".coverage VALUES '
                         "('billing_cost','cost','Billed','live','100 pct joined',42,now(),null,null,'2026-12-09T07:00:00Z'),"
                         "('itsm','ops','ITSM','not_available',null,null,null,'ServiceNow',null,'2026-12-09T07:00:00Z')")
    r = reader.read_table("coverage", where={"status": ["live", "partial"]}, order_by="source_key")
    assert r.source == "lakebase" and not r.degraded and r.degraded_reason is None
    assert [x["source_key"] for x in r.rows] == ["billing_cost"] and r.rows[0]["row_count"] == 42
    assert r.as_of == "2026-12-09T07:00:00Z"
    agg = reader.aggregate("coverage", group_by=["status"], measures={"n": ("count", "*")})
    assert agg.source == "lakebase" and sorted((x["status"], x["n"]) for x in agg.rows) == [("live", 1), ("not_available", 1)]
    sql = reader.read_sql("t.pg", pg_sql="SELECT count(*) AS n FROM coverage WHERE label LIKE %(p)s", wh_sql=None,
                          params={"p": "Bil%"}, types={"n": "INT"})
    assert sql.source == "lakebase" and sql.rows == [{"n": 1}]
    # the serving tier is read-only
    from backend.core import lakebase
    from backend.core.errors import AppError

    with pytest.raises(AppError):
        lakebase.serving_query("DELETE FROM coverage")
    # a missing serving table falls through without tripping the breaker
    from backend.core.breakers import BREAKERS

    r2 = reader.read_table("principals")
    assert r2.source == "synthetic" and "42P01" in r2.degraded_reason and not BREAKERS["lakebase"].is_open()
