"""Dimension keys, the cost_mapping overlay and filters — and the SAME aggregates on Postgres (real SQL, local
cluster) and on the synthetic tier (Python), so the tiers cannot drift apart."""
from __future__ import annotations

import datetime as dt

import pytest
from conftest import needs_pg
from cost_testkit import approx, load_serving


def _m(**kw):
    from backend.cost.dims import Mappings

    return Mappings.from_rows(kw.get("rows", []))


def test_resource_key_and_filter_forms():
    from backend.cost import dims as D

    m = _m()
    row = {"resource_type": "SQL_WAREHOUSE", "resource_id": "abc"}
    assert D.key_py(D.dim("resource"), row, m) == "SQL_WAREHOUSE:abc"
    assert D.key_py(D.dim("resource"), {"resource_type": None, "resource_id": "x"}, m) == "OTHER:x"
    assert D.key_py(D.dim("resource"), {"resource_type": "JOB", "resource_id": ""}, m) is None
    assert D.row_matches({"resource": ["SQL_WAREHOUSE:abc"]}, row, m)
    assert D.row_matches({"resource": ["abc"]}, row, m)                       # a bare id works too
    assert D.row_matches({"resource": ["LAKEBASE_PROJECT:p1"]}, {"resource_type": "LAKEBASE", "resource_id": "p1"}, m)
    assert not D.row_matches({"resource": ["CLUSTER:abc"]}, row, m)


def test_tag_overlay_alias_then_workspace_mapping():
    from backend.cost import dims as D

    m = D.Mappings.from_rows([
        {"kind": "tag_alias", "key": "business_unit:R&D", "value": "Research & Development"},
        {"kind": "tag_alias", "key": "data-eng", "value": "Data Engineering"},            # every tag dimension
        {"kind": "workspace_bu", "key": "111", "value": "Platform"},
        {"kind": "workspace_env", "key": "111", "value": "prod"},
    ])
    bu, team, env = D.dim("business_unit"), D.dim("team"), D.dim("environment")
    assert D.key_py(bu, {"tag_business_unit": "r&d", "workspace_id": "111"}, m) == "Research & Development"
    assert D.key_py(bu, {"tag_business_unit": None, "workspace_id": "111"}, m) == "Platform"      # mapping fills the gap
    assert D.key_py(bu, {"tag_business_unit": "", "workspace_id": "111"}, m) == "Platform"        # empty = missing
    assert D.key_py(bu, {"tag_business_unit": "Finance", "workspace_id": "111"}, m) == "Finance"  # the tag wins
    assert D.key_py(bu, {"tag_business_unit": None, "workspace_id": "222"}, m) is None            # unattributed
    assert D.key_py(team, {"tag_team": "DATA-ENG", "workspace_id": "222"}, m) == "Data Engineering"
    assert D.key_py(env, {"tag_environment": None, "workspace_id": "111"}, m) == "prod"
    assert D.key_py(team, {"tag_team": None, "workspace_id": "111"}, m) is None                   # no team mapping
    assert D.row_matches({"business_unit": [D.NONE_TOKEN]}, {"tag_business_unit": None, "workspace_id": "9"}, m)


def test_parse_filters_and_unknown_dimension():
    from backend.core.errors import BadRequest
    from backend.cost import dims as D

    f = D.parse_filters({"product": ["SQL,JOBS", "SQL"], "workspace": ["1"], "group_by": ["identity"], "x": ["y"]})
    assert f == {"product": ["SQL", "JOBS"], "workspace": ["1"]}
    with pytest.raises(BadRequest):
        D.dim("nope")


def test_dialects_bind_identical_parameters():
    from backend.cost import dims as D

    m = D.Mappings.from_rows([{"kind": "workspace_bu", "key": "1", "value": "A"},
                              {"kind": "tag_alias", "key": "x", "value": "X"}])
    pg, uc = D.Dialect("pg"), D.Dialect("uc")
    a = D.key_sql(D.dim("business_unit"), pg, m) + " " + " AND ".join(D.filters_sql({"team": ["t", D.NONE_TOKEN]}, pg, m))
    b = D.key_sql(D.dim("business_unit"), uc, m) + " " + " AND ".join(D.filters_sql({"team": ["t", D.NONE_TOKEN]}, uc, m))
    assert pg.params == uc.params
    assert "%(p0)s" in a and ":p0" in b and '"tag_business_unit"' in a and "`tag_business_unit`" in b


def test_week_and_month_buckets():
    from backend.cost.dims import bucket_py

    assert bucket_py("week", "2026-12-09") == "2026-12-07"   # ISO week starts Monday (= Postgres / Spark date_trunc)
    assert bucket_py("month", "2026-12-09") == "2026-12-01"
    assert bucket_py("day", "2026-12-09") == "2026-12-09"


# ---------------------------------------------------------------------------------------------- tier parity

def _both(fn):
    """Run ``fn()`` pinned to Lakebase (real SQL on the local cluster) and to the synthetic tier (Python)."""
    from backend.core import reader

    reader.force_tier("lakebase")
    pg = fn()
    reader.force_tier("synthetic")
    py = fn()
    reader.force_tier(None)
    assert pg.source == "lakebase", pg.degraded_reason
    assert py.source == "synthetic"
    return pg, py


def _index(rows, *keys):
    return {tuple(r.get(k) for k in keys): r for r in rows}


@needs_pg
@pytest.mark.parametrize("group_by", ["product", "workspace", "identity", "resource", "business_unit", "team", "sku"])
def test_explore_rows_postgres_equals_python(local_lakebase, group_by):
    from backend.cost import engine
    from backend.cost.dims import Mappings

    load_serving(local_lakebase, "cost_daily")
    m = Mappings.from_rows([{"kind": "workspace_bu", "key": "7001000000000001", "value": "Mapped BU"},
                            {"kind": "tag_alias", "key": "team:ml-platform", "value": "ML Platform"}])
    to = dt.date(2026, 12, 8)
    kw = dict(cur_from=to - dt.timedelta(days=29), to=to, prev_from=to - dt.timedelta(days=59),
              filters={"workspace": ["7001000000000001", "7001000000000002"]}, mappings=m, basis="billed", limit=500)
    pg, py = _both(lambda: engine.explore_rows(group_by, **kw))
    assert len(pg.rows) == len(py.rows) > 0
    a, b = _index(pg.rows, "key"), _index(py.rows, "key")
    assert a.keys() == b.keys()
    for k in a:
        for col in ("cur_billed", "cur_list", "prev_billed", "tot_billed", "tot_prev_billed"):
            assert approx(a[k][col], b[k][col], 0.05), (group_by, k, col, a[k][col], b[k][col])
        assert a[k]["n_keys"] == b[k]["n_keys"]
        assert a[k]["label"] == b[k]["label"]
    assert [r["key"] for r in pg.rows] == [r["key"] for r in py.rows]      # same ordering (NULL key first)


@needs_pg
@pytest.mark.parametrize("grain", ["day", "week", "month"])
def test_explore_series_postgres_equals_python(local_lakebase, grain):
    from backend.cost import engine
    from backend.cost.dims import Mappings

    load_serving(local_lakebase, "cost_daily")
    to = dt.date(2026, 12, 8)
    kw = dict(cur_from=to - dt.timedelta(days=40), to=to, grain=grain, filters={}, mappings=Mappings(), basis="billed",
              top=3)
    pg, py = _both(lambda: engine.explore_series("business_unit", **kw))
    a, b = _index(pg.rows, "bucket", "skey"), _index(py.rows, "bucket", "skey")
    assert a.keys() == b.keys()
    assert {k[1] for k in a} >= {"__other__", "__unattributed__"}
    for k in a:
        assert approx(a[k]["billed_cost"], b[k]["billed_cost"], 0.05), k


@needs_pg
def test_aggregate_by_date_postgres_equals_python(local_lakebase):
    from backend.cost import engine
    from backend.cost.dims import Mappings

    load_serving(local_lakebase, "cost_daily")
    m = Mappings.from_rows([{"kind": "workspace_env", "key": "7001000000000003", "value": "regulated"}])
    kw = dict(since=dt.date(2026, 11, 1), until=dt.date(2026, 12, 8), by_date=True, mappings=m,
              filters={"environment": ["prod", "regulated", "__none__"]})
    pg, py = _both(lambda: engine.aggregate(["environment", "product"], **kw))
    a, b = _index(pg.rows, "bucket", "environment", "product"), _index(py.rows, "bucket", "environment", "product")
    assert a.keys() == b.keys() and len(a) > 50
    for k in a:
        assert approx(a[k]["billed_cost"], b[k]["billed_cost"]), k
    assert pg.as_of == py.as_of == "2026-12-08T06:00:00Z"   # as_of = collector snapshot, not read time
