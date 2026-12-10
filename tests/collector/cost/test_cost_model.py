import json
import sqlite3

import pytest

from collector.cost import model


# ───────────────────────────────────────────────────────────── tags ──
def test_resolve_tags_first_non_blank_candidate_in_order():
    km = model.parse_tag_keys("")
    tags = {"bu": "  ", "BusinessUnit": "Oncology", "business_unit": "", "env": "prod", "environment": "dev",
            "Project": "p1", "dept": "R&D", "costcenter": "CC-9"}
    out = model.resolve_tags(tags, km)
    assert out == {"business_unit": "Oncology", "department": "R&D", "team": None, "environment": "prod",
                   "project": "p1", "cost_center": "CC-9"}


def test_resolve_tags_is_case_sensitive_and_handles_none():
    km = model.parse_tag_keys("")
    assert model.resolve_tags({"TEAM": "x"}, km)["team"] is None
    assert model.resolve_tags(None, km) == {k: None for k in model.TAG_COLUMNS}


def test_parse_tag_keys_overrides_ignores_unknown_and_dedupes():
    km = model.parse_tag_keys(json.dumps({"team": ["squad", "team", "squad", " "], "nonsense": ["x"],
                                          "project": "proj"}))
    assert km["team"] == ["squad", "team"]
    assert km["project"] == ["proj"]
    assert "nonsense" not in km
    assert km["business_unit"] == model.DEFAULT_TAG_KEYS["business_unit"]
    with pytest.raises(ValueError):
        model.parse_tag_keys("[1, 2]")


def test_tags_sql_renders_every_candidate_in_order():
    exprs = model.tags_sql(model.DEFAULT_TAG_KEYS, "custom_tags")
    assert len(exprs) == len(model.TAG_COLUMNS)
    bu = exprs[0]
    assert bu.endswith("AS tag_business_unit")
    assert bu.index("'business_unit'") < bu.index("'bu'") < bu.index("'BusinessUnit'")
    assert "try_element_at(custom_tags, 'bu')" in bu


# ───────────────────────────────────────────────────────────── resources ──
CASES = [
    ("APPS", {"app_id": "a-1", "app_name": "my-app"}, ("APP", "a-1", "my-app")),
    ("LAKEBASE", {"project_id": "uid-1", "dlt_pipeline_id": "p"}, ("LAKEBASE", "uid-1", None)),
    ("VECTOR_SEARCH", {"endpoint_name": "vs-ep", "endpoint_id": "e1"}, ("VECTOR_SEARCH", "vs-ep", "vs-ep")),
    ("VECTOR_SEARCH", {"dlt_pipeline_id": "sync-pipe"}, ("PIPELINE", "sync-pipe", None)),
    ("AI_GATEWAY", {"ai_gateway_endpoint_name": "gw"}, ("AI_GATEWAY", "gw", "gw")),
    ("MODEL_SERVING", {"endpoint_name": "ep", "cluster_id": "c"}, ("SERVING_ENDPOINT", "ep", "ep")),
    ("AI_FUNCTIONS", {"endpoint_name": "databricks-x", "job_id": "9"}, ("SERVING_ENDPOINT", "databricks-x", "databricks-x")),
    ("JOBS", {"job_id": "42", "job_name": "nightly", "cluster_id": "c"}, ("JOB", "42", "nightly")),
    ("JOBS", {"job_id": " ", "cluster_id": "c-9"}, ("CLUSTER", "c-9", None)),
    ("DLT", {"dlt_pipeline_id": "p-1"}, ("PIPELINE", "p-1", None)),
    ("SQL", {"warehouse_id": "wh", "dlt_pipeline_id": "p"}, ("SQL_WAREHOUSE", "wh", None)),
    ("SQL", {"dlt_pipeline_id": "mv-pipe"}, ("PIPELINE", "mv-pipe", None)),
    ("LAKEHOUSE_REAL_TIME", {"warehouse_id": "rt"}, ("SQL_WAREHOUSE", "rt", None)),
    ("ALL_PURPOSE", {"cluster_id": "0101-x"}, ("CLUSTER", "0101-x", None)),
    ("INTERACTIVE", {"notebook_id": "77", "notebook_path": "/Users/x/nb"}, ("NOTEBOOK", "77", "/Users/x/nb")),
    ("NETWORKING", {}, ("OTHER", None, None)),
    ("PREDICTIVE_OPTIMIZATION", {"": ""}, ("OTHER", None, None)),
    ("SOMETHING_NEW", {"warehouse_id": "w2"}, ("SQL_WAREHOUSE", "w2", None)),
    ("SOMETHING_NEW", {"app_id": "a2", "app_name": "n"}, ("APP", "a2", "n")),
]


@pytest.mark.parametrize("product,meta,expected", CASES)
def test_resolve_resource(product, meta, expected):
    assert model.resolve_resource(product, meta) == expected


def test_resource_sql_matches_python_resolver():
    """The Spark CASE expressions are generated from the same rule table — evaluate them in sqlite and compare."""
    fields = list(model.META_FIELDS)
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE t (billing_origin_product TEXT, " + ", ".join(f"m_{f} TEXT" for f in fields) + ")")
    for product, meta, _ in CASES:
        con.execute("INSERT INTO t VALUES (?, " + ", ".join("?" for _ in fields) + ")",
                    [product] + [meta.get(f) for f in fields])
    t, i, n = model.resource_sql("billing_origin_product")
    got = con.execute(f"SELECT {t}, {i}, {n} FROM t").fetchall()
    assert [tuple(g) for g in got] == [e for _, _, e in CASES]


def test_every_rule_type_is_a_contract_resource_type():
    assert {r.resource_type for r in model.RESOURCE_RULES} <= set(model.RESOURCE_TYPES)
    assert len(model.meta_select_sql()) == len(model.META_FIELDS)


# ───────────────────────────────────────────────────────────── identity / misc ──
def test_identity_precedence_and_type():
    assert model.resolve_identity("", "owner@x.io", "creator@x.io") == ("owner@x.io", "USER")
    sp = "0a1b2c3d-4e5f-6789-abcd-ef0123456789"
    assert model.resolve_identity(sp, "owner@x.io", None) == (sp, "SERVICE_PRINCIPAL")
    assert model.resolve_identity(None, None, "System-User") == ("System-User", "UNKNOWN")
    assert model.resolve_identity(None, " ", None) == (None, None)
    assert model.principal_key("A@X.io", "USER") == "USER:a@x.io"
    assert model.principal_key(sp, "SERVICE_PRINCIPAL") == f"SP:{sp}"


def test_identity_sql_precedence():
    ident, typ = model.identity_sql("ra", "ob", "cb")
    assert ident.index("ra") < ident.index("ob") < ident.index("cb")
    assert "SERVICE_PRINCIPAL" in typ and "RLIKE" in typ


def test_warehouse_sizes_and_rates():
    assert model.warehouse_dbu_per_hour("2X-Small") == 4
    assert model.warehouse_dbu_per_hour("Medium") == 24
    assert model.warehouse_dbu_per_hour("Huge") is None
    assert model.smaller_warehouse_size("Small") == "X-Small"
    assert model.smaller_warehouse_size("2X-Small") is None
    assert model.size_at_least("Medium", "Small") and not model.size_at_least("X-Small", "Small")
    assert model.realised_rate(70.0, 100.0) == pytest.approx(0.7)
    assert model.realised_rate(1.0, 0) is None


def test_serverless_and_compute_kind():
    assert model.is_serverless(None, "ENTERPRISE_JOBS_SERVERLESS_COMPUTE_US_EAST") is True
    assert model.is_serverless(False, "ENTERPRISE_JOBS_SERVERLESS_COMPUTE") is False
    assert model.compute_kind("JOBS", True) == "serverless"
    assert model.compute_kind("ALL_PURPOSE", False) == "all_purpose"
    assert model.compute_kind("JOBS", False) == "job_cluster"


def test_dbr_major():
    assert model.dbr_major("13.3.x-scala2.12") == 13
    assert model.dbr_major("17.3.x-photon-scala2.13") == 17
    assert model.dbr_major("custom:abc") is None
    assert model.dbr_major(None) is None
