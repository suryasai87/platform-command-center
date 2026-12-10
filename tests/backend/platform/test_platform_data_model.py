"""``GET /api/data-model``: the generated model is in sync with the contracts (drift), every table sits in exactly one
domain, every declared relationship column exists, the architecture is well-formed and names map onto the deployment."""
from __future__ import annotations

import importlib.util
import json

from conftest import ROOT, as_user

V = as_user("viewer@corp.example")


def _builder():
    spec = importlib.util.spec_from_file_location("build_data_model", ROOT / "scripts" / "build_data_model.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def test_generated_model_matches_the_contracts():
    b = _builder()
    committed = (ROOT / "app/backend/platform/data_model.json").read_text(encoding="utf-8")
    assert b.render(b.build()) == committed, "contracts changed — run: python3 scripts/build_data_model.py"


def test_every_contract_table_is_modelled():
    b = _builder()
    m = json.loads((ROOT / "app/backend/platform/data_model.json").read_text())
    contract = b.parse_contract((ROOT / "contracts/data_contract.md").read_text())
    gold = {t["name"] for t in m["schemas"][0]["tables"]}
    serving = {t["name"] for t in m["schemas"][1]["tables"]}
    assert set(contract) <= gold
    assert {n for n, s in contract.items() if s["serve"]} <= serving and "hist_uc_grants" not in serving
    app = {t["name"] for t in m["schemas"][2]["tables"]}
    assert {"alert", "remediation_request", "audit_log", "finding_state", "sod_rule", "app_role_grant"} <= app


def test_domains_cover_every_table_exactly_once():
    m = json.loads((ROOT / "app/backend/platform/data_model.json").read_text())
    tables = [t["table"] for s in m["schemas"] for t in s["tables"]]
    placed = [t for d in m["domains"] for t in d["tables"]]
    assert sorted(placed) == sorted(tables) and len(placed) == len(set(placed))
    assert [d["name"] for d in m["domains"]] == ["Identity & Access", "Grants & ACLs", "Risk & Findings",
                                                 "Audit & Change", "Cost & Usage", "Optimisation", "Platform",
                                                 "App store (workflow)"]


def test_relationship_endpoints_and_primary_keys_exist():
    m = json.loads((ROOT / "app/backend/platform/data_model.json").read_text())
    cols = {t["table"]: {c["name"] for c in t["columns"]} for s in m["schemas"] for t in s["tables"]}
    assert len(m["relationships"]) >= 60
    for r in m["relationships"]:
        assert r["from_table"] in cols and r["to_table"] in cols, r
        assert set(r["from_columns"]) <= cols[r["from_table"]] and set(r["to_columns"]) <= cols[r["to_table"]], r
        assert r["enforced"] is False
    for table, pk in m["primary_keys"].items():
        assert pk and set(pk) <= cols[table], table
    assert m["primary_keys"]["platform_cc.uc_grants"] == ["grant_key"]
    assert m["primary_keys"]["pcc.audit_log"] == ["seq"]


def test_architecture_systems_of_record_outside_the_boundary():
    m = json.loads((ROOT / "app/backend/platform/data_model.json").read_text())
    nodes = {n["id"]: n for n in m["architecture"]["nodes"]}
    outside = [n for n in nodes.values() if n["zone"] == "outside"]
    assert {n["id"] for n in outside} == {"sys_access", "sys_info", "sys_billing", "sys_compute", "rest_apis"}
    assert all(n["kind"] == "external" and "read-only" in n["summary"] for n in outside)
    for e in m["architecture"]["edges"]:
        assert e["from"] in nodes and e["to"] in nodes
    labels = {(e["from"], e["to"]) for e in m["architecture"]["edges"]}
    assert {("jobs", "uc_gold"), ("uc_gold", "lakebase_serving"), ("lakebase_serving", "app"), ("app", "lakebase_app"),
            ("uc_gold", "genie")} <= labels


def test_endpoint_maps_names_onto_the_deployment(client):
    body = client.get("/api/data-model", headers=V).json()
    d = body["data"]
    assert body["source"] in ("synthetic", "lakebase")                     # counts need Lakebase (down in this test)
    names = [s["name"] for s in d["schemas"]]
    assert names == ["platform_cc", "pcc_serving", "pcc_test", "platform_cc_sandbox"]      # PCC_APP_SCHEMA=pcc_test
    app = next(s for s in d["schemas"] if s["name"] == "pcc_test")
    assert all(t["table"].startswith("pcc_test.") for t in app["tables"])
    assert any(r["from_table"].startswith("pcc_test.") for r in d["relationships"])
    gold = d["schemas"][0]
    assert gold["full_name"] == "test_catalog.platform_cc" and gold["tables"][0]["full_name"].startswith("test_catalog.")
    assert any(t.startswith("pcc_test.") for dom in d["domains"] for t in dom["tables"])
    assert all(any(c["pk"] for c in t["columns"]) for t in gold["tables"] if t["primary_key"])
