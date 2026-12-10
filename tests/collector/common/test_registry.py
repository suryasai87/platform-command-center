"""registry.SERVE_TABLES ↔ contracts/data_contract.md."""
import os
import re

from collector.common.registry import SERVE_TABLES, resolve_tables

CONTRACT = os.path.join(os.path.dirname(__file__), "..", "..", "..", "contracts", "data_contract.md")


def contract_serve_tables() -> set:
    text = open(CONTRACT, encoding="utf-8").read()
    return set(re.findall(r"^###\s+([a-z_]+)\s+\(serve:\s*yes\)", text, flags=re.MULTILINE))


def test_every_serve_yes_table_is_registered():
    serve = contract_serve_tables()
    assert len(serve) >= 25, serve  # sanity: the parser found the contract tables
    missing = serve - set(SERVE_TABLES)
    assert not missing, f"serve: yes tables missing from SERVE_TABLES: {sorted(missing)}"


def test_registry_extras_are_contract_tables():
    text = open(CONTRACT, encoding="utf-8").read()
    for name in set(SERVE_TABLES) - contract_serve_tables():
        assert f"`{name}`" in text, f"{name} is registered but not mentioned in the data contract"


def test_contract_primary_keys_are_used():
    text = open(CONTRACT, encoding="utf-8").read()
    # "| col | string PK |" table rows and "col PK" inline definitions
    pk_cols = set(re.findall(r"^\|\s*([a-z_]+)\s*\|\s*string PK", text, flags=re.MULTILINE))
    pk_cols |= set(re.findall(r"\b([a-z_]+) PK\b", text))
    for name, spec in SERVE_TABLES.items():
        for k in spec["pk"]:
            assert re.fullmatch(r"[a-z_]+", k), (name, k)
    expected = {"principals": "principal_key", "uc_grants": "grant_key", "workspace_acls": "acl_key",
                "privileged_identities": "priv_key", "risk_findings": "finding_id", "privilege_events": "event_id",
                "perm_changes": "change_id", "perm_snapshots": "snapshot_id", "sensitive_tables": "table_full_name",
                "cost_by_query": "statement_id", "cost_anomalies": "anomaly_id", "compute_inventory": "resource_key",
                "utilization": "resource_key", "optimization_recs": "rec_id", "provisioning_events": "event_id",
                "workspaces": "workspace_id", "list_prices": "sku_name", "coverage": "source_key",
                "collector_runs": "run_id", "sandbox_resources": "resource_key"}
    for table, col in expected.items():
        assert col in pk_cols, f"{col} not marked PK in the contract"
        assert SERVE_TABLES[table]["pk"] == [col], (table, SERVE_TABLES[table]["pk"])


def test_every_entry_has_shape():
    for name, spec in SERVE_TABLES.items():
        assert set(spec) >= {"pk", "indexes", "domain"}, name
        assert spec["domain"] in ("security", "cost", "platform"), name
        assert all(isinstance(i, list) and i for i in spec["indexes"]), name


def test_resolve_tables():
    assert resolve_tables("all") == list(SERVE_TABLES)
    assert resolve_tables(" privilege_events, coverage ") == ["privilege_events", "coverage"]
    try:
        resolve_tables("privilege_events,nope")
    except ValueError as e:
        assert "nope" in str(e)
    else:
        raise AssertionError("unknown table accepted")
