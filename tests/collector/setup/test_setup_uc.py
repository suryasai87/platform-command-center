"""setup_uc: synthetic sandbox data + naming (no network)."""
import importlib

from collector.common.spark_io import ddl_column_names

setup_uc = importlib.import_module("setup.setup_uc")


def test_sandbox_names_match_contract():
    assert set(setup_uc.SANDBOX_SPS.values()) == {"pcc-sandbox-etl-bot", "pcc-sandbox-contractor-bot",
                                                  "pcc-sandbox-reporting-bot"}
    assert setup_uc.SANDBOX_GROUP == "pcc-sandbox-ops" and setup_uc.SANDBOX_JOB == "pcc-sandbox-nightly"
    assert set(setup_uc.SANDBOX_TABLES) == {"patients_pii_demo", "finance_ledger_demo", "ops_metrics_demo"}


def test_synthetic_tables_have_100_to_500_rows_matching_ddl():
    for name, (ddl, gen, comment) in setup_uc.SANDBOX_TABLES.items():
        rows = gen()
        assert 100 <= len(rows) <= 500, (name, len(rows))
        cols = ddl_column_names(ddl)
        assert all(list(r) == cols for r in rows), name
        assert "SYNTHETIC" in comment


def test_synthetic_data_is_deterministic_and_fake():
    a, b = setup_uc.synthetic_patients(), setup_uc.synthetic_patients()
    assert a == b
    assert {"full_name", "date_of_birth", "ssn_last4", "email"} <= set(a[0])
    assert all(r["email"].endswith("@example.org") for r in a)          # RFC 2606 documentation domain
    assert all(len(r["ssn_last4"]) == 4 and r["ssn_last4"].isdigit() for r in a)
    assert len({r["patient_id"] for r in a}) == len(a)
    assert len({r["entry_id"] for r in setup_uc.synthetic_ledger()}) == 400


def test_ledger_ddl_matches_contract_columns():
    assert ddl_column_names(setup_uc.LEDGER_DDL) == ["resource_key", "resource_type", "resource_id", "resource_name",
                                                     "created_by", "created_at", "purpose"]


def test_log_dry_run_never_calls(capsys):
    called = []
    log = setup_uc.Log(install=False)
    assert log.change("create something", lambda: called.append(1)) is None
    assert called == [] and log.changes == 1 and "PLAN" in capsys.readouterr().out
    log = setup_uc.Log(install=True)
    assert log.change("create something", lambda: called.append(1) or "done") == "done" and called == [1]
