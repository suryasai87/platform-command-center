"""grant_app: the exact UC / Lakebase statements (no network)."""
import importlib

grant_app = importlib.import_module("setup.grant_app")
SP = "a1b2c3d4-0000-1111-2222-333344445555"


def test_uc_statements():
    assert grant_app.uc_statements("demo_catalog", "platform_cc", "platform_cc_sandbox", SP) == [
        f"GRANT USE CATALOG ON CATALOG `demo_catalog` TO `{SP}`",
        f"GRANT USE SCHEMA, SELECT ON SCHEMA `demo_catalog`.`platform_cc` TO `{SP}`",
        f"GRANT USE SCHEMA, SELECT, MANAGE ON SCHEMA `demo_catalog`.`platform_cc_sandbox` TO `{SP}`",
    ]


def test_lakebase_statements_keep_reloaded_tables_readable():
    stmts = grant_app.lakebase_statements("pcc_serving", SP)
    assert stmts == [
        'CREATE SCHEMA IF NOT EXISTS "pcc_serving"',
        f'GRANT USAGE ON SCHEMA "pcc_serving" TO "{SP}"',
        f'GRANT SELECT ON ALL TABLES IN SCHEMA "pcc_serving" TO "{SP}"',
        f'ALTER DEFAULT PRIVILEGES IN SCHEMA "pcc_serving" GRANT SELECT ON TABLES TO "{SP}"',
    ]


def test_dry_run_log(capsys):
    log = grant_app.Log(install=False)
    log.change("GRANT x", lambda: (_ for _ in ()).throw(AssertionError("must not run")))
    log.warn("app missing")
    out = capsys.readouterr().out
    assert "PLAN    GRANT x" in out and "WARN    app missing" in out and log.changes == 1
