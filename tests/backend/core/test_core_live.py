"""Live checks against the hosted workspace (``scripts/test_backend.sh -m live``) — your CLI user, app schema ``pcc_dev``
(NEVER ``pcc``: the deployed app's service principal must create and own it). Skipped unless ``-m live``."""
from __future__ import annotations

import pytest

pytestmark = pytest.mark.live

LIVE_ENV = {
    "PCC_PROFILE": "DEFAULT", "PCC_LAKEBASE_PROJECT": "platform-command-center", "PCC_APP_SCHEMA": "pcc_dev",
    "PCC_CATALOG": "demo_catalog", "PCC_SCHEMA": "platform_cc", "PCC_WAREHOUSE_ID": "<warehouse-id>",
    "PCC_CACHE_TTL_S": "0",
}


@pytest.fixture
def live(monkeypatch):
    for k in ("DATABRICKS_APP_NAME", "DATABRICKS_APP_PORT", "PCC_FORCE_TIER"):
        monkeypatch.delenv(k, raising=False)
    for k, v in LIVE_ENV.items():
        monkeypatch.setenv(k, monkeypatch_env(k, v))
    from backend.core import config, migrations, reader

    config.reset_settings()
    config.preload_sdk()
    reader.reset()
    migrations.reset_state()
    assert config.get_settings().app_schema != "pcc"
    yield
    config.reset_settings()


def monkeypatch_env(key: str, default: str) -> str:
    import os

    return os.environ.get(key, default)


def test_live_migrations_into_pcc_dev(live):
    from backend.core import migrations

    first = migrations.run_all()
    assert first["status"] == "ok", first
    again = migrations.run_all()
    assert again["status"] == "ok" and again["applied"] == []
    assert {"alert", "audit_log", "remediation_request", "app_role_grant"} <= set(migrations.tables())
    assert migrations.self_check() == []


def test_live_reader_never_raises(live):
    from backend.core import reader

    for table in ("coverage", "risk_findings", "cost_daily"):
        r = reader.read_table(table, limit=5)
        assert r.source in ("lakebase", "warehouse", "synthetic")
        assert r.rows or r.degraded_reason
