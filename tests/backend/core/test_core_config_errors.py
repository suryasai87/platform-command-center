"""core.config parsing + core.errors shapes + the governed-write error order (400 → 503 → 403 → 409)."""
from __future__ import annotations

import pytest
from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel

from conftest import BOOTSTRAP, DEPLOYER, as_user


def _settings(monkeypatch, **env):
    from backend.core import config

    for k, v in env.items():
        if v is None:
            monkeypatch.delenv(k, raising=False)
        else:
            monkeypatch.setenv(k, v)
    config.reset_settings()
    return config.get_settings()


# ---------------------------------------------------------------------------------------------- config

def test_settings_read_every_variable(monkeypatch):
    s = _settings(monkeypatch, PCC_GENIE_SPACE_ID="01f-genie", PCC_LAKEBASE_BRANCH="br-x", PCC_LAKEBASE_ENDPOINT="ep-y",
                  PCC_LAKEBASE_DATABASE="db1", PCC_CACHE_TTL_S="12.5", PCC_FORCE_TIER="warehouse", PCC_PROFILE="P1")
    assert (s.app_name, s.catalog, s.schema, s.sandbox_schema, s.serving_schema) == (
        "pcc-test", "test_catalog", "platform_cc", "platform_cc_sandbox", "pcc_serving")
    assert s.app_schema == "pcc_test" and s.warehouse_id == "wh-test" and s.lakebase_project == "pcc-test"
    assert (s.lakebase_branch, s.lakebase_endpoint, s.lakebase_database) == ("br-x", "ep-y", "db1")
    assert s.endpoint_path == "projects/pcc-test/branches/br-x/endpoints/ep-y"
    assert s.platform_admins == (DEPLOYER, BOOTSTRAP) and s.deployer == DEPLOYER
    assert s.execution_mode == "sandbox_live" and s.allow_mutations and not s.kiosk
    assert (s.setup_job_id, s.collect_job_id, s.audit_job_id, s.executor_job_id) == ("111", "222", "333", "444")
    assert s.genie_space_id == "01f-genie" and s.host == "https://example.cloud.databricks.com"
    assert s.workspace_id == "1234567890123456" and s.force_tier == "warehouse" and s.profile == "P1"
    assert s.local_user == DEPLOYER and s.cache_ttl_s == 12.5
    assert s.uc_table("risk_findings") == "`test_catalog`.`platform_cc`.`risk_findings`"
    assert s.sandbox_prefix == "test_catalog.platform_cc_sandbox"


def test_secret_never_in_repr(monkeypatch):
    s = _settings(monkeypatch)
    assert s.action_confirm_key == "test-confirm-key-not-a-secret"
    assert "test-confirm-key" not in repr(s)


def test_sentinels_and_defaults(monkeypatch):
    s = _settings(monkeypatch, PCC_GENIE_SPACE_ID="none", PCC_SETUP_JOB_ID="NONE", PCC_APP_NAME=None, PCC_SCHEMA=None,
                  PCC_SERVING_SCHEMA="", PCC_LAKEBASE_PROJECT=None, PCC_APP_SCHEMA=None, PCC_CACHE_TTL_S="abc",
                  PCC_FORCE_TIER="bogus")
    assert s.genie_space_id is None and s.setup_job_id is None
    assert s.app_name == "platform-command-center" and s.lakebase_project == "platform-command-center"
    assert s.schema == "platform_cc" and s.serving_schema == "pcc_serving"
    assert s.app_schema == "pcc_dev"            # local default — the app SP must own `pcc`
    assert s.cache_ttl_s == 30.0 and s.force_tier is None


def test_app_schema_defaults_to_pcc_on_apps(monkeypatch):
    s = _settings(monkeypatch, PCC_APP_SCHEMA=None, DATABRICKS_APP_NAME="platform-command-center")
    assert s.on_databricks_apps and s.app_schema == "pcc"


def test_admins_parsed_lowercase_deduplicated_deployer_first(monkeypatch):
    s = _settings(monkeypatch, PCC_PLATFORM_ADMINS=' "Owner@Example.com" ; second@example.org,owner@example.com, not-an-email ')
    assert s.platform_admins == ("owner@example.com", "second@example.org")
    assert s.deployer == "owner@example.com"
    assert _settings(monkeypatch, PCC_PLATFORM_ADMINS="none").platform_admins == ()


def test_execution_mode_unknown_value_is_dry_run(monkeypatch):
    assert _settings(monkeypatch, PCC_EXECUTION_MODE="DRY_RUN").execution_mode == "dry_run"
    assert _settings(monkeypatch, PCC_EXECUTION_MODE="yolo").execution_mode == "dry_run"
    assert _settings(monkeypatch, PCC_EXECUTION_MODE=None).execution_mode == "sandbox_live"


def test_kiosk_flag_and_workspace_fallbacks(monkeypatch):
    s = _settings(monkeypatch, PCC_ALLOW_MUTATIONS="false", PCC_WORKSPACE_ID=None, DATABRICKS_WORKSPACE_ID="987",
                  PCC_WAREHOUSE_ID=None, DATABRICKS_WAREHOUSE_ID="wh-2", DATABRICKS_HOST="host.example.com/")
    assert s.kiosk and s.workspace_id == "987" and s.warehouse_id == "wh-2" and s.host == "https://host.example.com"


def test_settings_frozen(monkeypatch):
    s = _settings(monkeypatch)
    with pytest.raises(Exception):
        s.catalog = "other"  # type: ignore[misc]


# ---------------------------------------------------------------------------------------------- errors

def test_app_error_forms():
    from backend.core import errors as e

    generic = e.AppError(418, "teapot", "brew")
    assert generic.status == 418 and generic.body() == {"detail": "teapot", "code": "brew"}
    for cls, status, code in ((e.BadRequest, 400, "validation"), (e.Forbidden, 403, "forbidden"), (e.NotFound, 404, "not_found"),
                              (e.Conflict, 409, "conflict"), (e.StoreUnavailable, 503, "store_unavailable"),
                              (e.KioskMode, 503, "kiosk")):
        err = cls("x")
        assert err.status == status and err.code == code and isinstance(err, e.AppError)
    assert e.ValidationFailed is e.BadRequest
    assert isinstance(e.KioskMode("k"), e.StoreUnavailable)
    c = e.Conflict("stale", code="stale", extra={"version": 3})
    assert c.body() == {"detail": "stale", "code": "stale", "version": 3}


class _PgErr(Exception):
    def __init__(self, state: str) -> None:
        super().__init__(f"pg {state}")
        self.sqlstate = state


@pytest.mark.parametrize("state,cls,code", [
    ("42P01", "StoreUnavailable", "not_provisioned"), ("42501", "StoreUnavailable", "not_provisioned"),
    ("23505", "Conflict", "duplicate"), ("40001", "Conflict", "retry"), ("57014", "StoreUnavailable", "timeout"),
    ("23514", "BadRequest", "constraint"), ("22P02", "BadRequest", "invalid_value"), ("08006", "StoreUnavailable", "store_unavailable"),
])
def test_classify_store_error(state, cls, code):
    from backend.core import errors

    err = errors.classify_store_error(_PgErr(state))
    assert type(err).__name__ == cls and err.code == code


# ---------------------------------------------------------------------------------------------- write order

class _Body(BaseModel):
    reason: str
    version: int


def _write_app() -> TestClient:
    """A tiny app with one governed write that follows the documented pattern."""
    import app as app_module
    from backend.core import writes
    from backend.core.errors import BadRequest, Conflict
    from backend.core.identity import User, get_user

    app: FastAPI = app_module.create_app()
    r = APIRouter(prefix="/api/test")

    @r.post("/thing")
    def thing(body: _Body, request: Request, user: User = Depends(get_user)) -> dict:
        if len(body.reason.strip()) < 3:
            raise BadRequest("reason is required", code="reason_required")
        writes.guard_write(user, roles=("security_admin",))
        if body.version != 1:
            raise Conflict("changed since you loaded it", code="stale")
        return {"ok": True}

    app.router.routes.insert(0, r.routes[0])
    return TestClient(app)


def test_write_error_order(monkeypatch):
    from backend.core import config, migrations, roles
    from backend.core.breakers import BREAKERS

    monkeypatch.setattr(roles, "_load_grants", lambda: {})        # role store reachable, no grants
    c = _write_app()
    viewer = as_user("someone@example.net")
    # 400 first: invalid body even in kiosk mode and as a viewer
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    config.reset_settings()
    assert c.post("/api/test/thing", json={"reason": "x"}, headers=viewer).status_code == 400
    assert c.post("/api/test/thing", json={"reason": "no", "version": 1}, headers=viewer).json()["code"] == "reason_required"
    # 503 next: kiosk beats 403
    res = c.post("/api/test/thing", json={"reason": "fine", "version": 1}, headers=viewer)
    assert res.status_code == 503 and res.json()["code"] == "kiosk"
    # 503: store/schema not ready beats 403
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "true")
    config.reset_settings()
    res = c.post("/api/test/thing", json={"reason": "fine", "version": 1}, headers=viewer)
    assert res.status_code == 503 and res.json()["code"] == "not_provisioned"
    # store ready → 403 for the viewer
    migrations._state["status"] = "ok"  # noqa: SLF001 — simulate a healthy schema
    for b in BREAKERS.values():
        b.reset()
    res = c.post("/api/test/thing", json={"reason": "fine", "version": 1}, headers=viewer)
    assert res.status_code == 403 and res.json()["required_roles"] == ["security_admin"]
    # admin passes the role check → 409 conflict, then 200
    admin = as_user(DEPLOYER)
    assert c.post("/api/test/thing", json={"reason": "fine", "version": 2}, headers=admin).status_code == 409
    assert c.post("/api/test/thing", json={"reason": "fine", "version": 1}, headers=admin).json() == {"ok": True}


def test_guard_write_exact_roles_and_anonymous(monkeypatch):
    from backend.core import migrations, writes
    from backend.core.errors import Forbidden
    from backend.core.identity import User

    migrations._state["status"] = "ok"  # noqa: SLF001
    admin = User("a@example.com", roles=frozenset({"platform_admin", "viewer"}))
    writes.guard_write(admin, roles=("approver",))                      # platform_admin satisfies every role
    with pytest.raises(Forbidden):
        writes.guard_write(admin, roles=("approver",), exact=True)      # … unless the check is exact
    with pytest.raises(Forbidden):
        writes.guard_write(User("anonymous@unknown"), roles=())
