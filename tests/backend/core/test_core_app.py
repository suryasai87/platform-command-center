"""app.py routing (health, 404 JSON, SPA fallback, never-5xx reads, optional packages) + identity + platform router."""
from __future__ import annotations

import sys
import types

import pytest
from fastapi import APIRouter, Depends
from fastapi.testclient import TestClient
from pydantic import BaseModel

from conftest import BOOTSTRAP, DEPLOYER, as_user


def test_health_is_200_with_status_and_modules(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok" and body["app_name"] == "pcc-test" and body["execution_mode"] == "sandbox_live"
    assert body["sources"] == {"lakebase": False, "warehouse": False, "synthetic": True}
    assert body["store"]["lakebase"]["ok"] is False and "unavailable" in body["store"]["lakebase"]["error"]
    assert body["store"]["lakebase"]["app_schema"] == "pcc_test"
    assert set(body["modules"]) == {"security", "admin", "alerts", "remediation", "certification", "audit", "cost", "genie"}
    assert "breakers" in body["tiers"] and body["tiers"]["synthetic"]["tables"] >= 30
    assert body["migrations"]["status"] == "pending"


def test_unknown_api_is_404_json(client):
    for method in ("get", "post", "put", "delete"):
        res = getattr(client, method)("/api/does/not/exist")
        assert res.status_code == 404 and res.json() == {"detail": "no API route /api/does/not/exist", "code": "not_found"}
    assert client.get("/api").status_code == 404


def test_spa_fallback_and_bundles(tmp_path, monkeypatch):
    import app as app_module

    static = tmp_path / "static"
    (static / "_app").mkdir(parents=True)
    (static / "index.html").write_text("<!doctype html><div id=root></div>")
    (static / "_app" / "index-abc.js").write_text("console.log('ui')")
    (static / "favicon.svg").write_text("<svg/>")
    monkeypatch.setattr(app_module, "STATIC_DIR", static)
    c = TestClient(app_module.create_app())
    for path in ("/", "/security/alerts", "/cost/explorer?ws=1", "/how-it-works"):
        res = c.get(path)
        assert res.status_code == 200 and "id=root" in res.text and res.headers["cache-control"] == "no-cache"
    assert c.get("/_app/index-abc.js").text == "console.log('ui')"
    assert c.get("/favicon.svg").text == "<svg/>"
    assert c.get("/../../etc/passwd").status_code in (200, 404)
    assert "root:" not in c.get("/../../etc/passwd").text
    assert c.get("/api/nope").status_code == 404                  # the SPA never swallows /api


def test_no_build_answers_a_notice(tmp_path, monkeypatch):
    import app as app_module

    monkeypatch.setattr(app_module, "STATIC_DIR", tmp_path / "missing")
    c = TestClient(app_module.create_app())
    res = c.get("/anything")
    assert res.status_code == 200 and "has not been built" in res.text


def _install_pkg(monkeypatch, name: str, router: APIRouter | None = None, hook=None):
    pkg = types.ModuleType(f"backend.{name}")
    pkg.__path__ = []  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, f"backend.{name}", pkg)
    mod = types.ModuleType(f"backend.{name}.router")
    mod.router = router  # type: ignore[attr-defined]
    if hook:
        mod.on_startup = hook  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, f"backend.{name}.router", mod)
    return mod


def _install_broken_pkg(monkeypatch, tmp_path, name: str) -> None:
    """A real package on disk whose router raises at import time."""
    import backend

    (tmp_path / name).mkdir()
    (tmp_path / name / "__init__.py").write_text("")
    (tmp_path / name / "router.py").write_text("raise RuntimeError('import-time bug')\n")
    monkeypatch.setattr(backend, "__path__", [str(tmp_path), *backend.__path__])  # ours first: the real package exists
    for key in (f"backend.{name}", f"backend.{name}.router"):
        # setitem + delitem: clean slate now, and the undo removes whatever the import leaves behind
        monkeypatch.setitem(sys.modules, key, None)
        monkeypatch.delitem(sys.modules, key)


def test_optional_packages_mount_or_degrade(monkeypatch, tmp_path):
    import app as app_module
    from backend.core.errors import NotFound

    sec = APIRouter(prefix="/api/security")

    @sec.get("/overview")
    def overview() -> dict:
        return {"source": "synthetic", "as_of": None, "degraded_reason": None, "data": {"ok": 1}}

    @sec.get("/boom")
    def boom() -> dict:
        raise ZeroDivisionError("bug")

    @sec.post("/boom")
    def boom_write() -> dict:
        raise ZeroDivisionError("bug")

    @sec.get("/missing")
    def missing() -> dict:
        raise NotFound("no such finding", code="finding_not_found")

    cost = APIRouter()

    @cost.get("/cost/ping")                # no /api prefix: app.py adds it
    def ping() -> dict:
        return {"pong": True}

    called: list[str] = []
    _install_pkg(monkeypatch, "security", sec, hook=lambda: called.append("security"))
    _install_pkg(monkeypatch, "cost", cost)
    _install_broken_pkg(monkeypatch, tmp_path, "genie")
    _install_pkg(monkeypatch, "audit", None)              # a router module without an APIRouter
    monkeypatch.setattr(app_module, "OPTIONAL_PACKAGES", (*app_module.OPTIONAL_PACKAGES, "zz_absent"))
    c = TestClient(app_module.create_app(), raise_server_exceptions=False)
    assert c.get("/api/security/overview").json()["data"] == {"ok": 1}
    assert c.get("/api/cost/ping").json() == {"pong": True}
    res = c.get("/api/security/boom")                                       # reads never 5xx
    assert res.status_code == 200 and res.json()["degraded_reason"] == "unexpected error (ZeroDivisionError)"
    res = c.post("/api/security/boom")                                      # writes fail loudly
    assert res.status_code == 500 and res.json() == {"detail": "unexpected error (ZeroDivisionError)", "code": "internal"}
    assert c.get("/api/security/missing").status_code == 404
    mods = c.get("/api/health").json()["modules"]
    assert mods["security"]["mounted"] and mods["security"]["on_startup"] and mods["cost"]["mounted"]
    assert mods["genie"]["mounted"] is False and "import-time bug" in mods["genie"]["error"]
    assert mods["audit"]["mounted"] is False and "no APIRouter" in mods["audit"]["error"]
    assert mods["zz_absent"] == {"mounted": False, "error": "not installed"}
    app_module._run_startup_hooks()  # noqa: SLF001 — what the migrations thread calls after success
    import time

    for _ in range(50):
        if called:
            break
        time.sleep(0.02)
    assert called == ["security"]


class Body(BaseModel):
    n: int


def test_validation_errors_are_400(client):
    import app as app_module

    r = APIRouter(prefix="/api/t")

    @r.post("/v")
    def v(body: Body) -> dict:
        return {"n": body.n}

    a = app_module.create_app()
    a.router.routes.insert(0, r.routes[0])
    res = TestClient(a).post("/api/t/v", json={"n": "x"})
    assert res.status_code == 400 and res.json()["code"] == "validation" and "n:" in res.json()["detail"]


# ---------------------------------------------------------------------------------------------- identity

def test_me_local_user_and_forwarded_headers(client):
    me = client.get("/api/me").json()
    assert me["email"] == DEPLOYER and me["is_platform_admin"] and me["admin_source"] == "deployer"
    assert me["roles"] == ["platform_admin", "viewer"] and me["role_store"]["ok"] is False
    other = client.get("/api/me", headers=as_user("Someone@Elsewhere.example")).json()
    assert other["email"] == "someone@elsewhere.example" and other["roles"] == ["viewer"] and not other["is_platform_admin"]
    pref = client.get("/api/me", headers={"X-Forwarded-Preferred-Username": BOOTSTRAP}).json()
    assert pref["email"] == BOOTSTRAP and pref["admin_source"] == "bootstrap"


def test_anonymous_on_apps_holds_no_role(monkeypatch):
    import app as app_module
    from backend.core import config

    monkeypatch.setenv("DATABRICKS_APP_NAME", "pcc-test")
    config.reset_settings()
    me = TestClient(app_module.create_app()).get("/api/me").json()
    assert me["email"] == "anonymous@unknown" and me["roles"] == [] and me["anonymous"]


def test_require_roles_dependency():
    import app as app_module
    from backend.core.identity import User, require_roles

    r = APIRouter(prefix="/api/t")

    @r.get("/audit")
    def audit_view(user: User = Depends(require_roles("auditor"))) -> dict:
        return {"email": user.email}

    a = app_module.create_app()
    a.router.routes.insert(0, r.routes[0])
    c = TestClient(a)
    res = c.get("/api/t/audit", headers=as_user("viewer@example.com"))
    assert res.status_code == 403 and res.json()["code"] == "forbidden" and res.json()["required_roles"] == ["auditor"]
    assert c.get("/api/t/audit", headers=as_user(DEPLOYER)).json() == {"email": DEPLOYER}   # platform_admin passes


def test_user_can_and_has():
    from backend.core.identity import User

    u = User("a@example.com", roles=frozenset({"security_admin", "viewer"}))
    assert u.can("security_admin", "finops_admin") and not u.can("approver") and u.has("viewer") and not u.is_platform_admin
    admin = User("b@example.com", roles=frozenset({"platform_admin"}))
    assert admin.can("approver") and not admin.has("approver")


# ---------------------------------------------------------------------------------------------- platform resources

def test_platform_resources_links_from_settings(client):
    body = client.get("/api/platform/resources").json()
    items = {i["label"]: i for i in body["items"]}
    assert items["Project"]["url"] == "https://example.cloud.databricks.com/lakebase/projects/pcc-test"
    assert items["Gold schema (row-filtered history)"]["detail"] == "test_catalog.platform_cc"
    assert items["Setup job"]["url"] == "https://example.cloud.databricks.com/jobs/111"
    assert items["SQL warehouse"]["url"].endswith("/sql/warehouses/wh-test")
    assert items["Genie space (answers questions, never acts)"]["url"] is None
    assert {i["group"] for i in body["items"]} == set(body["groups"])
    assert all(set(i) == {"group", "label", "url", "detail"} for i in body["items"])


def test_platform_resources_without_host_or_ids(monkeypatch):
    import app as app_module
    from backend.core import config

    monkeypatch.delenv("DATABRICKS_HOST", raising=False)
    monkeypatch.setenv("PCC_SETUP_JOB_ID", "none")
    config.reset_settings()

    def no_client():
        raise RuntimeError("no auth")

    monkeypatch.setattr(config, "workspace_client", no_client)
    body = TestClient(app_module.create_app()).get("/api/platform/resources").json()
    assert body["workspace_host"] is None and all(i["url"] is None for i in body["items"])
    assert any(i["detail"] == "pcc-test-setup (id not configured)" for i in body["items"])


def test_platform_resources_never_fails(monkeypatch, client):
    from backend.platform import resources

    def broken():
        raise RuntimeError("bug")

    monkeypatch.setattr(resources, "items", broken)
    res = client.get("/api/platform/resources")
    assert res.status_code == 200 and res.json()["items"] == []


@pytest.mark.parametrize("path", ["/api/health", "/api/me", "/api/platform/resources"])
def test_platform_endpoints_survive_kiosk(monkeypatch, path):
    import app as app_module
    from backend.core import config

    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    config.reset_settings()
    assert TestClient(app_module.create_app()).get(path).status_code == 200
