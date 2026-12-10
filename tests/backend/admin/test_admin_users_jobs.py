"""User picker (``pcc.user_seen`` + SCIM, never 500, sanitised filter) and job status / governed run-now."""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))

from conftest import DEPLOYER, as_user, needs_pg  # noqa: E402
from security_testkit import audit_rows, install_roles  # noqa: E402

VIEWER = "viewer@corp.example"
FIN = "finops@corp.example"


class FakeUsers:
    def __init__(self, people=None, boom: Exception | None = None):
        self.people = people or []
        self.boom = boom
        self.filters: list[str] = []

    def list(self, filter=None, attributes=None, count=None):  # noqa: A002 — SDK signature
        self.filters.append(filter)
        if self.boom:
            raise self.boom
        q = (filter or "").split('"')[1].lower() if '"' in (filter or "") else ""
        for p in self.people:                                    # like SCIM `co`: case-insensitive contains
            if q in p[0].lower() or q in p[1].lower():
                yield SimpleNamespace(user_name=p[0], display_name=p[1], active=True)


def test_picker_never_500_when_everything_fails(client, workspace):
    workspace.users = FakeUsers(boom=RuntimeError("SCIM down"))
    r = client.get("/api/admin/users", params={"q": "ana"}, headers=as_user(DEPLOYER))
    assert r.status_code == 200
    body = r.json()
    assert body["source"] == "live" and body["data"]["items"] == []
    assert "signed-in users unavailable" in body["degraded_reason"] and "SCIM down" in body["degraded_reason"]


def test_picker_sanitises_the_scim_filter_and_merges(client, workspace):
    workspace.users = FakeUsers([("Ana.Ng@other-domain.example", "Ana Ng"), ("anabel@corp.example", "Anabel")])
    r = client.get("/api/admin/users", params={"q": 'an"a\\'}, headers=as_user(DEPLOYER))
    assert r.status_code == 200
    assert workspace.users.filters == ['userName co "ana" or displayName co "ana"']           # quotes / backslash stripped
    items = r.json()["data"]["items"]
    assert [i["email"] for i in items] == ["ana.ng@other-domain.example", "anabel@corp.example"]   # any domain
    assert all(i["source"] == "scim" and i["is_workspace_user"] is True for i in items)


def test_picker_is_admin_only(client, workspace):
    workspace.users = FakeUsers()
    assert client.get("/api/admin/users", params={"q": "a"}, headers=as_user(VIEWER)).status_code == 403


@needs_pg
def test_picker_includes_signed_in_users(client, workspace, local_lakebase):
    local_lakebase.query(f'INSERT INTO "{local_lakebase.app_schema}".user_seen (email, display_name) VALUES '
                         "('zoe@corp.example', 'Zoe Q'), ('bob@corp.example', 'Bob')")
    workspace.users = FakeUsers([("zoe@corp.example", "Zoe Q")])
    items = client.get("/api/admin/users", params={"q": "zo"}, headers=as_user(DEPLOYER)).json()["data"]["items"]
    assert [(i["email"], i["source"]) for i in items] == [("zoe@corp.example", "scim")]
    assert items[0]["last_seen_at"] is not None                                              # merged
    items = client.get("/api/admin/users", params={"q": "bob"}, headers=as_user(DEPLOYER)).json()["data"]["items"]
    assert [(i["email"], i["source"], i["is_workspace_user"]) for i in items] == [("bob@corp.example", "seen", True)]


# ---------------------------------------------------------------------------------------------- jobs

def _job_handlers(workspace, active: bool = False):
    api = workspace.api_client
    api.handlers[("GET", "/api/2.2/jobs/get")] = lambda q: {
        "job_id": q["job_id"], "settings": {"name": f"pcc-test-{q['job_id']}",
                                            "schedule": {"quartz_cron_expression": "0 0 */4 * * ?",
                                                         "timezone_id": "UTC", "pause_status": "UNPAUSED"}}}

    def runs(q):
        if q.get("active_only"):
            return {"runs": [{"run_id": 77, "run_page_url": "https://x/run/77"}]} if active else {}
        return {"runs": [{"run_id": 5, "state": {"life_cycle_state": "TERMINATED", "result_state": "SUCCESS"},
                          "start_time": 1765260000000, "run_duration": 61000}]}

    api.handlers[("GET", "/api/2.2/jobs/runs/list")] = runs
    return api


def test_job_status_is_live_and_never_fails(client, workspace):
    _job_handlers(workspace)
    body = client.get("/api/admin/jobs", headers=as_user(VIEWER)).json()
    assert body["source"] == "live"
    items = {i["key"]: i for i in body["data"]["items"]}
    assert set(items) == {"setup", "collect", "audit", "executor"}
    c = items["collect"]
    assert c["job_id"] == "222" and c["schedule"] == "0 0 */4 * * ?" and c["paused"] is False and c["runnable"]
    assert c["last_run"]["result"] == "SUCCESS" and c["last_run"]["duration_s"] == 61.0
    assert not items["setup"]["runnable"] and not items["executor"]["runnable"]
    workspace.api_client.handlers.clear()
    body = client.get("/api/admin/jobs", headers=as_user(VIEWER)).json()                    # API down → still 200
    assert body["source"] == "live" and all(i["error"] for i in body["data"]["items"])


def test_run_now_order_without_store(client, workspace):
    _job_handlers(workspace)
    assert client.post("/api/admin/jobs/nope/run", headers=as_user(DEPLOYER)).status_code == 404
    r = client.post("/api/admin/jobs/setup/run", headers=as_user(VIEWER))
    assert r.status_code == 400 and r.json()["code"] == "not_runnable"                       # 400 before anything
    r = client.post("/api/admin/jobs/collect/run", json={"idempotency_token": "bad token!"}, headers=as_user(VIEWER))
    assert r.status_code == 400 and r.json()["code"] == "invalid_token"
    assert client.post("/api/admin/jobs/collect/run", headers=as_user(VIEWER)).status_code == 503   # store down


@needs_pg
def test_run_now_roles_conflicts_and_audit(client, workspace, local_lakebase, monkeypatch):
    api = _job_handlers(workspace)
    install_roles(monkeypatch, {FIN: {"finops_admin"}})
    assert client.post("/api/admin/jobs/audit/run", headers=as_user(FIN)).status_code == 403        # audit: adm only
    assert client.post("/api/admin/jobs/collect/run", headers=as_user(VIEWER)).status_code == 403
    r = client.post("/api/admin/jobs/collect/run", json={"idempotency_token": "ui-click-0001", "reason": "refresh"},
                    headers=as_user(FIN))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["run_id"] and out["url"] == f"https://example.cloud.databricks.com/jobs/222/runs/{out['run_id']}"
    posted = [c for c in api.calls if c[1] == "/api/2.2/jobs/run-now"]
    assert posted[-1][2] == {"job_id": 222, "idempotency_token": "ui-click-0001"}
    rows = audit_rows(local_lakebase, "job.run")
    assert len(rows) == 1 and rows[0][1] == FIN and rows[0][4]["run_id"] == out["run_id"]
    _job_handlers(workspace, active=True)
    busy = client.post("/api/admin/jobs/collect/run", headers=as_user(DEPLOYER))
    assert busy.status_code == 409 and busy.json()["code"] == "already_running" and busy.json()["run_id"] == 77
    monkeypatch.setenv("PCC_COLLECT_JOB_ID", "none")
    from backend.core import config

    config.reset_settings()
    r = client.post("/api/admin/jobs/collect/run", headers=as_user(DEPLOYER))
    assert r.status_code == 503 and r.json()["code"] == "not_configured"


@needs_pg
def test_run_now_failure_writes_no_audit_row(client, workspace, local_lakebase):
    api = _job_handlers(workspace)

    def fail(_body):
        raise RuntimeError("PERMISSION_DENIED: no CAN_MANAGE_RUN")

    api.handlers[("POST", "/api/2.2/jobs/run-now")] = fail
    r = client.post("/api/admin/jobs/collect/run", headers=as_user(DEPLOYER))
    assert r.status_code == 503 and r.json()["code"] == "job_unavailable"
    assert audit_rows(local_lakebase, "job.run") == []


def test_picker_searches_scim_from_one_character(client, workspace):
    workspace.users = FakeUsers([("ana.ng@other-domain.example", "Ana Ng")])
    items = client.get("/api/admin/users", params={"q": "a"}, headers=as_user(DEPLOYER)).json()["data"]["items"]
    assert [i["email"] for i in items] == ["ana.ng@other-domain.example"]
    assert client.get("/api/admin/users", params={"q": ""}, headers=as_user(DEPLOYER)).status_code == 200
    assert workspace.users.filters == ['userName co "a" or displayName co "a"']             # empty q: no SCIM call
