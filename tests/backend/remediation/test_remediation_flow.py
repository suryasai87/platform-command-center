"""The governed request lifecycle end to end through the API, against real Postgres (migrations 001 + 200) and the fake
workspace: plan → submit → approve (second approver / break-glass) → preview + token → execute (app_sp, dry_run,
privileged_job through the executor notebook's own code) → replay → rollback; drift → stale; one active request."""
from __future__ import annotations

import sys
import time
from pathlib import Path

import psycopg
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workflow_testkit as kit  # noqa: E402
from conftest import needs_pg  # noqa: E402

pytestmark = [needs_pg]
H = kit.h


@pytest.fixture
def wf(monkeypatch, local_lakebase):
    fake = kit.setup(monkeypatch, local_lakebase)
    kit.grant(local_lakebase, kit.SEC, "security_admin")
    kit.grant(local_lakebase, kit.APPROVER, "approver")
    kit.grant(local_lakebase, kit.AUDITOR, "auditor")
    return local_lakebase, fake


def _revoke_params(table=kit.PII, principal=kit.CONTRACTOR[0], privs=("MANAGE",), stype="TABLE"):
    return {"securable_type": stype, "securable_full_name": table, "principal": principal, "privileges": list(privs)}


def _create(client, action, params, user=kit.SEC, reason="revoke the escalation", origin="manual"):
    return client.post("/api/remediation/requests", headers=H(user),
                       json={"origin_type": origin, "action_type": action, "params": params, "reason": reason})


def _execute(client, rid, user=kit.SEC):
    pre = client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(user))
    assert pre.status_code == 200, pre.text
    tok = pre.json()["token"]
    return pre.json(), client.post(f"/api/remediation/requests/{rid}/execute", headers=H(user), json={"token": tok}), tok


def test_live_uc_revoke_second_approver_token_replay(client, wf):
    handle, fake = wf
    fake.uc[kit.PII][kit.CONTRACTOR[0]].add("MANAGE")
    r = _create(client, "uc_revoke", _revoke_params())
    assert r.status_code == 200, r.text
    req = r.json()
    assert (req["status"], req["mode"], req["risk"], req["executor"]) == ("pending_approval", "live", "medium", "app_sp")
    rid = req["request_id"]
    own = client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.SEC), json={"reason": "mine"})
    assert own.status_code == 403 and own.json()["code"] == "self_approval"
    viewer = client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.VIEWER), json={"reason": "approved"})
    assert viewer.status_code == 403
    early = client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(kit.SEC))
    assert early.status_code == 409 and early.json()["code"] == "invalid_state"
    ok = client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.APPROVER), json={"reason": "verified"})
    assert ok.status_code == 200 and ok.json()["status"] == "approved", ok.text
    pre, ex, tok = _execute(client, rid)
    assert pre["mode"] == "live" and pre["plan"]["calls"][0]["method"] == "PATCH"
    assert ex.status_code == 200, ex.text
    assert ex.json()["status"] == "executed" and ex.json()["result"]["ok"] is True
    assert "MANAGE" not in fake.uc[kit.PII].get(kit.CONTRACTOR[0], set())
    patches = [m for m in fake.mutations if m[0] == "PATCH"]
    assert len(patches) == 1 and patches[0][2]["changes"][0]["remove"] == ["MANAGE"]
    again = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC), json={"token": tok})
    assert again.status_code == 200 and again.json()["replayed"] is True and again.json()["status"] == "executed"
    assert len([m for m in fake.mutations if m[0] == "PATCH"]) == 1, "a replay never re-executes"
    d = client.get(f"/api/remediation/requests/{rid}", headers=H(kit.SEC)).json()["data"]
    assert [e["executor"] for e in d["execution_log"]] == ["app_sp"] and d["execution_log"][0]["status_code"] == 200
    actions = [a["action"] for a in d["audit"]]
    for a in ("request.submit", "request.approve", "request.execute_preview", "request.execute", "request.executed"):
        assert a in actions
    assert d["can"]["rollback"] is True and d["approval_rule"]["satisfied"] is True
    used = handle.query(f'SELECT count(*) FROM "{handle.app_schema}".action_token WHERE request_id = %s AND used_at IS NOT NULL', (rid,))
    assert used[0][0] == 1
    # rollback = a new governed request, low risk for the same user, executes the inverse
    rb = client.post(f"/api/remediation/requests/{rid}/rollback", headers=H(kit.SEC), json={"reason": "demo reset"})
    assert rb.status_code == 200, rb.text
    rbr = rb.json()
    assert (rbr["origin_type"], rbr["action_type"], rbr["risk"], rbr["rollback_of"]) == ("rollback", "uc_grant", "low", rid)
    assert client.post(f"/api/remediation/requests/{rbr['request_id']}/approve", headers=H(kit.SEC),
                       json={"reason": "self-approval allowed for low"}).json()["status"] == "approved"
    _pre, ex2, _ = _execute(client, rbr["request_id"])
    assert ex2.json()["status"] == "executed"
    assert "MANAGE" in fake.uc[kit.PII][kit.CONTRACTOR[0]]
    orig = client.get(f"/api/remediation/requests/{rid}", headers=H(kit.SEC)).json()["data"]["request"]
    assert orig["status"] == "rolled_back" and orig["rolled_back_by"] == rbr["request_id"]


def test_break_glass_is_flagged_and_opens_a_review(client, wf):
    handle, fake = wf
    rid = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).json()["request_id"]
    short = client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.SEC),
                        json={"reason": "urgent", "break_glass": True})
    assert short.status_code == 400 and short.json()["code"] == "break_glass_reason"
    bg = client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.SEC),
                     json={"reason": "contractor escalation on PII table, single admin on call", "break_glass": True})
    assert bg.status_code == 200 and bg.json()["status"] == "approved", bg.text
    rows = kit.audit_rows(handle, "request.approve")
    assert rows[-1][4].get("BREAK_GLASS") is True
    reviews = client.get("/api/remediation/reviews?status=open", headers=H(kit.SEC)).json()["data"]["items"]
    assert any(r["kind"] == "break_glass" and r["request_id"] == rid for r in reviews)
    # high / critical never allow break-glass under the default policy
    rid2 = _create(client, "uc_grant", _revoke_params(privs=("MANAGE",))).json()["request_id"]
    no = client.post(f"/api/remediation/requests/{rid2}/approve", headers=H(kit.SEC),
                     json={"reason": "x" * 40, "break_glass": True})
    assert no.status_code == 403 and no.json()["code"] == "break_glass_not_allowed"


def test_drift_marks_stale_and_blocks_execution(client, wf, monkeypatch):
    handle, fake = wf
    params = {"object_type": "sql_warehouse", "object_id": kit.WAREHOUSE, "principal": kit.CONTRACTOR[0],
              "permission_level": "CAN_MANAGE"}
    rid = _create(client, "ws_acl_remove", params).json()["request_id"]
    client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.APPROVER), json={"reason": "approved"})
    pre = client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(kit.SEC)).json()
    fake.acls[f"sql/warehouses/{kit.WAREHOUSE}"].append({"user_name": "new.person@example.com", "level": "CAN_USE"})
    ex = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC), json={"token": pre["token"]})
    assert ex.status_code == 409 and ex.json()["code"] == "stale", ex.text
    assert ex.json()["current_plan_hash"] != ex.json()["approved_plan_hash"]
    req = client.get(f"/api/remediation/requests/{rid}", headers=H(kit.SEC)).json()["data"]
    assert req["request"]["stale"] is True and req["can"]["execute"] is False and req["can"]["cancel"] is True
    assert not [m for m in fake.mutations if m[0] in ("PUT", "PATCH")], "a stale plan never executes"
    assert client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(kit.SEC)).json()["code"] == "stale"
    # mode drift (sandbox_live → dry_run) is drift too
    rid2 = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).json()["request_id"]
    client.post(f"/api/remediation/requests/{rid2}/approve", headers=H(kit.APPROVER), json={"reason": "approved"})
    from backend.core import config

    monkeypatch.setenv("PCC_EXECUTION_MODE", "dry_run")
    config.reset_settings()
    monkeypatch.setattr(config, "workspace_client", lambda: kit.FakeWorkspaceClient(fake))
    r = client.post(f"/api/remediation/requests/{rid2}/execute/preview", headers=H(kit.SEC))
    assert r.status_code == 409 and r.json()["code"] == "stale"


def test_one_active_request_per_target(client, wf):
    first = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",)))
    dup = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",)))
    assert dup.status_code == 409 and dup.json()["code"] == "active_request_exists"
    assert dup.json()["request_id"] == first.json()["request_id"]
    client.post(f"/api/remediation/requests/{first.json()['request_id']}/cancel", headers=H(kit.SEC), json={"reason": "dup"})
    assert _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).status_code == 200


def test_non_ledger_target_is_a_recorded_dry_run_and_never_calls_a_mutating_api(client, wf):
    handle, fake = wf
    r = _create(client, "uc_revoke", _revoke_params(table=kit.CAT, principal="account users", privs=("ALL_PRIVILEGES",),
                                                     stype="CATALOG"))
    assert r.status_code == 200, r.text
    req = r.json()
    assert req["mode"] == "dry_run" and req["risk"] == "critical" and req["dry_run_label"] == "Dry-run — no change made"
    client.post(f"/api/remediation/requests/{req['request_id']}/approve", headers=H(kit.APPROVER), json={"reason": "approved"})
    pre, ex, _ = _execute(client, req["request_id"])
    assert pre["mode"] == "dry_run" and pre["dry_run_label"]
    body = ex.json()
    assert body["status"] == "executed" and body["mode"] == "dry_run" and body["result"]["message"] == "Dry-run — no change made"
    assert body["result"]["cli"][0].startswith("databricks api patch /api/2.1/unity-catalog/permissions/catalog/test_catalog")
    assert fake.mutations == [], "a dry-run never calls a mutating API"
    assert "ALL_PRIVILEGES" in fake.uc[kit.CAT]["account users"]
    log = client.get(f"/api/remediation/requests/{req['request_id']}", headers=H(kit.SEC)).json()["data"]["execution_log"]
    assert [x["executor"] for x in log] == ["dry_run"] and log[0]["response"]["cli"].startswith("databricks api patch")


def test_token_bindings_through_the_api(client, wf, monkeypatch):
    handle, fake = wf
    rid = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).json()["request_id"]
    client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.APPROVER), json={"reason": "approved"})
    tok = client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(kit.SEC)).json()["token"]
    p, b, s = tok.split(".")
    tampered = f"{p}.{b}.{s[:-2]}{'AA' if s[-2:] != 'AA' else 'BB'}"
    assert client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC),
                       json={"token": tampered}).json()["code"] == "token_signature"
    wrong = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.APPROVER), json={"token": tok})
    assert wrong.status_code == 403 and wrong.json()["code"] == "token_actor"
    other = _create(client, "uc_revoke", _revoke_params(table=kit.LEDGER_TABLE, principal=kit.ETL[0], privs=("MODIFY",)))
    assert client.post(f"/api/remediation/requests/{other.json()['request_id']}/execute", headers=H(kit.SEC),
                       json={"token": tok}).json()["code"] == "token_binding"
    real_time = time.time
    monkeypatch.setattr(time, "time", lambda: real_time() + 700)
    exp = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC), json={"token": tok})
    assert exp.status_code == 409 and exp.json()["code"] == "token_expired"
    monkeypatch.setattr(time, "time", real_time)
    assert fake.mutations == []
    ok = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC), json={"token": tok})
    assert ok.status_code == 200 and ok.json()["status"] == "executed"


def test_privileged_job_runs_the_executor_notebook_code(client, wf, monkeypatch):
    """entitlement_remove on a sandbox SP: the app consumes the token → run-now → the executor notebook's own verify +
    plan + scope_check against the real Postgres rows → SCIM PATCH → the app records the run output."""
    import importlib.util

    handle, fake = wf
    fake.sps[kit.ETL[1]]["entitlements"].append("allow-cluster-create")
    spec = importlib.util.spec_from_file_location("pcc_executor_flow", Path(__file__).resolve().parents[3] / "src/executor/executor.py")
    ex = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ex)
    monkeypatch.setattr(ex, "_connect", lambda w, project, database="databricks_postgres": psycopg.connect(handle.conninfo, autocommit=True))

    def runner(params: dict) -> dict:
        args = {"request_id": params["request_id"], "token": params["token"], "catalog": kit.CAT, "sandbox_schema": kit.SBX,
                "project": "pcc-test", "app_name": "pcc-test", "secret_scope": "pcc-test", "app_schema": handle.app_schema,
                "serving_schema": handle.serving_schema}
        return ex.run(args, w=kit.FakeWorkspaceClient(fake), key=kit.KEY)

    fake.job_runner = runner
    r = _create(client, "entitlement_remove", {"principal_key": f"SP:{kit.ETL[0]}", "entitlement": "allow-cluster-create"})
    assert r.status_code == 200 and r.json()["executor"] == "privileged_job" and r.json()["risk"] == "medium", r.text
    rid = r.json()["request_id"]
    client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.SEC),
                json={"reason": "removing a planted cluster-create entitlement", "break_glass": True})
    _pre, ex_resp, _tok = _execute(client, rid)
    body = ex_resp.json()
    assert body["status"] == "executing" and body["job_run_id"], body
    from backend.remediation import service

    run = service.finalize_job(rid, wait=False)
    assert run["terminal"] and run["ok"], run
    req = client.get(f"/api/remediation/requests/{rid}", headers=H(kit.SEC)).json()["data"]
    assert req["request"]["status"] == "executed"
    out = req["request"]["result"]["executor_output"]
    assert [c["check"] for c in out["checks"]] == ["token", "request", "token_row", "approvals", "scope", "plan_hash"]
    assert "allow-cluster-create" not in fake.sps[kit.ETL[1]]["entitlements"]
    assert [x["executor"] for x in req["execution_log"]] == ["privileged_job", "privileged_job"]
    run_now = [c for c in fake.calls if c[1] == "/api/2.2/jobs/run-now"]
    assert run_now[0][2]["job_parameters"]["request_id"] == rid and run_now[0][2]["job_id"] == 444
    # the job refuses a replayed / forged trigger: same token again → request no longer executing
    again = runner({"request_id": rid, "token": run_now[0][2]["job_parameters"]["token"]})
    assert again["ok"] is False and again["stage"] == "request_state"


def test_reject_cancel_expire_and_review(client, wf):
    handle, fake = wf
    a = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).json()["request_id"]
    assert client.post(f"/api/remediation/requests/{a}/reject", headers=H(kit.SEC), json={"reason": "nope"}).json()["code"] == "self_reject"
    assert client.post(f"/api/remediation/requests/{a}/reject", headers=H(kit.APPROVER), json={"reason": "not needed"}).json()["status"] == "rejected"
    assert client.post(f"/api/remediation/requests/{a}/cancel", headers=H(kit.SEC), json={"reason": "xyz"}).status_code == 409
    b = _create(client, "uc_revoke", _revoke_params(table=kit.LEDGER_TABLE, principal=kit.ETL[0], privs=("MODIFY",))).json()["request_id"]
    assert client.post(f"/api/remediation/requests/{b}/cancel", headers=H(kit.APPROVER), json={"reason": "xyz"}).status_code == 403
    assert client.post(f"/api/remediation/requests/{b}/cancel", headers=H(kit.SEC), json={"reason": "changed my mind"}).json()["status"] == "cancelled"
    c = _create(client, "uc_revoke", _revoke_params(privs=("SELECT",))).json()["request_id"]
    handle.query(f'UPDATE "{handle.app_schema}".remediation_request SET expires_at = now() - interval \'1 hour\' WHERE request_id = %s', (c,))
    assert client.get(f"/api/remediation/requests/{c}", headers=H(kit.SEC)).json()["data"]["request"]["status"] == "expired"
    assert kit.audit_rows(handle, "request.expire")
    rv = _create(client, "submit_for_review", {"subject": "finding-9", "subject_type": "finding"}, reason="please review this")
    assert rv.status_code == 200 and rv.json()["status"] == "in_review", rv.text
    reviews = client.get("/api/remediation/reviews?status=open", headers=H(kit.SEC)).json()["data"]["items"]
    item = next(r for r in reviews if r["request_id"] == rv.json()["request_id"])
    assert item["note"] == "please review this" and item["subject_id"] == "finding-9"
    closed = client.post(f"/api/remediation/reviews/{item['review_id']}/close", headers=H(kit.SEC), json={"outcome": "accepted risk"})
    assert closed.status_code == 200 and closed.json()["status"] == "closed"
    assert client.get(f"/api/remediation/requests/{rv.json()['request_id']}", headers=H(kit.SEC)).json()["data"]["request"]["status"] == "closed"
    lst = client.get("/api/remediation/requests?status=rejected,cancelled", headers=H(kit.SEC)).json()["data"]
    assert lst["total"] == 2 and lst["facets"]["status"]["expired"] == 1


def test_write_error_order_and_preview_roles(client, wf, monkeypatch):
    bad = client.post("/api/remediation/requests", headers=H(kit.VIEWER), json={"action_type": "uc_revoke", "params": {}, "reason": "x"})
    assert bad.status_code == 400, "400 before 403"
    viewer = _create(client, "uc_revoke", _revoke_params(), user=kit.VIEWER)
    assert viewer.status_code == 403
    pv = client.post("/api/remediation/preview", headers=H(kit.VIEWER), json={"action_type": "uc_revoke", "params": _revoke_params()})
    assert pv.status_code == 403
    pv = client.post("/api/remediation/preview", headers=H(kit.SEC), json={"action_type": "uc_revoke", "params": _revoke_params()})
    assert pv.status_code == 200 and pv.json()["plan"]["mode"] == "live"
    cat = client.get("/api/remediation/actions", headers=H(kit.VIEWER)).json()["data"]
    assert {a["action_type"] for a in cat["items"]} >= {"uc_revoke", "entitlement_remove", "submit_for_review"}
    assert next(a for a in cat["items"] if a["action_type"] == "cluster_terminate")["live_capable"] is False
    assert next(a for a in cat["items"] if a["action_type"] == "uc_revoke")["live_capable"] is True
    from backend.core import config

    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    config.reset_settings()
    k = _create(client, "uc_revoke", _revoke_params(), user=kit.VIEWER)
    assert k.status_code == 503 and k.json()["code"] == "kiosk", "503 before 403"


def test_reads_never_5xx_when_the_store_is_down(client, wf):
    handle, _fake = wf
    handle.outage(True)
    for path in ("/api/remediation/requests", "/api/remediation/requests/abc", "/api/remediation/reviews",
                 "/api/remediation/actions"):
        r = client.get(path, headers=H(kit.SEC))
        assert r.status_code == 200, path
        assert r.json()["source"] in ("synthetic", "live") and "data" in r.json()
    w = _create(client, "uc_revoke", _revoke_params())
    assert w.status_code == 503
