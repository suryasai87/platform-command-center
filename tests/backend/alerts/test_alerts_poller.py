"""Alerts poller against real Postgres + the fake workspace: fast-lane diff → alert, audit enrichment + dedupe, bursts,
provisioning + cost candidates, leader election, simulate (refused in dry-run), alert → remediate → remediated."""
from __future__ import annotations

import datetime as dt
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediation"))
import workflow_testkit as kit  # noqa: E402
from conftest import needs_pg  # noqa: E402

pytestmark = [needs_pg]
H = kit.h


_POLLERS: list = []


@pytest.fixture
def wf(monkeypatch, local_lakebase):
    fake = kit.setup(monkeypatch, local_lakebase)
    kit.grant(local_lakebase, kit.SEC, "security_admin")
    kit.grant(local_lakebase, kit.APPROVER, "approver")
    kit.grant(local_lakebase, kit.FIN, "finops_admin")
    yield local_lakebase, fake
    from backend.alerts.poller import POLLER

    for p in [*_POLLERS, POLLER]:          # a failed test must never keep the advisory lock for the next one
        p._release()  # noqa: SLF001
    _POLLERS.clear()


def _poller():
    from backend.alerts.poller import Poller

    p = Poller()
    _POLLERS.append(p)
    return p


def _alerts(handle, where: str = "true") -> list[tuple]:
    return kit.app_rows(handle, "SELECT dedupe_key, severity, source, rule_id, identity, resource, privilege, granting_actor, "
                                "status, is_sandbox, evidence, alert_id, category FROM {app}.alert WHERE " + where +
                        " ORDER BY detected_at")


def test_fast_lane_baseline_then_sensitive_grant_raises_one_critical_alert(client, wf):
    handle, fake = wf
    p = _poller()
    assert p.elect()
    first = p.run_cycle()
    assert first["steps"]["fast_lane"]["ok"] and first["steps"]["fast_lane"]["baselines"] >= 8
    assert first["alerts_created"] == 0, "the first poll is a baseline"
    items = {r[0] for r in kit.app_rows(handle, "SELECT kind || ':' || target FROM {app}.watch_item")}
    assert f"ws_acl:{kit.WAREHOUSE}" in items and f"group_members:{kit.GROUP[0]}" in items and f"ws_acl:{kit.JOB}" in items
    fake.uc[kit.PII][kit.CONTRACTOR[0]].add("MANAGE")            # the escalation
    second = p.run_cycle()
    rows = _alerts(handle)
    assert len(rows) == 1, rows
    key, sev, source, rule, ident, res, priv, actor, status, sandbox, ev, aid, _c = rows[0]
    assert (sev, source, rule, ident, res, priv, actor, status, sandbox) == (
        "critical", "fast_lane", "ALR-SEC-009", kit.CONTRACTOR[0], kit.PII, "MANAGE", "pending audit correlation", "open", True)
    assert ev["data_sensitivity"]["basis"].startswith("column names (heuristic")
    assert "ssn_last4" in ev["data_sensitivity"]["columns"] and ev["api"].startswith("GET /api/2.1/unity-catalog/permissions")
    assert second["alerts_created"] == 1 and second["steps"]["notifications"]["in_app"] == 1
    assert kit.app_rows(handle, "SELECT count(*) FROM {app}.notification WHERE alert_id = %s", (aid,))[0][0] == 1
    assert p.run_cycle()["alerts_created"] == 0, "no change → no new alert"
    # revoke, then re-grant: the SAME end state again is a NEW occurrence → a new alert (never deduped away)
    fake.uc[kit.PII][kit.CONTRACTOR[0]].discard("MANAGE")
    assert p.run_cycle()["alerts_created"] == 0, "a removal raises nothing"
    fake.uc[kit.PII][kit.CONTRACTOR[0]].add("MANAGE")
    assert p.run_cycle()["alerts_created"] == 1, "re-escalation to an identical state is alerted again"
    assert len(_alerts(handle)) == 2
    st = kit.app_rows(handle, "SELECT runs, leader, last_ok_at IS NOT NULL, state -> 'last_cycle' -> 'steps' ? 'fast_lane' "
                              "FROM {app}.poller_status WHERE name = 'alerts'")[0]
    assert st[0] == 5 and st[1] == p.ident and st[2] and st[3]
    summary = client.get("/api/alerts/summary", headers=H(kit.VIEWER)).json()["data"]
    assert summary["critical"] == 2 and summary["open"] == 2 and summary["poller"]["status"] == "ok"
    lst = client.get("/api/alerts?severity=critical", headers=H(kit.VIEWER)).json()["data"]
    assert lst["total"] == 2 and "evidence" not in lst["items"][0] and lst["items"][0]["principal_key"] == f"SP:{kit.CONTRACTOR[0]}"
    detail = client.get(f"/api/alerts/{aid}", headers=H(kit.VIEWER)).json()["data"]
    assert detail["alert"]["evidence"]["diff"]["change"] == "added"
    sugg = detail["suggested_actions"][0]
    assert sugg["action_type"] == "uc_revoke" and sugg["mode"] == "live" and sugg["params"]["privileges"] == ["MANAGE"]
    assert [e["kind"] for e in detail["events"]] == ["created"]
    p._release()  # noqa: SLF001


def test_audit_event_enriches_the_fast_lane_alert_and_is_not_duplicated(wf):
    handle, fake = wf
    p = _poller()
    p.elect()
    p.run_cycle()
    fake.uc[kit.PII][kit.CONTRACTOR[0]].add("MANAGE")
    p.run_cycle()
    later = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=5)
    kit.load_serving(handle, "privilege_events", [kit.privilege_event(
        "evt-1", target=kit.CONTRACTOR[0], securable=kit.PII, privileges=["MANAGE"], actor="mallory@example.com",
        collected_at=later)])
    out = p.run_cycle()
    assert out["steps"]["privilege_events"]["enriched"] == 1 and out["alerts_created"] == 0
    rows = _alerts(handle)
    assert len(rows) == 1 and rows[0][7] == "mallory@example.com" and rows[0][10]["audit_event"]["event_id"] == "evt-1"
    kinds = [r[0] for r in kit.app_rows(handle, "SELECT kind FROM {app}.alert_event WHERE alert_id = %s ORDER BY event_id", (rows[0][11],))]
    assert kinds == ["created", "enriched"]
    assert p.run_cycle()["steps"]["privilege_events"]["events"] == 0, "the cursor moved past the event"
    p._release()  # noqa: SLF001


def test_privilege_events_rules_dedupe_bursts_and_failed_calls(wf):
    handle, fake = wf
    now = dt.datetime.now(dt.timezone.utc)
    events = [
        kit.privilege_event("e-admin", target="eve@example.com", securable="admins", privileges=[], change_kind="ADMIN_ADD",
                            sensitive=True, securable_type="GROUP", sandbox=False),
        kit.privilege_event("e-broad", target="account users", securable="prod_catalog", privileges=["ALL_PRIVILEGES"],
                            securable_type="CATALOG", sandbox=False),
        kit.privilege_event("e-plain", target="bob@example.com", securable="prod_catalog.x.y", privileges=["SELECT"],
                            sensitive=False, sandbox=False),
        kit.privilege_event("e-failed", target="bob@example.com", securable="prod_catalog.x.z", privileges=["MANAGE"],
                            sandbox=False, status_code=403),
        *[kit.privilege_event(f"e-burst-{i}", target="sp-cleanroom", securable=f"cleanroom_out.s.t{i}", privileges=["MANAGE"],
                              actor="sp-cleanroom", sandbox=False) for i in range(5)],
    ]
    kit.load_serving(handle, "privilege_events", events)
    p = _poller()
    p.elect()
    out = p.run_cycle()
    st = out["steps"]["privilege_events"]
    assert st["events"] == 9 and st["ok"]
    rows = {r[0]: r for r in _alerts(handle, "source = 'audit'")}
    assert rows["pe:e-admin"][1] == "critical" and rows["pe:e-admin"][3] == "ALR-SEC-001"
    assert rows["pe:e-broad"][1] == "critical" and rows["pe:e-broad"][3] == "ALR-SEC-002"
    assert not any("e-plain" in k or "e-failed" in k for k in rows), "non-sensitive or failed calls raise nothing"
    burst = [r for k, r in rows.items() if k.startswith("pe-burst:")]
    assert len(burst) == 1 and burst[0][10]["event_count"] == 5 and len(burst[0][10]["event_ids"]) == 5
    assert len(rows) == 3
    # a reload re-delivering the same events with a newer collected_at never duplicates them
    kit.load_serving(handle, "privilege_events", [{**e, "collected_at": now + dt.timedelta(minutes=1)} for e in events[:2]])
    again = p.run_cycle()
    assert again["steps"]["privilege_events"]["events"] == 2 and again["alerts_created"] == 0
    p._release()  # noqa: SLF001


def test_provisioning_and_cost_candidates(wf, monkeypatch):
    handle, fake = wf
    now = dt.datetime.now(dt.timezone.utc)
    kit.load_serving(handle, "provisioning_events", [
        {"event_id": "pv-1", "event_time": now, "workspace_id": "1", "actor": "dev@example.com", "action_name": "clusters.create",
         "resource_type": "CLUSTER", "resource_id": "0101-gpu", "resource_name": "gpu-big", "size_label": "p4d.24xlarge × 16",
         "is_gpu": True, "est_hourly_cost": 512.4, "is_unusual": True, "is_sandbox": False, "collected_at": now},
        {"event_id": "pv-2", "event_time": now, "workspace_id": "1", "actor": "dev@example.com", "action_name": "clusters.start",
         "resource_type": "CLUSTER", "resource_id": "0101-small", "resource_name": "small", "size_label": "m5.large × 1",
         "is_gpu": False, "est_hourly_cost": 0.4, "is_unusual": False, "is_sandbox": False, "collected_at": now}])
    mod = types.ModuleType("backend.cost.alerts")
    mod.cost_alert_candidates = lambda: [{"dedupe_key": "cost:anomaly:a1", "category": "cost", "rule_id": "COST-ANOM-001",
                                         "severity": "high", "title": "Spend anomaly", "resource_type": "workspace",
                                         "resource": "1", "event_time": now.isoformat(), "source": "cost_rule",
                                         "risk_class": "cost", "impact": "+$900 vs expected", "evidence": {"z": 7}}]
    monkeypatch.setitem(sys.modules, "backend.cost.alerts", mod)
    p = _poller()
    p.elect()
    out = p.run_cycle()
    assert out["steps"]["provisioning_events"]["alerts"] == 1 and out["steps"]["cost_candidates"]["alerts"] == 1
    rows = {r[0]: r for r in _alerts(handle, "category = 'cost'")}
    assert rows["prov:pv-1"][1] == "high" and "estimate" in rows["prov:pv-1"][10]["basis"]
    assert rows["cost:anomaly:a1"][2] == "cost_rule"
    assert p.run_cycle()["alerts_created"] == 0
    p._release()  # noqa: SLF001


def test_watch_item_errors_are_recorded_and_never_stop_the_cycle(wf):
    from databricks.sdk.errors import PermissionDenied

    handle, fake = wf
    fake.fail_paths[f"/api/2.1/unity-catalog/permissions/catalog/{kit.CAT}"] = PermissionDenied("no MANAGE on catalog")
    p = _poller()
    p.elect()
    out = p.run_cycle()
    assert out["steps"]["fast_lane"]["ok"] and out["steps"]["fast_lane"]["errors"] == 1
    err = kit.app_rows(handle, "SELECT s.error FROM {app}.fast_lane_state s JOIN {app}.watch_item w USING (watch_id) "
                               "WHERE w.kind = 'uc_permissions' AND w.target = %s", (kit.CAT,))
    assert "PermissionDenied" in err[0][0]
    assert out["steps"]["fast_lane"]["items"] - out["steps"]["fast_lane"]["errors"] >= 8
    p._release()  # noqa: SLF001


def test_leader_election_is_exclusive(wf):
    a, b = _poller(), _poller()
    assert a.elect() and a.leader
    assert not b.elect() and not b.leader
    assert a.elect(), "the leader keeps its session"
    a._release()  # noqa: SLF001
    assert b.elect() and b.leader
    b._release()  # noqa: SLF001


def test_simulate_refused_in_dry_run_and_runs_in_sandbox(client, wf, monkeypatch):
    handle, fake = wf
    from backend.core import config

    r = client.post("/api/alerts/simulate", headers=H(kit.VIEWER), json={"scenario": "uc_manage_grant"})
    assert r.status_code == 403
    assert client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "nope"}).status_code == 400
    monkeypatch.setenv("PCC_EXECUTION_MODE", "dry_run")
    config.reset_settings()
    monkeypatch.setattr(config, "workspace_client", lambda: kit.FakeWorkspaceClient(fake))
    r = client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "uc_manage_grant"})
    assert r.status_code == 409 and r.json()["code"] == "dry_run_mode" and fake.mutations == []
    monkeypatch.setenv("PCC_EXECUTION_MODE", "sandbox_live")
    config.reset_settings()
    monkeypatch.setattr(config, "workspace_client", lambda: kit.FakeWorkspaceClient(fake))
    r = client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "uc_manage_grant"})
    assert r.status_code == 200, r.text
    assert r.json()["change"]["privilege"] == "MANAGE" and "MANAGE" in fake.uc[kit.PII][kit.CONTRACTOR[0]]
    fake.deny_manage_grant = True
    fake.uc[kit.PII][kit.CONTRACTOR[0]].discard("MANAGE")
    r = client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "uc_manage_grant"}).json()
    assert r["change"]["privilege"] == "ALL_PRIVILEGES" and "MANAGE could not be granted" in r["note"]
    r = client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "warehouse_acl_manage"}).json()
    assert r["change"]["permission_level"] == "CAN_MANAGE"
    assert any(e.get("service_principal_name") == kit.REPORTING[0] and e["level"] == "CAN_MANAGE"
               for e in fake.acls[f"sql/warehouses/{kit.WAREHOUSE}"])
    assert len(kit.audit_rows(handle, "alert.simulate")) == 3


def test_simulate_entitlement_goes_through_the_executor_job(client, wf, monkeypatch):
    import importlib.util

    import psycopg

    handle, fake = wf
    spec = importlib.util.spec_from_file_location("pcc_executor_sim", Path(__file__).resolve().parents[3] / "src/executor/executor.py")
    ex = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ex)
    monkeypatch.setattr(ex, "_connect", lambda w, project, database="databricks_postgres": psycopg.connect(handle.conninfo, autocommit=True))
    fake.job_runner = lambda params: ex.run({**params, "catalog": kit.CAT, "sandbox_schema": kit.SBX, "project": "p",
                                             "app_name": "a", "secret_scope": "a", "app_schema": handle.app_schema,
                                             "serving_schema": handle.serving_schema}, w=kit.FakeWorkspaceClient(fake), key=kit.KEY)
    p = _poller()
    p.elect()
    p.run_cycle()                                              # baseline of every SP's entitlements
    r = client.post("/api/alerts/simulate", headers=H(kit.SEC), json={"scenario": "sp_entitlement_cluster_create"})
    assert r.status_code == 200, r.text
    rid = r.json()["change"]["request_id"]
    from backend.remediation import service

    assert service.finalize_job(rid, wait=False)["ok"]
    target = r.json()["change"]["principal"]
    scim = next(s for s in fake.sps.values() if s["applicationId"] == target)
    assert "allow-cluster-create" in scim["entitlements"]
    appr = kit.app_rows(handle, "SELECT approver FROM {app}.approval WHERE request_id = %s", (rid,))
    assert appr == [("system:simulate",)]
    assert any(r[4].get("SIMULATION") for r in kit.audit_rows(handle, "request.approve"))
    # the post-execution verification poll of the SP entitlements already saw the new entitlement → the alert exists
    rows = _alerts(handle, "source = 'fast_lane'")
    assert len(rows) == 1 and rows[0][1] == "high" and rows[0][3] == "ALR-SEC-010" and rows[0][6] == "allow-cluster-create"
    assert kit.app_rows(handle, "SELECT count(*) FROM {app}.notification WHERE alert_id = %s", (rows[0][11],))[0][0] == 1
    assert p.run_cycle()["alerts_created"] == 0
    p._release()  # noqa: SLF001


def test_alert_remediate_execute_verify_remediated(client, wf):
    handle, fake = wf
    from backend.alerts.poller import POLLER

    POLLER.elect()
    POLLER.run_cycle()
    fake.uc[kit.PII][kit.CONTRACTOR[0]].add("MANAGE")
    POLLER.run_cycle()
    aid = _alerts(handle)[0][11]
    detail = client.get(f"/api/alerts/{aid}", headers=H(kit.SEC)).json()["data"]
    action = detail["suggested_actions"][0]
    bad = client.post(f"/api/alerts/{aid}/remediate", headers=H(kit.VIEWER),
                      json={"action_type": action["action_type"], "params": action["params"], "reason": "revoke it"})
    assert bad.status_code == 403
    r = client.post(f"/api/alerts/{aid}/remediate", headers=H(kit.SEC),
                    json={"action_type": action["action_type"], "params": action["params"], "reason": "revoke the escalation"})
    assert r.status_code == 200, r.text
    rid = r.json()["request_id"]
    assert r.json()["origin_type"] == "alert" and r.json()["origin_id"] == aid
    a = client.get(f"/api/alerts/{aid}", headers=H(kit.SEC)).json()["data"]
    assert a["alert"]["status"] == "remediating" and a["alert"]["request_id"] == rid and a["request"]["status"] == "pending_approval"
    dup = client.post(f"/api/alerts/{aid}/remediate", headers=H(kit.SEC),
                      json={"action_type": "submit_for_review", "params": {"subject": aid}, "reason": "again"})
    assert dup.status_code == 409 and dup.json()["request_id"] == rid
    st = client.post(f"/api/alerts/{aid}/status", headers=H(kit.SEC), json={"status": "dismissed", "note": "meh"})
    assert st.status_code == 409 and st.json()["code"] == "remediating"
    client.post(f"/api/remediation/requests/{rid}/approve", headers=H(kit.SEC),
                json={"reason": "break-glass: contractor escalation on PII", "break_glass": True})
    tok = client.post(f"/api/remediation/requests/{rid}/execute/preview", headers=H(kit.SEC)).json()["token"]
    ex = client.post(f"/api/remediation/requests/{rid}/execute", headers=H(kit.SEC), json={"token": tok})
    assert ex.json()["status"] == "executed"
    a = client.get(f"/api/alerts/{aid}", headers=H(kit.SEC)).json()["data"]
    assert a["alert"]["status"] == "remediated"
    rem = a["alert"]["evidence"]["remediation"]
    assert rem["verified"] is True and rem["request_id"] == rid and kit.CONTRACTOR[0] in rem["state_after"]["grants"]
    assert "MANAGE" not in rem["state_after"]["grants"][kit.CONTRACTOR[0]]
    assert [e["kind"] for e in a["events"]] == ["created", "linked_request", "status"]
    assert POLLER.run_cycle()["alerts_created"] == 0, "the verification poll updated the fast-lane state"
    POLLER._release()  # noqa: SLF001


def test_alert_status_comment_assign_rules(client, wf):
    handle, fake = wf
    p = _poller()
    p.elect()
    p.run_cycle()
    fake.uc[kit.LEDGER_TABLE][kit.ETL[0]].add("ALL_PRIVILEGES")
    p.run_cycle()
    aid = _alerts(handle)[0][11]
    assert _alerts(handle)[0][1] == "high"
    assert client.post(f"/api/alerts/{aid}/status", headers=H(kit.SEC), json={"status": "remediated"}).status_code == 400
    assert client.post(f"/api/alerts/{aid}/status", headers=H(kit.SEC), json={"status": "dismissed"}).json()["code"] == "note_required"
    assert client.post(f"/api/alerts/{aid}/status", headers=H(kit.FIN), json={"status": "acknowledged"}).status_code == 403
    ok = client.post(f"/api/alerts/{aid}/status", headers=H(kit.SEC), json={"status": "acknowledged", "note": "looking"})
    assert ok.status_code == 200 and ok.json()["status"] == "acknowledged" and ok.json()["version"] == 2
    stale = client.post(f"/api/alerts/{aid}/status", headers=H(kit.SEC), json={"status": "in_review", "version": 1})
    assert stale.status_code == 409 and stale.json()["code"] == "stale"
    assert client.post(f"/api/alerts/{aid}/comment", headers=H(kit.SEC), json={"text": "owner pinged"}).status_code == 200
    assert client.post(f"/api/alerts/{aid}/assign", headers=H(kit.SEC), json={"email": "bad"}).status_code == 400
    assert client.post(f"/api/alerts/{aid}/assign", headers=H(kit.SEC), json={"email": kit.APPROVER}).json()["assignee"] == kit.APPROVER
    kinds = [e["kind"] for e in client.get(f"/api/alerts/{aid}", headers=H(kit.SEC)).json()["data"]["events"]]
    assert kinds == ["created", "status", "comment", "status"]
    assert {r[0] for r in kit.audit_rows(handle)} >= {"alert.status", "alert.comment", "alert.assign"}
    p._release()  # noqa: SLF001


def test_alert_reads_never_5xx_when_the_store_is_down(client, wf):
    handle, _ = wf
    handle.outage(True)
    for path in ("/api/alerts/summary", "/api/alerts", "/api/alerts/poller", "/api/alerts/x1"):
        r = client.get(path, headers=H(kit.VIEWER))
        assert r.status_code == 200 and r.json()["source"] == "synthetic" and r.json()["degraded_reason"], path
    p = _poller()
    assert p.elect() is False and "store unavailable" in (p.last_error or "")
