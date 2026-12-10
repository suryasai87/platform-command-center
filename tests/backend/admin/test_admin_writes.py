"""Every admin write: 400 → 503 → 403 → 409 in that order, the written object on success, and an audit row in the
same transaction (real PostgreSQL: migrations, unique indexes and the audit-chain triggers)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "security"))

from conftest import BOOTSTRAP, DEPLOYER, as_user, needs_pg  # noqa: E402
from security_testkit import audit_rows, install_roles  # noqa: E402

VIEWER = "viewer@corp.example"
SEC = "sec.admin@corp.example"
FIN = "finops@corp.example"

# (method, path, valid body, invalid body, expected 400 code)
WRITES = [
    ("POST", "/api/admin/roles", {"email": "new.person@corp.example", "role": "auditor", "reason": "audit season"},
     {"email": "not-an-email", "role": "auditor", "reason": "x y z"}, "invalid_email"),
    ("DELETE", "/api/admin/roles", {"email": "new.person@corp.example", "role": "auditor", "reason": "done"},
     {"email": "new.person@corp.example", "role": "viewer", "reason": "done"}, "invalid_role"),
    ("PUT", "/api/admin/policy/dormant_days", {"value": 45, "reason": "align with HR policy"},
     {"value": 0, "reason": "align with HR policy"}, "invalid_value"),
    ("PUT", "/api/admin/approval-policy/medium", {"approvals_required": 1, "allow_break_glass": True,
                                                  "allow_self": False, "reason": "keep break-glass"},
     {"approvals_required": 1, "allow_break_glass": False, "allow_self": True, "reason": "x"}, "reason_required"),
    ("POST", "/api/admin/sod-rules", {"name": "Token creator and secret manager", "capability_a": "TOKEN_CREATOR",
                                      "capability_b": "SECRET_MANAGER", "severity": "medium", "reason": "new rule"},
     {"name": "bad", "capability_a": "ROOT", "capability_b": "SECRET_MANAGER", "severity": "medium",
      "reason": "new rule"}, "invalid_capability"),
    ("PUT", "/api/admin/sod-rules/SOD-006", {"enabled": False, "reason": "informational only"},
     {"enabled": False, "reason": ""}, "reason_required"),
    ("POST", "/api/admin/monitored-workspaces", {"workspace_id": "9876543210", "note": "prod EU"},
     {"workspace_id": "abc"}, "invalid_workspace_id"),
    ("POST", "/api/admin/watchlist", {"kind": "group_members", "target_type": "group", "target": "platform-ops",
                                      "label": "ops group"},
     {"kind": "group_members", "target_type": "catalog", "target": "x"}, "invalid_target_type"),
    ("POST", "/api/admin/notification-channels", {"kind": "email", "target": "secops@corp.example"},
     {"kind": "slack_webhook", "target": "https://hooks.slack.com/services/T/B/X"}, "secret_in_target"),
]


def _call(client, method: str, path: str, body: dict, user: str):
    return client.request(method, path, json=body, headers=as_user(user))


@pytest.mark.parametrize("method,path,valid,invalid,code", WRITES, ids=[w[1] + ":" + w[0] for w in WRITES])
def test_400_before_503_before_403(client, monkeypatch, method, path, valid, invalid, code):
    from backend.core import config

    # store down (conftest default) and a viewer: an invalid body is still a 400 …
    r = _call(client, method, path, invalid, VIEWER)
    assert r.status_code == 400 and r.json()["code"] == code, r.text
    # … a valid body is 503 (store down) before 403 (role)
    r = _call(client, method, path, valid, VIEWER)
    assert r.status_code == 503, r.text
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    config.reset_settings()
    r = _call(client, method, path, valid, VIEWER)
    assert r.status_code == 503 and r.json()["code"] == "kiosk"


@needs_pg
@pytest.mark.parametrize("method,path,valid,invalid,code", WRITES, ids=[w[1] + ":" + w[0] for w in WRITES])
def test_403_for_the_wrong_role_with_the_store_up(client, local_lakebase, method, path, valid, invalid, code):
    r = _call(client, method, path, valid, VIEWER)
    assert r.status_code == 403 and r.json()["code"] == "forbidden", r.text
    assert audit_rows(local_lakebase) == []


@needs_pg
def test_roles_grant_revoke_and_guards(client, local_lakebase):
    ok = _call(client, "POST", "/api/admin/roles", {"email": "New.Person@Corp.example", "role": "auditor",
                                                    "reason": "audit season"}, DEPLOYER)
    assert ok.status_code == 200 and ok.json()["email"] == "new.person@corp.example"
    dup = _call(client, "POST", "/api/admin/roles", {"email": "new.person@corp.example", "role": "auditor",
                                                     "reason": "again"}, DEPLOYER)
    assert dup.status_code == 409 and dup.json()["code"] == "already_granted"
    listed = client.get("/api/admin/roles", headers=as_user(DEPLOYER)).json()
    assert listed["source"] == "live"
    rows = {(i["email"], i["role"]): i for i in listed["data"]["items"]}
    assert rows[(DEPLOYER, "platform_admin")]["source"] == "bootstrap" and not rows[(DEPLOYER, "platform_admin")]["removable"]
    assert rows[("new.person@corp.example", "auditor")]["removable"]
    boot = _call(client, "DELETE", "/api/admin/roles", {"email": BOOTSTRAP, "role": "platform_admin", "reason": "not needed"},
                 DEPLOYER)
    assert boot.status_code == 409 and boot.json()["code"] == "bootstrap_admin"
    rv = _call(client, "DELETE", "/api/admin/roles", {"email": "new.person@corp.example", "role": "auditor",
                                                      "reason": "season over"}, DEPLOYER)
    assert rv.status_code == 200 and rv.json()["revoked_by"] == DEPLOYER
    again = _call(client, "DELETE", "/api/admin/roles", {"email": "new.person@corp.example", "role": "auditor",
                                                         "reason": "again"}, DEPLOYER)
    assert again.status_code == 409 and again.json()["code"] == "not_granted"
    assert [r[0] for r in audit_rows(local_lakebase)] == ["role.grant", "role.revoke"]
    assert client.get("/api/admin/roles", headers=as_user(VIEWER)).status_code == 403


@needs_pg
def test_policy_update_version_and_audit(client, local_lakebase):
    cur = {i["key"]: i for i in client.get("/api/admin/policy", headers=as_user(DEPLOYER)).json()["data"]["items"]}
    v = cur["dormant_days"]["version"]
    r = _call(client, "PUT", "/api/admin/policy/dormant_days", {"value": 45, "version": v, "reason": "HR policy"}, DEPLOYER)
    assert r.status_code == 200 and r.json()["value"] == 45 and r.json()["version"] == v + 1
    stale = _call(client, "PUT", "/api/admin/policy/dormant_days", {"value": 60, "version": v, "reason": "again"}, DEPLOYER)
    assert stale.status_code == 409 and stale.json()["code"] == "stale"
    assert _call(client, "PUT", "/api/admin/policy/nope", {"value": 1, "reason": "why not"}, DEPLOYER).status_code == 404
    floor = _call(client, "PUT", "/api/admin/policy/broad_grantees",
                  {"value": {"names": ["users"], "group_member_threshold": 500}, "reason": "shrink"}, DEPLOYER)
    assert floor.status_code == 400 and floor.json()["code"] == "policy_floor"
    rows = audit_rows(local_lakebase, "policy.update")
    assert len(rows) == 1 and rows[0][4]["from"] == 30 and rows[0][4]["to"] == 45
    from backend.security.common import dormant_threshold

    assert dormant_threshold() == 45                                              # reads pick it up


@needs_pg
def test_approval_policy_floors(client, local_lakebase):
    r = _call(client, "PUT", "/api/admin/approval-policy/critical", {"approvals_required": 1, "allow_break_glass": False,
                                                                     "allow_self": True, "reason": "speed"}, DEPLOYER)
    assert r.status_code == 400 and r.json()["code"] == "policy_floor"
    r = _call(client, "PUT", "/api/admin/approval-policy/critical", {"approvals_required": 1, "allow_break_glass": True,
                                                                     "allow_self": False, "reason": "speed"}, DEPLOYER)
    assert r.status_code == 400 and r.json()["code"] == "policy_floor"
    r = _call(client, "PUT", "/api/admin/approval-policy/high", {"approvals_required": 2, "allow_break_glass": False,
                                                                 "allow_self": False, "reason": "four eyes"}, DEPLOYER)
    assert r.status_code == 200 and r.json()["approvals_required"] == 2
    assert client.get("/api/admin/approval-policy", headers=as_user(VIEWER)).status_code == 200   # any signed-in user
    assert audit_rows(local_lakebase, "approval_policy.update")[0][3] == "high"


@needs_pg
def test_sod_rules_create_update_duplicates(client, local_lakebase):
    dup = _call(client, "POST", "/api/admin/sod-rules", {"name": "reverse pair", "capability_a": "METASTORE_ADMIN",
                                                         "capability_b": "WORKSPACE_ADMIN", "severity": "high",
                                                         "reason": "dup"}, DEPLOYER)
    assert dup.status_code == 409 and dup.json()["code"] == "duplicate_pair" and dup.json()["rule_id"] == "SOD-001"
    new = _call(client, "POST", "/api/admin/sod-rules", {"name": "Token creator and secret manager",
                                                         "capability_a": "TOKEN_CREATOR", "capability_b": "SECRET_MANAGER",
                                                         "severity": "medium", "reason": "new"}, DEPLOYER)
    assert new.status_code == 200 and new.json()["rule_id"] == "SOD-007"
    off = _call(client, "PUT", "/api/admin/sod-rules/SOD-007", {"enabled": False, "version": 1, "reason": "noisy"},
                DEPLOYER)
    assert off.status_code == 200 and off.json()["enabled"] is False and off.json()["version"] == 2
    stale = _call(client, "PUT", "/api/admin/sod-rules/SOD-007", {"severity": "low", "version": 1, "reason": "x y"},
                  DEPLOYER)
    assert stale.status_code == 409 and stale.json()["code"] == "stale"
    assert _call(client, "PUT", "/api/admin/sod-rules/SOD-999", {"enabled": True, "reason": "x y"}, DEPLOYER).status_code == 404
    assert [r[0] for r in audit_rows(local_lakebase)] == ["sod_rule.create", "sod_rule.update"]
    listed = client.get("/api/admin/sod-rules", headers=as_user(VIEWER)).json()["data"]
    assert len(listed["items"]) == 7 and "TOKEN_CREATOR" in listed["capabilities"]
    # the SoD engine evaluates only enabled rules
    from backend.security import sod

    assert "SOD-007" not in {r["rule_id"] for r in sod.load_rules()[0]}


@needs_pg
def test_monitored_workspaces(client, local_lakebase):
    add = _call(client, "POST", "/api/admin/monitored-workspaces", {"workspace_id": "9876543210", "note": "EU"}, DEPLOYER)
    assert add.status_code == 200 and add.json()["enabled"] is True
    assert _call(client, "POST", "/api/admin/monitored-workspaces", {"workspace_id": "9876543210"},
                 DEPLOYER).json()["code"] == "already_monitored"
    no_reason = client.request("DELETE", "/api/admin/monitored-workspaces/9876543210", json={}, headers=as_user(DEPLOYER))
    assert no_reason.status_code == 400 and no_reason.json()["code"] == "reason_required"
    own = client.request("DELETE", "/api/admin/monitored-workspaces/1234567890123456", json={"reason": "stop"},
                         headers=as_user(DEPLOYER))
    assert own.status_code == 409 and own.json()["code"] == "collector_workspace"
    rm = client.request("DELETE", "/api/admin/monitored-workspaces/9876543210", json={"reason": "decommissioned"},
                        headers=as_user(DEPLOYER))
    assert rm.status_code == 200 and rm.json()["enabled"] is False
    items = client.get("/api/admin/monitored-workspaces", headers=as_user(VIEWER)).json()["data"]["items"]
    assert {i["workspace_id"]: i["enabled"] for i in items}["9876543210"] is False
    assert [r[0] for r in audit_rows(local_lakebase)] == ["monitored_workspace.add", "monitored_workspace.remove"]
    avail = client.get("/api/admin/workspaces/available", headers=as_user(DEPLOYER)).json()["data"]
    assert {i["workspace_id"] for i in avail["items"]} == {"1234567890123456", "9876543210"}


@needs_pg
def test_watchlist_roles_duplicates_and_protection(client, local_lakebase, monkeypatch):
    install_roles(monkeypatch, {SEC: {"security_admin"}})
    body = {"kind": "group_members", "target_type": "group", "target": "platform-ops", "label": "ops"}
    assert _call(client, "POST", "/api/admin/watchlist", body, VIEWER).status_code == 403
    ok = _call(client, "POST", "/api/admin/watchlist", body, SEC)
    assert ok.status_code == 200 and ok.json()["added_by"] == SEC
    assert _call(client, "POST", "/api/admin/watchlist", body, SEC).json()["code"] == "duplicate"
    items = client.get("/api/admin/watchlist", headers=as_user(VIEWER)).json()["data"]["items"]
    admins = next(i for i in items if i["kind"] == "admins_group")
    assert admins["protected"]
    prot = client.request("DELETE", f"/api/admin/watchlist/{admins['watch_id']}", json={"reason": "noise"},
                          headers=as_user(SEC))
    assert prot.status_code == 409 and prot.json()["code"] == "protected_watch"
    rm = client.request("DELETE", f"/api/admin/watchlist/{ok.json()['watch_id']}", json={"reason": "done"},
                        headers=as_user(SEC))
    assert rm.status_code == 200 and rm.json()["enabled"] is False
    again = _call(client, "POST", "/api/admin/watchlist", body, SEC)               # re-enable, same id
    assert again.status_code == 200 and again.json()["watch_id"] == ok.json()["watch_id"]
    assert [r[0] for r in audit_rows(local_lakebase)] == ["watch_item.add", "watch_item.remove", "watch_item.add"]


@needs_pg
def test_notification_channels(client, local_lakebase):
    slack = _call(client, "POST", "/api/admin/notification-channels", {"kind": "slack_webhook", "target": "#secops"},
                  DEPLOYER)
    assert slack.status_code == 400 and slack.json()["code"] == "secret_ref_required"
    mail = _call(client, "POST", "/api/admin/notification-channels", {"kind": "email", "target": "SecOps@corp.example"},
                 DEPLOYER)
    assert mail.status_code == 200 and mail.json()["enabled"] is False and mail.json()["target"] == "secops@corp.example"
    cid = mail.json()["channel_id"]
    on = client.put(f"/api/admin/notification-channels/{cid}", json={"enabled": True}, headers=as_user(DEPLOYER))
    assert on.status_code == 200 and on.json()["enabled"] is True
    off = client.put(f"/api/admin/notification-channels/{cid}", json={"enabled": False}, headers=as_user(DEPLOYER))
    assert off.status_code == 400 and off.json()["code"] == "reason_required"                # disabling needs a reason
    ia = client.put("/api/admin/notification-channels/in_app", json={"enabled": False, "reason": "quiet"},
                    headers=as_user(DEPLOYER))
    assert ia.status_code == 409 and ia.json()["code"] == "in_app_always_on"
    listed = client.get("/api/admin/notification-channels", headers=as_user(DEPLOYER)).json()["data"]["items"]
    assert {i["kind"] for i in listed} == {"in_app", "email"}
    assert [r[0] for r in audit_rows(local_lakebase)] == ["notification_channel.add", "notification_channel.update"]
