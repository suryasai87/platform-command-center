"""Least-privilege app SP: the SCIM Groups API answers PermissionDenied (the SDK's real exception). Group watch items
then fall back to the ServicePrincipals list (trusted only when it really lists members) or become ``audit_only`` —
never a red error — and admin grants still raise CRITICAL alerts from ``pcc_serving.privilege_events``."""
from __future__ import annotations

import datetime as dt
import sys
import time
from pathlib import Path

import pytest
from databricks.sdk.errors import InternalError, PermissionDenied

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
    yield local_lakebase, fake
    for p in _POLLERS:
        p._release()  # noqa: SLF001
    _POLLERS.clear()


def _poller():
    from backend.alerts.poller import Poller

    p = Poller()
    _POLLERS.append(p)
    assert p.elect()
    return p


def _items(handle) -> dict[str, tuple]:
    rows = kit.app_rows(handle, "SELECT w.kind, w.target, s.mode, s.coverage, s.mode_reason, s.error, s.fingerprint, "
                                "s.primary_denied_at, s.primary_denial FROM {app}.watch_item w "
                                "JOIN {app}.fast_lane_state s USING (watch_id)")
    return {f"{r[0]}:{r[1]}": r[2:] for r in rows}


def _groups_calls(fake) -> int:
    return sum(1 for c in fake.calls if c[1].startswith("/api/2.0/preview/scim/v2/Groups"))


def test_denied_groups_api_falls_back_or_goes_audit_only_never_an_error(client, wf):
    handle, fake = wf
    fake.deny_groups = True
    p = _poller()
    out = p.run_cycle()
    fl = out["steps"]["fast_lane"]
    assert fl["ok"] and fl["errors"] == 0, fl
    assert fl["audit_only"] == 1 and fl["partial"] == 1
    items = _items(handle)
    mode, cov, why, err, fp, denied_at, denial = items["admins_group:admins"]
    assert (mode, cov, err, fp) == ("audit_only", "none", None, None)
    assert "PermissionDenied" in why and "unable to parse response" in denial and denied_at is not None
    assert "privilege_events" in why and "≤ 30 min" in why and "≤ 4 h" in why
    mode, cov, why, err, fp, _da, _dn = items[f"group_members:{kit.GROUP[0]}"]
    assert (mode, cov, err) == ("fast_lane", "service_principals", None) and fp is not None
    assert "ServicePrincipals list" in why
    # the SP pages were fetched ONCE for the entitlements item and the group fallbacks together
    sp_pages = [c for c in fake.calls if c[1] == "/api/2.0/preview/scim/v2/ServicePrincipals"]
    assert len(sp_pages) == 1 and fl["api_calls"] < fl["items"] + 3
    # GET /api/alerts/poller shows it honestly per item
    data = client.get("/api/alerts/poller", headers=H(kit.VIEWER)).json()["data"]
    by = {f"{w['kind']}:{w['target']}": w for w in data["watch_items"]}
    assert by["admins_group:admins"]["mode"] == "audit_only" and by["admins_group:admins"]["status"] == "audit_only"
    assert by["admins_group:admins"]["error"] is None and "audit" in by["admins_group:admins"]["reason"]
    assert by[f"group_members:{kit.GROUP[0]}"]["status"] == "partial"
    assert by["sp_entitlements:*"]["status"] == "ok" and by["sp_entitlements:*"]["mode"] == "fast_lane"
    assert data["coverage"]["audit_only"] == 1 and data["coverage"]["fast_lane_partial"] == 1 and data["coverage"]["error"] == 0
    assert data["status"] == "ok", "audit-only coverage is not a poller error"
    # the SP-list route still detects a service principal joining the sandbox group
    fake.groups[kit.GROUP[0]]["members"][kit.REPORTING[1]] = kit.REPORTING[2]
    again = p.run_cycle()
    assert again["alerts_created"] == 1 and again["steps"]["fast_lane"]["errors"] == 0
    a = kit.app_rows(handle, "SELECT rule_id, severity, identity, resource, source FROM {app}.alert")
    assert a == [("ALR-SEC-006", "medium", kit.REPORTING[2], kit.GROUP[1], "fast_lane")]


def test_untrusted_fallback_answers_are_audit_only(wf):
    handle, fake = wf
    fake.deny_groups = True
    fake.redact_sp_groups = True                 # a non-admin view that strips the groups attribute
    p = _poller()
    out = p.run_cycle()["steps"]["fast_lane"]
    assert out["errors"] == 0 and out["audit_only"] == 2
    why = _items(handle)[f"group_members:{kit.GROUP[0]}"][2]
    assert "does not expose the groups attribute" in why
    fake.redact_sp_groups = False
    fake.groups[kit.GROUP[0]]["members"].clear()          # an empty answer cannot be told apart from a filtered one
    fake.groups[kit.GROUP[0]]["members"]["2001"] = "alice@example.com"
    p.run_cycle()
    assert "shows no service-principal member" in _items(handle)[f"group_members:{kit.GROUP[0]}"][2]


def test_only_permission_denied_triggers_the_fallback(wf):
    handle, fake = wf
    fake.groups_error = InternalError("SCIM backend timeout")
    p = _poller()
    out = p.run_cycle()["steps"]["fast_lane"]
    assert out["errors"] == 2 and out["audit_only"] == 0
    items = _items(handle)
    assert "InternalError" in items["admins_group:admins"][3] and items["admins_group:admins"][0] == "fast_lane"
    from backend.alerts.fastlane import is_denied

    assert is_denied(PermissionDenied("unable to parse response"))
    assert not is_denied(InternalError("x")) and not is_denied(ConnectionError("x"))

    class Http403(Exception):
        status_code = 403

    assert is_denied(Http403())


def test_denied_api_is_retried_at_most_every_30_minutes_and_recovers_without_noise(wf, monkeypatch):
    handle, fake = wf
    fake.deny_groups = True
    p = _poller()
    p.run_cycle()
    n = _groups_calls(fake)
    assert n == 2                                    # admins + sandbox group, both denied once
    p.run_cycle()
    assert _groups_calls(fake) == n, "a cached denial does not hammer the Groups API every cycle"
    first_denied = _items(handle)["admins_group:admins"][5]
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 1801)
    p.run_cycle()
    assert _groups_calls(fake) == n + 2, "retried after 30 min"
    assert _items(handle)["admins_group:admins"][5] > first_denied
    fake.deny_groups = False                         # permissions granted later → full fast lane again
    monkeypatch.setattr(time, "time", lambda: real() + 3700)
    out = p.run_cycle()
    items = _items(handle)
    assert items["admins_group:admins"][:2] == ("fast_lane", "full") and items["admins_group:admins"][5] is None
    assert items[f"group_members:{kit.GROUP[0]}"][:2] == ("fast_lane", "full")
    assert out["alerts_created"] == 0, "a route change re-baselines instead of raising spurious diffs"


def test_admin_grants_from_privilege_events_are_critical(wf):
    """With the admins group audit-only, the audit path is THE admin-escalation detector."""
    handle, fake = wf
    fake.deny_groups = True
    events = [
        kit.privilege_event("adm-1", target="eve@example.com", securable="admins", privileges=["WORKSPACE_ADMIN"],
                            change_kind="ADMIN_ADD", securable_type="GROUP", sandbox=False),
        # an older collector / hand-loaded row: a plain GROUP_ADD into admins must still be an admin grant
        kit.privilege_event("adm-2", target="mallory@example.com", securable="Admins", privileges=["MEMBER"],
                            change_kind="GROUP_ADD", securable_type="GROUP", sensitive=False, sandbox=False),
        # addPrincipalsToGroup with two members → one critical alert per identity
        kit.privilege_event("adm-3", target=f"{kit.REAL_SP[0]},trent@example.com", securable="admins",
                            privileges=["WORKSPACE_ADMIN"], change_kind="ADMIN_ADD", securable_type="GROUP", sandbox=False),
        kit.privilege_event("acct-1", target="oscar@example.com", securable="account", privileges=["ACCOUNT_ADMIN"],
                            change_kind="ADMIN_ADD", securable_type="ACCOUNT", sandbox=False),
        # a group merely NAMED like admins is an ordinary group change (no alert since the 2026-12-09 tuning)
        kit.privilege_event("grp-1", target="peggy@example.com", securable="lighthouse-admins", privileges=["MEMBER"],
                            change_kind="GROUP_ADD", securable_type="GROUP", sensitive=False, sandbox=False),
    ]
    kit.load_serving(handle, "privilege_events", events)
    p = _poller()
    out = p.run_cycle()
    assert out["steps"]["privilege_events"]["ok"]
    rows = {r[0]: r[1:] for r in kit.app_rows(
        handle, "SELECT dedupe_key, severity, rule_id, identity, identity_type, permission_source, evidence FROM {app}.alert "
                "WHERE source = 'audit'")}
    crit = {k: v for k, v in rows.items() if v[0] == "critical"}
    assert set(crit) == {"pe:adm-1", "pe:adm-2", f"pe:adm-3:{kit.REAL_SP[0]}", "pe:adm-3:trent@example.com", "pe:acct-1"}
    assert all(v[1] == "ALR-SEC-001" for v in crit.values())
    assert crit["pe:adm-2"][5]["normalised_from"] == "GROUP_ADD"
    assert crit[f"pe:adm-3:{kit.REAL_SP[0]}"][3] == "SERVICE_PRINCIPAL"
    assert crit["pe:adm-3:trent@example.com"][5]["members_in_event"] == [kit.REAL_SP[0], "trent@example.com"]
    assert "pe:grp-1" not in rows, "a group merely NAMED like admins (no privileged access) raises nothing"
    impact = kit.app_rows(handle, "SELECT impact FROM {app}.alert WHERE dedupe_key = 'pe:acct-1'")[0][0]
    assert "ACCOUNT admin" in impact


def test_admin_grant_floor_when_the_policy_lost_its_rule(wf):
    handle, fake = wf
    handle.query(f'''UPDATE "{handle.app_schema}".policy SET value = jsonb_set(value, '{{rules}}',
        (SELECT jsonb_agg(r) FROM jsonb_array_elements(value -> 'rules') r WHERE r ->> 'rule_id' <> 'ALR-SEC-001'))
        WHERE key = 'alert_rules' ''')
    kit.load_serving(handle, "privilege_events", [kit.privilege_event(
        "adm-9", target="eve@example.com", securable="admins", privileges=["WORKSPACE_ADMIN"], change_kind="ADMIN_ADD",
        securable_type="GROUP", sandbox=False, collected_at=dt.datetime.now(dt.timezone.utc))])
    p = _poller()
    p.run_cycle()
    row = kit.app_rows(handle, "SELECT severity, rule_id, evidence FROM {app}.alert WHERE dedupe_key = 'pe:adm-9'")
    assert row and row[0][0] == "critical" and row[0][1] == "ALR-SEC-001" and "built-in" in row[0][2]["rule_floor"]


def test_verification_of_a_group_change_is_honest_when_audit_only(wf):
    handle, fake = wf
    fake.deny_groups = True
    fake.redact_sp_groups = True
    from backend.alerts import verify

    p = _poller()
    p.run_cycle()
    res = verify.verify_target({"request_id": "r-1", "action_type": "group_member_remove",
                                "params": {"group": kit.GROUP[1], "principal_key": f"SP:{kit.ETL[0]}"}})
    assert res["verified"] is None and res["mode"] == "audit_only" and "cannot read" in res["note"]
