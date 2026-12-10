"""Rule tuning 2026-12-09: the alert lookback (no alerts from backfilled history), the relevance gates (group adds,
account-level non-UC events), the tuned default rules (migration 202) and the one-time, audited retirement of noise."""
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
NOW = dt.datetime.now(dt.timezone.utc)
OLD = NOW - dt.timedelta(days=7)
_POLLERS: list = []

PRINCIPALS = [
    {"principal_key": "USER:known@example.com", "principal_type": "USER", "name": "known@example.com", "source": "workspace_scim"},
    {"principal_key": f"SP:{kit.REAL_SP[0]}", "principal_type": "SERVICE_PRINCIPAL", "name": kit.REAL_SP[0],
     "application_id": kit.REAL_SP[0], "source": "workspace_scim"},
    {"principal_key": "USER:stranger@example.com", "principal_type": "USER", "name": "stranger@example.com",
     "source": "uc_grantee_only"},
]
PRIVILEGED = [{"priv_key": "p1", "principal_key": "GROUP:data-owners", "principal_type": "GROUP", "principal_name": "data-owners",
               "privilege_kind": "CATALOG_OWNER", "target_type": "CATALOG", "target": "prod"}]
CAPS = [{"principal_key": "GROUP:grant-managers", "principal_type": "GROUP", "principal_name": "grant-managers",
         "capability": "GRANT_MANAGER", "source": "MANAGE on prod"},
        {"principal_key": "GROUP:bill-readers", "principal_type": "GROUP", "principal_name": "bill-readers",
         "capability": "BILLING_READER", "source": "SELECT on system.billing"}]


def ev(event_id, *, kind, target, securable, privileges=(), when=NOW, account_level=False, service=None,
       sensitive=False, stype="GROUP", collected=None):
    e = kit.privilege_event(event_id, target=target, securable=securable, privileges=list(privileges), change_kind=kind,
                            event_time=when, sensitive=sensitive, securable_type=stype, sandbox=False,
                            collected_at=collected or NOW)
    e["service_name"] = service or ("accounts" if stype in ("GROUP", "ACCOUNT", "USER") else "unityCatalog")
    if account_level:
        e["workspace_id"] = "0"
    return e


@pytest.fixture
def wf(monkeypatch, local_lakebase):
    fake = kit.setup(monkeypatch, local_lakebase)
    kit.load_serving(local_lakebase, "principals", PRINCIPALS)
    kit.load_serving(local_lakebase, "privileged_identities", PRIVILEGED)
    kit.load_serving(local_lakebase, "principal_capabilities", CAPS)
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


def _alerts(handle, where="true"):
    return {r[0]: r[1:] for r in kit.app_rows(
        handle, "SELECT dedupe_key, severity, rule_id, status, source, evidence FROM {app}.alert WHERE " + where)}


def test_migration_202_tunes_the_seeded_policy_only(wf):
    handle, _ = wf
    from backend.core import migrations

    pol = dict(kit.app_rows(handle, "SELECT key, value FROM {app}.policy"))
    assert pol["alert_lookback_hours"] == 24 and pol["alert_relevance"]["exempt_change_kinds"] == ["ADMIN_ADD"]
    r = {x["rule_id"]: x for x in pol["alert_rules"]["rules"]}
    assert r["ALR-SEC-006"]["when"] == {"change_kind": ["GROUP_ADD"], "group_relevant": True}
    assert r["ALR-SEC-007"]["severity"] == "low" and r["ALR-SEC-007"]["when"] == {"change_kind": ["ADMIN_REMOVE"]}
    assert r["ALR-SEC-001"]["severity"] == "critical" and "ALR-SEC-009" in r and "ALR-SEC-010" in r
    updated_by = kit.app_rows(handle, "SELECT updated_by FROM {app}.policy WHERE key = 'alert_rules'")[0][0]
    assert updated_by == "system:migration-202"
    # an admin's edit is never overwritten (re-run the statement on an edited policy → no change)
    handle.query(f'UPDATE "{handle.app_schema}".policy SET updated_by = %s, value = %s WHERE key = %s',
                 ("admin@example.com", '{"rules": [{"rule_id": "X", "severity": "low", "when": {"change_kind": ["GRANT"]}}]}',
                  "alert_rules"))
    text = migrations.render((migrations.MIGRATIONS_DIR / "202_alert_tuning.sql").read_text())
    handle.query(f'SET search_path TO "{handle.app_schema}", public; ' + text)
    edited = kit.app_rows(handle, "SELECT value, updated_by FROM {app}.policy WHERE key = 'alert_rules'")[0]
    assert edited[1] == "admin@example.com" and edited[0]["rules"][0]["rule_id"] == "X"


def test_lookback_never_alerts_on_backfilled_history_and_the_cursor_moves_past_it(wf):
    handle, _ = wf
    rows = [ev(f"old-{i}", kind="ADMIN_ADD", target="eve@example.com", securable="admins", privileges=["WORKSPACE_ADMIN"],
               when=OLD, sensitive=True) for i in range(5)]
    rows.append(ev("new-1", kind="ADMIN_ADD", target="eve@example.com", securable="admins", privileges=["WORKSPACE_ADMIN"],
                   sensitive=True))
    kit.load_serving(handle, "privilege_events", rows)
    now = NOW
    kit.load_serving(handle, "provisioning_events", [
        {"event_id": f"pv-{k}", "event_time": t, "workspace_id": "1", "actor": "dev@example.com", "action_name": "clusters.create",
         "resource_type": "CLUSTER", "resource_id": f"c-{k}", "resource_name": "gpu", "size_label": "p4d × 8", "is_gpu": True,
         "est_hourly_cost": 100.0, "is_unusual": True, "is_sandbox": False, "collected_at": now}
        for k, t in (("old", OLD), ("new", now))])
    p = _poller()
    out = p.run_cycle()
    assert out["steps"]["privilege_events"]["events"] == 1 and out["steps"]["privilege_events"]["lookback_h"] == 24
    keys = set(_alerts(handle))
    assert keys == {"pe:new-1", "prov:pv-new"}, keys
    cur = kit.app_rows(handle, "SELECT state -> 'cursors' FROM {app}.poller_status WHERE name = 'alerts'")[0][0]
    assert cur["privilege_events"]["event_id"] == "old-4" or cur["privilege_events"]["event_id"] == "new-1"
    assert p.run_cycle()["steps"]["privilege_events"]["events"] == 0


def test_cost_candidates_respect_the_lookback_day_granular(wf, monkeypatch):
    handle, _ = wf
    yesterday = (NOW - dt.timedelta(days=1)).date().isoformat() + "T00:00:00Z"
    last_week = (NOW - dt.timedelta(days=6)).date().isoformat() + "T00:00:00Z"
    mod = types.ModuleType("backend.cost.alerts")
    mod.cost_alert_candidates = lambda: [
        {"dedupe_key": f"cost:anomaly:{k}", "category": "cost", "rule_id": "COST-ANOM-001", "severity": "high",
         "title": "Spend anomaly", "resource_type": "workspace", "resource": "1", "event_time": t, "source": "cost_rule",
         "risk_class": "cost", "impact": "+$900", "evidence": {}} for k, t in (("y", yesterday), ("w", last_week))]
    monkeypatch.setitem(sys.modules, "backend.cost.alerts", mod)
    out = _poller().run_cycle()["steps"]["cost_candidates"]
    assert out["alerts"] == 1 and out["older_than_lookback"] == 1
    assert set(_alerts(handle)) == {"cost:anomaly:y"}


def test_relevance_gates_and_tuned_rules(wf):
    handle, _ = wf
    kit.load_serving(handle, "privilege_events", [
        ev("g-plain", kind="GROUP_ADD", target="known@example.com", securable="mnp_lab_users"),
        ev("g-owner", kind="GROUP_ADD", target="known@example.com", securable="data-owners"),
        ev("g-mgr", kind="GROUP_ADD", target="known@example.com", securable="Grant-Managers", account_level=True),
        ev("g-bill", kind="GROUP_ADD", target="known@example.com", securable="bill-readers"),
        ev("g-sbx", kind="GROUP_ADD", target=kit.REPORTING[0], securable=kit.GROUP[1], account_level=True),
        ev("g-adm", kind="GROUP_ADD", target="stranger@example.com", securable="admins", account_level=True),
        ev("deact", kind="IDENTITY_DEACTIVATE", target="known@example.com", securable="known@example.com", stype="USER"),
        ev("adm-rm", kind="ADMIN_REMOVE", target="known@example.com", securable="admins", privileges=[]),
        ev("acct-rm-known", kind="ADMIN_REMOVE", target="known@example.com", securable="account", stype="ACCOUNT",
           account_level=True),
        ev("acct-rm-stranger", kind="ADMIN_REMOVE", target="stranger@example.com", securable="account", stype="ACCOUNT",
           account_level=True),
        ev("acct-add-stranger", kind="ADMIN_ADD", target="stranger@example.com", securable="account", stype="ACCOUNT",
           privileges=["ACCOUNT_ADMIN"], sensitive=True, account_level=True),
        ev("tok-stranger", kind="TOKEN_CREATE", target="stranger@example.com", securable="token", stype="USER",
           account_level=True),
        ev("tok-known-sp", kind="TOKEN_CREATE", target=kit.REAL_SP[0], securable="token", stype="USER", account_level=True),
        ev("uc-acct", kind="GRANT", target="stranger@example.com", securable="prod.sales.orders", privileges=["MANAGE"],
           sensitive=True, stype="TABLE", account_level=True, service="unityCatalog"),
    ])
    out = _poller().run_cycle()["steps"]["privilege_events"]
    got = {k.split(":", 1)[1]: (v[0], v[1]) for k, v in _alerts(handle).items()}
    assert got == {
        "g-owner": ("medium", "ALR-SEC-006"), "g-mgr": ("medium", "ALR-SEC-006"), "g-sbx": ("medium", "ALR-SEC-006"),
        "g-adm": ("critical", "ALR-SEC-001"), "adm-rm": ("low", "ALR-SEC-007"), "acct-rm-known": ("low", "ALR-SEC-007"),
        "acct-add-stranger": ("critical", "ALR-SEC-001"), "tok-known-sp": ("low", "ALR-SEC-008"),
        "uc-acct": ("high", "ALR-SEC-003"),
    }, got
    sup = out["suppressed"]
    assert sup["group without privileged access (not watched, not sandbox)"] == 2          # g-plain, g-bill
    assert sup["account-level event for a principal / group unrelated to this workspace"] == 2   # acct-rm-stranger, tok
    assert sup["no alert rule matches"] == 1                                                # deact
    assert "privileged_groups" in out["relevance_basis"] and "workspace_principals" in out["relevance_basis"]


def test_reference_data_missing_means_not_relevant_never_synthetic(wf):
    handle, _ = wf
    handle.query(f'DROP TABLE "{handle.serving_schema}".privileged_identities')
    handle.query(f'DROP TABLE "{handle.serving_schema}".principal_capabilities')
    handle.query(f'DROP TABLE "{handle.serving_schema}".principals')
    from backend.core import reader

    reader.invalidate()
    kit.load_serving(handle, "privilege_events", [
        ev("g-owner", kind="GROUP_ADD", target="known@example.com", securable="data-owners"),
        ev("tok", kind="TOKEN_CREATE", target="known@example.com", securable="t", stype="USER", account_level=True),
        ev("adm", kind="ADMIN_ADD", target="x@example.com", securable="admins", privileges=["WORKSPACE_ADMIN"], sensitive=True,
           account_level=True)])
    out = _poller().run_cycle()["steps"]["privilege_events"]
    assert set(_alerts(handle)) == {"pe:adm"}
    assert out["relevance_basis"]["privileged_groups"].startswith("unavailable")
    assert out["relevance_basis"]["workspace_principals"].startswith("unavailable")


def test_one_time_retirement_is_audited_scoped_and_idempotent(wf):
    from backend.alerts import store
    from backend.core import lakebase

    handle, _ = wf
    kit.load_serving(handle, "privilege_events", [
        ev("hist-grp", kind="GROUP_ADD", target="known@example.com", securable="mnp_lab_users", when=OLD),
        ev("now-grp", kind="GROUP_ADD", target="known@example.com", securable="mnp_lab_users"),
        ev("now-deact", kind="IDENTITY_DEACTIVATE", target="known@example.com", securable="known@example.com", stype="USER"),
        ev("now-owner", kind="GROUP_ADD", target="known@example.com", securable="data-owners"),
    ])
    # the cursor is already past these rows (they were alerted by the old rules before the tuning)
    handle.query(f"""INSERT INTO "{handle.app_schema}".poller_status (name, runs, state) VALUES ('alerts', 0, %s)
                     ON CONFLICT (name) DO UPDATE SET state = EXCLUDED.state""",
                 ('{"cursors": {"privilege_events": {"collected_at": "2999-01-01T00:00:00+00:00", "event_id": ""}, '
                  '"provisioning_events": {"collected_at": "2999-01-01T00:00:00+00:00", "event_id": ""}}}',))

    def seed(key, rule, sev, when, *, source="audit", event_id=None, status="open", sandbox=False):
        with lakebase.transaction() as conn:
            a = store.insert_alert(conn, {"dedupe_key": key, "category": "security", "rule_id": rule, "severity": sev,
                                          "title": key, "identity": "known@example.com", "identity_type": "USER",
                                          "resource": "r", "event_time": when, "source": source,
                                          "evidence": {"event_id": event_id} if event_id else {}, "is_sandbox": sandbox})
            if status != "open":
                conn.execute("UPDATE alert SET status = %s WHERE alert_id = %s", (status, a["alert_id"]))
        return a["alert_id"]

    seed("pe:hist-grp", "ALR-SEC-006", "medium", OLD, event_id="hist-grp")
    seed("pe:now-grp", "ALR-SEC-006", "medium", NOW, event_id="now-grp")
    seed("pe:now-deact", "ALR-SEC-007", "medium", NOW, event_id="now-deact")
    seed("pe:now-owner", "ALR-SEC-006", "medium", NOW, event_id="now-owner")
    seed("pe:aged-out", "ALR-SEC-003", "high", NOW, event_id="not-in-serving-any-more")
    seed("prov:old", "ALR-COST-PROV", "high", OLD, source="provisioning")
    seed("pe:ack-old", "ALR-SEC-006", "medium", OLD, event_id="hist-grp-2", status="acknowledged")
    seed("pe:sbx-old", "ALR-SEC-003", "high", OLD, event_id="x", sandbox=True)
    seed("fl:x", "ALR-SEC-009", "critical", None, source="fast_lane")
    first = _poller()
    out = first.run_cycle()["steps"]["retirement"]
    first._release()  # noqa: SLF001 — a restarted instance takes over
    assert out["ok"] and out["dismissed"] == 4, out
    status = {k: v[2] for k, v in _alerts(handle).items()}
    assert {k for k, v in status.items() if v == "dismissed"} == {"pe:hist-grp", "pe:now-grp", "pe:now-deact", "prov:old"}
    assert status["pe:now-owner"] == "open" and status["pe:aged-out"] == "open" and status["fl:x"] == "open"
    assert status["pe:ack-old"] == "acknowledged" and status["pe:sbx-old"] == "open"
    notes = kit.app_rows(handle, "SELECT a.dedupe_key, e.detail FROM {app}.alert_event e JOIN {app}.alert a USING (alert_id) "
                                 "WHERE e.kind = 'status'")
    assert len(notes) == 4 and all("retired: historical backfill / below alert threshold (rule tuning 2026-12-09)"
                                   == d["note"] for _k, d in notes)
    rows = kit.audit_rows(handle, "alert.retire")
    assert len(rows) == 1 and rows[0][4]["dismissed"] == 4 and rows[0][2] == "rule-tuning-2026-12-09"
    assert rows[0][4]["by_rule"] == {"ALR-SEC-006": 2, "ALR-SEC-007": 1, "ALR-COST-PROV": 1}
    again = _poller().run_cycle()["steps"]["retirement"]
    assert again["skipped"] == "already done" and len(kit.audit_rows(handle, "alert.retire")) == 1
    from backend.core import audit

    assert audit.verify_chain()["ok"]
