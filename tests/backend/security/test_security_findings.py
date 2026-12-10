"""SoD engine, SoD-as-findings, the finding_state overlay and ``POST /findings/{id}/state`` (400 → 503 → 403 → 404 →
409, audited in the same transaction)."""
from __future__ import annotations

import re

import pytest

from conftest import DEPLOYER, ROOT, as_user, needs_pg
from security_testkit import ALICE, CAROL, audit_rows, custom_estate, install_roles, load_serving, use_estate

V = as_user("viewer@corp.example")
SEC = "sec.admin@corp.example"
UC001 = "1e15e14862d178cd7e5da26f74ebda66b235b972"          # planted SEC-UC-001 of the synthetic estate


# ---------------------------------------------------------------------------------------------- SoD engine

def test_sod_violations_need_both_capabilities_and_aggregate_routes():
    from backend.security import sod

    rules = [{"rule_id": "SOD-001", "name": "ws × ms", "capability_a": "WORKSPACE_ADMIN",
              "capability_b": "METASTORE_ADMIN", "severity": "high", "enabled": True},
             {"rule_id": "SOD-009", "name": "disabled", "capability_a": "WORKSPACE_ADMIN",
              "capability_b": "PROD_DATA_WRITER", "severity": "low", "enabled": False}]
    caps = custom_estate()["principal_capabilities"]
    v = sod.violations(rules, caps)
    assert [(x["rule_id"], x["principal_key"]) for x in v] == [("SOD-001", CAROL)]       # alice lacks METASTORE_ADMIN
    assert v[0]["source_a"] == "carol → group admins; carol → group team-a → admins"     # both routes, sorted
    assert v[0]["finding_id"] == sod.sha1("SEC-SOD-001", CAROL, None, None, None)
    enabled = [dict(rules[1], enabled=True)]
    assert [x["principal_key"] for x in sod.violations(enabled, caps)] == [ALICE]


def test_sod_finding_ids_and_rule_ids():
    from backend.security import sod

    assert sod.finding_rule_id("SOD-004") == "SEC-SOD-004" and sod.finding_rule_id("CUSTOM") == "SEC-SOD-CUSTOM"
    f = sod.as_finding(sod.violations(sod.DEFAULT_RULES, custom_estate()["principal_capabilities"])[0])
    assert f["category"] == "SOD_VIOLATION" and f["rule_id"].startswith("SEC-SOD-")
    assert [s["kind"] for s in f["permission_path"]] == ["principal", "grant", "grant"]
    assert f["remediation_action"] == "submit_for_review"


def test_default_rules_mirror_the_migration_seed():
    from backend.security import sod

    sql = (ROOT / "app/backend/core/migrations/001_core.sql").read_text()
    seed = re.findall(r"\('(SOD-\d+)', '([^']+)', '(\w+)', '(\w+)', '(\w+)'", sql)
    assert seed and [(r["rule_id"], r["name"], r["capability_a"], r["capability_b"], r["severity"])
                     for r in sod.DEFAULT_RULES] == seed


def test_sod_findings_appear_in_the_findings_list(client, monkeypatch):
    from backend.core import reader

    use_estate(monkeypatch, custom_estate())
    reader.force_tier("synthetic")
    body = client.get("/api/security/findings", headers=V).json()
    items = body["data"]["items"]
    ids = {(i["rule_id"], i["principal_key"]) for i in items}
    assert ("SEC-SOD-001", CAROL) in ids and ("SEC-SOD-005", ALICE) in ids
    assert body["data"]["facets"]["category"] == {"SOD_VIOLATION": 2}
    assert all(i["state"]["status"] == "open" for i in items)
    assert "SoD rules: app store unavailable" in body["degraded_reason"]                   # defaults, said so
    sod_page = client.get("/api/security/sod", headers=V).json()["data"]
    assert {(r["rule_id"], r["principal_key"]) for r in sod_page["items"]} == {("SOD-001", CAROL), ("SOD-005", ALICE)}


# ---------------------------------------------------------------------------------------------- state writes

def _post(client, fid: str, body: dict, user: str = DEPLOYER):
    return client.post(f"/api/security/findings/{fid}/state", json=body, headers=as_user(user))


def test_state_validation_comes_first(client):
    # store down + viewer: still 400 for a bad body
    assert _post(client, UC001, {"status": "pwned"}, "viewer@corp.example").json()["code"] == "invalid_status"
    assert _post(client, UC001, {"status": "remediated", "note": "done"}).json()["code"] == "invalid_status"
    assert _post(client, UC001, {"status": "accepted_risk"}).json()["code"] == "note_required"
    r = _post(client, UC001, {"status": "false_positive", "note": "not real", "expires_at": "2099-01-01T00:00:00Z"})
    assert r.status_code == 400 and r.json()["code"] == "invalid_expiry"
    r = _post(client, UC001, {"status": "accepted_risk", "note": "accepted", "expires_at": "2020-01-01T00:00:00Z"})
    assert r.json()["code"] == "invalid_expiry"
    assert _post(client, UC001, {"status": "open", "unknown": 1}).status_code == 400       # extra=forbid


def test_state_kiosk_and_store_are_503_before_403(client, monkeypatch):
    from backend.core import config

    body = {"status": "in_review", "note": "looking"}
    r = _post(client, UC001, body, "viewer@corp.example")
    assert r.status_code == 503                                     # store down beats the missing role
    monkeypatch.setenv("PCC_ALLOW_MUTATIONS", "false")
    config.reset_settings()
    r = _post(client, UC001, body, "viewer@corp.example")
    assert r.status_code == 503 and r.json()["code"] == "kiosk"


@needs_pg
def test_state_roles_404_409_and_audit(client, local_lakebase, monkeypatch):
    from backend.core import reader

    load_serving(local_lakebase, {"risk_findings": [r for r in __import__("backend.data.fixtures", fromlist=["x"])
                                                    .rows("risk_findings")]})
    reader.force_tier("lakebase")
    install_roles(monkeypatch, {SEC: {"security_admin"}})
    body = {"status": "accepted_risk", "note": "compensating control: catalog is test-only",
            "expires_at": "2027-06-01T00:00:00Z"}
    assert _post(client, UC001, body, "viewer@corp.example").status_code == 403
    assert _post(client, "f" * 40, body, SEC).status_code == 404
    r = _post(client, UC001, body, SEC)
    assert r.status_code == 200, r.text
    st = r.json()
    assert st["status"] == "accepted_risk" and st["updated_by"] == SEC and st["version"] == 1
    rows = audit_rows(local_lakebase, "finding.state")
    assert len(rows) == 1 and rows[0][1] == SEC and rows[0][3] == UC001
    assert rows[0][4]["from"] == "open" and rows[0][4]["to"] == "accepted_risk" and rows[0][4]["rule_id"] == "SEC-UC-001"
    # stale version → 409 (and no audit row)
    r = _post(client, UC001, {"status": "open", "version": 0}, SEC)
    assert r.status_code == 409 and r.json()["code"] == "stale" and len(audit_rows(local_lakebase, "finding.state")) == 1
    # overlay: the default (active) list hides it, status=all shows it with its state
    active = client.get("/api/security/findings", headers=V).json()["data"]
    assert UC001 not in {i["finding_id"] for i in active["items"]}
    assert active["facets"]["status"]["accepted_risk"] == 1
    allf = client.get("/api/security/findings?status=all&rule_id=SEC-UC-001", headers=V).json()["data"]
    assert allf["items"][0]["state"]["status"] == "accepted_risk"
    ov = client.get("/api/overview/security", headers=V).json()["data"]
    assert ov["accepted_risk"]["critical"] == 1 and ov["findings"]["critical"] == 2         # 3 planted − 1 accepted
    # a finding under remediation cannot be closed from here
    local_lakebase.query(f'UPDATE "{local_lakebase.app_schema}".finding_state SET status = %s, request_id = %s',
                         ("remediating", "r1"))
    r = _post(client, UC001, {"status": "false_positive", "note": "meh"}, SEC)
    assert r.status_code == 409 and r.json()["code"] == "remediating"


@needs_pg
def test_state_refuses_synthetic_findings_when_live_is_expected(client, local_lakebase, monkeypatch):
    """No risk_findings on Lakebase/warehouse → the finding is only in the synthetic fallback → 409, nothing saved."""
    install_roles(monkeypatch, {SEC: {"security_admin"}})
    r = _post(client, UC001, {"status": "in_review", "note": "checking"}, SEC)
    assert r.status_code == 409 and r.json()["code"] == "synthetic_finding"
    assert audit_rows(local_lakebase, "finding.state") == []


@needs_pg
def test_expired_acceptance_reads_as_open(client, local_lakebase, monkeypatch):
    from backend.core import reader
    from backend.data import fixtures

    load_serving(local_lakebase, {"risk_findings": fixtures.rows("risk_findings")})
    reader.force_tier("lakebase")
    local_lakebase.query(f'INSERT INTO "{local_lakebase.app_schema}".finding_state (finding_id, status, note, updated_by, '
                         "expires_at) VALUES (%s, 'accepted_risk', 'old', 'x@corp.example', now() - interval '1 day')",
                         (UC001,))
    item = next(i for i in client.get("/api/security/findings?rule_id=SEC-UC-001", headers=V).json()["data"]["items"]
                if i["finding_id"] == UC001)
    assert item["state"]["status"] == "open" and item["state"]["expired"] is True


@pytest.mark.parametrize("path", ["/api/security/findings/" + UC001])
def test_finding_detail_shape(client, path):
    d = client.get(path, headers=V).json()["data"]
    assert d["finding"]["rule_id"] == "SEC-UC-001" and d["state"]["status"] == "open"
    assert d["related"]["securable_access_url"] == "/security/access?type=CATALOG&name=northwind_clinical"
    assert d["related"]["principal"]["principal_key"] == "GROUP:account users"
    assert client.get("/api/security/findings/" + "0" * 40, headers=V).status_code == 404


# ---------------------------------------------------------------------------------------------- broad routes (live semantics)

def test_capabilities_through_broad_grantees_are_ignored(client, monkeypatch):
    """`account users` → SELECT on system makes AUDIT_READER universal: neither the group row nor a member's route
    through it may produce a violation; a non-broad route still does."""
    from backend.core import reader
    from backend.security import sod

    est = custom_estate()
    caps = est["principal_capabilities"]
    caps += [
        {"principal_key": "GROUP:account users", "principal_type": "GROUP", "principal_name": "account users",
         "capability": "AUDIT_READER", "source": "account users → SELECT on system.access", "collected_at": None},
        {"principal_key": ALICE, "principal_type": "USER", "principal_name": "alice@corp.example",
         "capability": "AUDIT_READER", "source": "alice@corp.example → group account users → SELECT on system.access",
         "collected_at": None},
        {"principal_key": ALICE, "principal_type": "USER", "principal_name": "alice@corp.example",
         "capability": "GRANT_MANAGER", "source": "alice@corp.example → MANAGE on CATALOG cat2", "collected_at": None},
        {"principal_key": CAROL, "principal_type": "USER", "principal_name": "carol@corp.example",
         "capability": "AUDIT_READER", "source": "carol@corp.example → group team-a → SELECT on system.access",
         "collected_at": None},
        {"principal_key": CAROL, "principal_type": "USER", "principal_name": "carol@corp.example",
         "capability": "GRANT_MANAGER", "source": "carol@corp.example → OWNER of CATALOG cat9", "collected_at": None},
    ]
    use_estate(monkeypatch, est)
    reader.force_tier("synthetic")
    rule = [dict(r, enabled=True) for r in sod.DEFAULT_RULES if r["rule_id"] == "SOD-002"]
    monkeypatch.setattr(sod, "load_rules", lambda include_disabled=False: (rule, None))
    viols, _caps, _notes = sod.evaluate(None)
    assert [(v["rule_id"], v["principal_key"]) for v in viols] == [("SOD-002", CAROL)]   # alice: only via account users
    assert "account users" in sod.LAST_STATS["broad_groups"]
    # the pushed-down read keeps only pair candidates: alice's account-users route is gone before Python sees it
    cand = sod.candidate_rows(["GRANT_MANAGER", "AUDIT_READER"]).rows
    assert {(r["principal_key"], r["capability"]) for r in cand} == {(CAROL, "GRANT_MANAGER"), (CAROL, "AUDIT_READER")}
    assert sod.via_broad({"principal_key": "USER:x", "source": "CAN_USE on tokens via users"}, {"users"})
    assert not sod.via_broad({"principal_key": "USER:x", "source": "x → group team-a → MANAGE"}, {"users"})


def test_sod_group_by_rule(client, monkeypatch):
    from backend.core import reader

    use_estate(monkeypatch, custom_estate())
    reader.force_tier("synthetic")
    d = client.get("/api/security/sod", params={"group_by": "rule", "top": 5}, headers=V).json()["data"]
    assert d["group_by"] == "rule" and d["violations_total"] == 2
    by = {g["rule_id"]: g for g in d["items"]}
    assert by["SOD-001"]["violations"] == 1 and by["SOD-001"]["top"][0]["principal_key"] == CAROL
    assert by["SOD-005"]["violations"] == 1 and by["SOD-003"]["violations"] == 0
    assert "SOD-002" not in by                                                    # disabled + no violations
    assert d["items"][0]["severity"] == "high"


def test_default_rules_disable_grant_manager_x_audit_reader():
    from backend.security import sod

    sql = (ROOT / "app/backend/core/migrations/101_sod_defaults.sql").read_text()
    assert "rule_id = 'SOD-002' AND version = 1" in sql
    sod002 = next(r for r in sod.DEFAULT_RULES if r["rule_id"] == "SOD-002")
    assert sod002["enabled"] is False and sod002["description"].startswith("disabled by default")


@needs_pg
def test_migration_101_disables_the_noisy_rule_once(local_lakebase):
    from backend.core import migrations

    s = local_lakebase.app_schema
    rows = local_lakebase.query(f'SELECT enabled, version, description FROM "{s}".sod_rule WHERE rule_id = %s', ("SOD-002",))
    assert rows[0][0] is False and rows[0][1] == 2 and rows[0][2].startswith("disabled by default")
    # an admin re-enables it → a re-run of the migrations never flips it back
    local_lakebase.query(f'UPDATE "{s}".sod_rule SET enabled = true, version = version + 1 WHERE rule_id = %s', ("SOD-002",))
    local_lakebase.query(f'DELETE FROM "{s}".schema_migrations WHERE name = %s', ("101_sod_defaults",))
    migrations.reset_state()
    assert migrations.run_all()["status"] == "ok"
    assert local_lakebase.query(f'SELECT enabled FROM "{s}".sod_rule WHERE rule_id = %s', ("SOD-002",))[0][0] is True


def test_metastore_admin_unknown_is_not_zero(client, monkeypatch):
    from backend.core import reader

    est = custom_estate()
    for p in est["principals"]:
        p["is_metastore_admin"] = True if p["principal_key"] == "GROUP:admins" else None
    use_estate(monkeypatch, est)
    reader.force_tier("synthetic")
    adm = client.get("/api/overview/security", headers=V).json()["data"]["admins"]
    assert adm["metastore"] is None and adm["metastore_unknown"] == 3 and adm["metastore_admin_groups"] == 1
    assert adm["account"] is None and adm["workspace"] == 1
