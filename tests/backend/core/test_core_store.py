"""Real-Postgres tests: migrations (complete pcc schema, idempotent, seeds, constraints), the audit hash chain,
roles + guards. Skipped without local PostgreSQL binaries (see conftest)."""
from __future__ import annotations

import re
import threading
from pathlib import Path

import psycopg
import pytest

from conftest import BOOTSTRAP, DEPLOYER, ROOT, needs_pg

pytestmark = needs_pg

CONTRACT_TABLES = {
    "app_role_grant", "user_seen", "monitored_workspace", "policy", "approval_policy", "sod_rule", "watch_item", "budget",
    "cost_mapping", "rate_card", "notification_channel", "alert", "alert_event", "fast_lane_state", "poller_status",
    "notification", "remediation_request", "approval", "action_token", "execution_log", "review_item", "cert_campaign",
    "cert_item", "audit_log", "finding_state", "rec_state", "export_log",
}


def test_every_app_store_table_in_the_contract_is_created(local_lakebase):
    contract = (ROOT / "contracts" / "app_store.md").read_text(encoding="utf-8")
    named = set(re.findall(r"`([a-z_]+)\(", contract))
    assert named == CONTRACT_TABLES, named ^ CONTRACT_TABLES
    from backend.core import migrations

    present = set(migrations.tables())
    assert CONTRACT_TABLES | {"schema_migrations"} <= present
    assert migrations.self_check() == []


def test_contract_columns_exist(local_lakebase):
    """Every column the contract lists for a pcc table exists (parsed from the `name(col, col …)` bullets)."""
    contract = (ROOT / "contracts" / "app_store.md").read_text(encoding="utf-8")
    cols = {t: c for t, c in local_lakebase.query(
        "SELECT table_name, array_agg(column_name::text) FROM information_schema.columns WHERE table_schema = %s GROUP BY 1",
        (local_lakebase.app_schema,))}
    for m in re.finditer(r"`([a-z_]+)\((.*?)\)`", contract, re.S):
        table, body = m.group(1), m.group(2)
        depth, cur, names = 0, "", []
        for ch in body + ",":
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                name = re.match(r"\s*([a-z_]+)", cur)
                if name:
                    names.append(name.group(1))
                cur = ""
            else:
                cur += ch
        missing = [n for n in names if n not in cols.get(table, [])]
        assert not missing, f"{table}: {missing}"


def test_migrations_are_idempotent(local_lakebase):
    from backend.core import migrations

    assert local_lakebase.migration_result["applied"][0] == "001_core"
    again = migrations.run_all()
    assert again["status"] == "ok" and again["applied"] == [] and "001_core" in again["skipped"]
    rows = local_lakebase.query(f'SELECT name FROM "{local_lakebase.app_schema}".schema_migrations')
    assert [r[0] for r in rows].count("001_core") == 1


def test_seeds(local_lakebase):
    s = local_lakebase.app_schema
    pol = dict(local_lakebase.query(f'SELECT key, value FROM "{s}".policy'))
    assert pol["fast_lane_interval_s"] == 120 and pol["dormant_days"] == 30 and pol["max_workspace_admins"] == 10
    assert "ALL_PRIVILEGES" in pol["sensitive_privileges"]["privileges"] and pol["alert_rules"]["rules"]
    assert "cost_alert_thresholds" in pol and "broad_grantees" in pol
    ap = {r[0]: r[1:] for r in local_lakebase.query(f'SELECT risk, approvals_required, allow_break_glass, allow_self FROM "{s}".approval_policy')}
    assert ap == {"critical": (1, False, False), "high": (1, False, False), "medium": (1, True, False), "low": (1, False, True)}
    rules = {r[0]: (r[1], r[2], r[3]) for r in local_lakebase.query(f'SELECT name, capability_a, capability_b, severity FROM "{s}".sod_rule')}
    assert len(rules) == 6 and ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "high") in rules.values()
    rates = dict(local_lakebase.query(f'SELECT role, hourly_rate_usd::float FROM "{s}".rate_card'))
    assert rates == {"platform_admin": 120.0, "security_analyst": 95.0, "finops_analyst": 90.0, "operator": 75.0}
    assert local_lakebase.query(f'SELECT kind, enabled FROM "{s}".notification_channel') == [("in_app", True)]
    assert local_lakebase.query(f'SELECT workspace_id, enabled FROM "{s}".monitored_workspace') == [("1234567890123456", True)]
    watch = {(r[0], r[1]) for r in local_lakebase.query(f'SELECT kind, target FROM "{s}".watch_item')}
    assert ("admins_group", "admins") in watch and ("uc_permissions", "test_catalog") in watch
    assert ("uc_permissions", "test_catalog.platform_cc_sandbox.patients_pii_demo") in watch
    reader_role = local_lakebase.query(
        "SELECT has_table_privilege('pcc_collector_reader', %s, 'SELECT'), "
        "has_table_privilege('pcc_collector_reader', %s, 'SELECT'), has_table_privilege('pcc_collector_reader', %s, 'SELECT')",
        (f'"{s}".monitored_workspace', f'"{s}".remediation_request', f'"{s}".audit_log'))
    assert reader_role == [(True, True, False)]


def _conn(local_lakebase):
    c = psycopg.connect(local_lakebase.conninfo, autocommit=True)
    c.execute(f'SET search_path TO "{local_lakebase.app_schema}", public')
    return c


def test_partial_unique_indexes_and_sod_trigger(local_lakebase):
    with _conn(local_lakebase) as c:
        req = "INSERT INTO remediation_request (request_id, origin_type, action_type, target_key, risk, status, requested_by) VALUES (%s, 'manual', 'uc_revoke', 'T1', %s, %s, %s)"
        c.execute(req, ("r1", "high", "pending_approval", "alice@example.com"))
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute(req, ("r2", "high", "draft", "bob@example.com"))
        c.execute(req, ("r3", "high", "executed", "bob@example.com"))          # finished requests don't block
        # approver ≠ requester for high risk; break-glass not allowed on high
        with pytest.raises(psycopg.errors.CheckViolation):
            c.execute("INSERT INTO approval (request_id, approver, decision) VALUES ('r1', 'ALICE@example.com', 'approve')")
        with pytest.raises(psycopg.errors.CheckViolation):
            c.execute("INSERT INTO approval (request_id, approver, decision, break_glass, reason) VALUES "
                      "('r1', 'alice@example.com', 'approve', true, 'urgent production incident fix')")
        c.execute("INSERT INTO approval (request_id, approver, decision) VALUES ('r1', 'carol@example.com', 'approve')")
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute("INSERT INTO approval (request_id, approver, decision) VALUES ('r1', 'Carol@example.com', 'reject')")
        # medium: break-glass self-approval needs ≥ 20 chars of justification
        c.execute(req.replace("'T1'", "'T2'"), ("m1", "medium", "pending_approval", "dave@example.com"))
        with pytest.raises(psycopg.errors.CheckViolation):
            c.execute("INSERT INTO approval (request_id, approver, decision, break_glass, reason) VALUES ('m1', 'dave@example.com', 'approve', true, 'too short')")
        c.execute("INSERT INTO approval (request_id, approver, decision, break_glass, reason) VALUES "
                  "('m1', 'dave@example.com', 'approve', true, 'customer outage, on-call approved in channel')")
        # low: self-approval allowed
        c.execute(req.replace("'T1'", "'T3'"), ("l1", "low", "pending_approval", "erin@example.com"))
        c.execute("INSERT INTO approval (request_id, approver, decision) VALUES ('l1', 'erin@example.com', 'approve')")
        # one execution per request
        tok = "INSERT INTO action_token (jti, request_id, actor, plan_hash, expires_at, used_at) VALUES (%s, 'r1', 'carol@example.com', 'h', now() + interval '10 minutes', %s)"
        c.execute(tok, ("j1", None))
        c.execute(tok, ("j2", None))
        c.execute("UPDATE action_token SET used_at = now() WHERE jti = 'j1'")
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute("UPDATE action_token SET used_at = now() WHERE jti = 'j2'")
        # one active grant per (email, role), case-insensitive
        g = "INSERT INTO app_role_grant (email, role, granted_by, reason) VALUES (%s, 'approver', 'x@example.com', 'r')"
        c.execute(g, ("Zed@Example.com",))
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute(g, ("zed@example.com",))
        with pytest.raises(psycopg.errors.CheckViolation):
            c.execute("INSERT INTO app_role_grant (email, role, granted_by, reason) VALUES ('q@example.com', 'viewer', 'x', 'r')")
        # alert dedupe
        a = "INSERT INTO alert (dedupe_key, category, severity, title, source) VALUES ('k1', 'security', 'critical', 't', 'fast_lane')"
        c.execute(a)
        with pytest.raises(psycopg.errors.UniqueViolation):
            c.execute(a)


# ---------------------------------------------------------------------------------------------- audit chain

def test_audit_append_verify_and_tamper(local_lakebase):
    from backend.core import audit, writes

    s1 = audit.record(DEPLOYER, "role.grant", "role", "x@example.com:approver", {"reason": "on-call", "n": 1.0})
    with writes.transaction() as conn:
        s2 = audit.record("system:alerts-poller", "alert.created", "alert", "a1", {"severity": "critical", "nested": {"b": [1, 2]}}, conn=conn)
    s3 = audit.record("Viewer@Example.com", "export.csv", "export", "e1", None)
    assert s1 < s2 < s3
    rows = local_lakebase.query(f'SELECT seq, prev_hash, hash, actor, actor_roles FROM "{local_lakebase.app_schema}".audit_log ORDER BY seq')
    assert rows[0][1] == audit.GENESIS and rows[1][1] == rows[0][2] and rows[2][1] == rows[1][2]
    assert rows[0][4] == ["platform_admin", "viewer"] and rows[1][4] == [] and rows[2][3] == "viewer@example.com"
    ok = audit.verify_chain()
    assert ok["ok"] and ok["checked"] == 3 and ok["first_bad_seq"] is None and ok["last_seq"] == s3
    assert audit.verify_chain(since_seq=s2)["checked"] == 2
    # UPDATE / DELETE / TRUNCATE are refused for everyone
    for stmt in ("UPDATE audit_log SET actor = 'x'", "DELETE FROM audit_log", "TRUNCATE audit_log"):
        with _conn(local_lakebase) as c, pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute(stmt)
    # tamper as a superuser bypassing the trigger → detected at that row
    with _conn(local_lakebase) as c:
        c.execute("SET session_replication_role = replica")
        c.execute("UPDATE audit_log SET detail = '{\"severity\": \"low\", \"nested\": {\"b\": [1, 2]}}' WHERE seq = %s", (s2,))
    bad = audit.verify_chain()
    assert not bad["ok"] and bad["first_bad_seq"] == s2 and "changed" in bad["reason"] and bad["checked"] == 2
    # a removed row breaks the link of the next one
    with _conn(local_lakebase) as c:
        c.execute("SET session_replication_role = replica")
        c.execute("DELETE FROM audit_log WHERE seq = %s", (s2,))
    gone = audit.verify_chain()
    assert not gone["ok"] and gone["first_bad_seq"] == s3 and "removed" in gone["reason"]


def test_audit_rolls_back_with_the_callers_transaction(local_lakebase):
    from backend.core import audit, writes

    with pytest.raises(RuntimeError):
        with writes.transaction() as conn:
            audit.record(DEPLOYER, "budget.create", "budget", "b1", {}, conn=conn)
            raise RuntimeError("change failed")
    assert local_lakebase.query(f'SELECT count(*) FROM "{local_lakebase.app_schema}".audit_log') == [(0,)]
    audit.record(DEPLOYER, "budget.create", "budget", "b2", {})
    assert audit.verify_chain()["ok"]


def test_audit_concurrent_inserts_keep_one_chain(local_lakebase):
    from backend.core import audit

    errors: list[Exception] = []

    def worker(i: int) -> None:
        try:
            for k in range(8):
                audit.record(f"user{i}@example.com", "test.write", "t", f"{i}-{k}", {"i": i, "k": k})
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    v = audit.verify_chain()
    assert v["ok"] and v["checked"] == 32
    assert len(audit.recent(limit=5)) == 5 and audit.recent(subject_id="2-3")[0]["actor"] == "user2@example.com"


def test_audit_requires_fields():
    from backend.core import audit
    from backend.core.errors import BadRequest

    with pytest.raises(BadRequest):
        audit.record("", "x", "y", "z")


def test_row_hash_is_stable():
    import datetime as dt

    from backend.core import audit

    row = {"seq": 1, "at": dt.datetime(2026, 12, 9, 10, 0, 0, 123456, tzinfo=dt.timezone.utc), "actor": "a@example.com",
           "actor_roles": ["viewer", "auditor"], "action": "x", "subject_type": "t", "subject_id": "1",
           "detail": {"b": 2.0, "a": [1, "é"]}, "ip": None, "user_agent": None, "prev_hash": audit.GENESIS}
    h = audit.row_hash(row)
    assert re.fullmatch(r"[0-9a-f]{64}", h)
    assert audit.row_hash({**row, "detail": {"a": [1, "é"], "b": 2}, "actor_roles": ["auditor", "viewer"],
                           "at": "2026-12-09T10:00:00.123456Z"}) == h
    assert audit.row_hash({**row, "subject_id": "2"}) != h


# ---------------------------------------------------------------------------------------------- roles

def test_effective_roles_and_grants(local_lakebase):
    from backend.core import roles

    assert roles.roles_of(DEPLOYER) == {"platform_admin", "viewer"}
    assert roles.roles_of("new.person@another-domain.example") == {"viewer"}
    assert roles.roles_of("anonymous@unknown") == frozenset()
    assert roles.admin_source(DEPLOYER) == "deployer" and roles.admin_source(BOOTSTRAP) == "bootstrap"
    row = roles.grant_role(DEPLOYER, "New.Person@Another-Domain.example", "approver", "covers on-call approvals")
    assert row["email"] == "new.person@another-domain.example" and row["role"] == "approver"
    assert roles.roles_of("new.person@another-domain.example") == {"approver", "viewer"}   # cache invalidated
    acts = local_lakebase.query(f'SELECT action, subject_id, detail->>\'reason\' FROM "{local_lakebase.app_schema}".audit_log')
    assert acts == [("role.grant", "new.person@another-domain.example:approver", "covers on-call approvals")]
    out = roles.revoke_role(BOOTSTRAP, "new.person@another-domain.example", "approver", "rotation ended")
    assert out["revoked_by"] == BOOTSTRAP and roles.roles_of("new.person@another-domain.example") == {"viewer"}
    listing = roles.list_grants(include_revoked=True)
    assert [b["email"] for b in listing["bootstrap"]] == [DEPLOYER, BOOTSTRAP] and len(listing["grants"]) == 1


@pytest.mark.parametrize("email,role,reason,code", [
    ("not-an-email", "approver", "fine reason", "invalid_email"),
    ("a@example.com", "superuser", "fine reason", "invalid_role"),
    ("a@example.com", "viewer", "fine reason", "invalid_role"),
    ("a@example.com", "approver", "  ", "reason_required"),
])
def test_grant_validation_400(local_lakebase, email, role, reason, code):
    from backend.core import roles
    from backend.core.errors import BadRequest

    with pytest.raises(BadRequest) as e:
        roles.grant_role(DEPLOYER, email, role, reason)
    assert e.value.code == code


def test_grant_guards(local_lakebase):
    from backend.core import roles
    from backend.core.errors import Conflict, Forbidden

    with pytest.raises(Forbidden):
        roles.grant_role("viewer@example.com", "x@example.com", "approver", "not allowed")
    roles.grant_role(DEPLOYER, "sec@example.com", "security_admin", "security lead")
    with pytest.raises(Forbidden):                     # security_admin is not platform_admin (exact check)
        roles.grant_role("sec@example.com", "x@example.com", "approver", "not allowed")
    with pytest.raises(Conflict) as dup:
        roles.grant_role(DEPLOYER, "sec@example.com", "security_admin", "again")
    assert dup.value.code == "already_granted"
    with pytest.raises(Conflict) as boot:
        roles.revoke_role(DEPLOYER, BOOTSTRAP, "platform_admin", "remove the bootstrap admin")
    assert boot.value.code == "bootstrap_admin"
    with pytest.raises(Conflict) as none:
        roles.revoke_role(DEPLOYER, "x@example.com", "approver", "never granted")
    assert none.value.code == "not_granted"


def test_last_platform_admin_cannot_be_removed(local_lakebase, monkeypatch):
    from backend.core import config, roles
    from backend.core.errors import Conflict

    roles.grant_role(DEPLOYER, "admin2@example.com", "platform_admin", "second admin")
    roles.grant_role(DEPLOYER, "admin3@example.com", "platform_admin", "third admin")
    monkeypatch.setenv("PCC_PLATFORM_ADMINS", "none")          # a deployment without bootstrap admins
    config.reset_settings()
    roles.invalidate()
    roles.revoke_role("admin3@example.com", "admin2@example.com", "platform_admin", "leaving")
    with pytest.raises(Conflict) as last:
        roles.revoke_role("admin3@example.com", "admin3@example.com", "platform_admin", "self removal")
    assert last.value.code == "last_admin"
    assert roles.roles_of("admin3@example.com") == {"platform_admin", "viewer"}


def test_store_down_bootstrap_still_admin_grants_503(local_lakebase):
    from backend.core import roles
    from backend.core.errors import StoreUnavailable

    roles.grant_role(DEPLOYER, "fin@example.com", "finops_admin", "finance lead")
    local_lakebase.outage(True)
    assert roles.roles_of(DEPLOYER) == {"platform_admin", "viewer"}       # bootstrap works without the store
    assert roles.roles_of("fin@example.com") == {"viewer"}                 # grants unavailable while down
    assert roles.store_status()["ok"] is False
    with pytest.raises(StoreUnavailable):
        roles.grant_role(DEPLOYER, "x@example.com", "auditor", "while the store is down")
    local_lakebase.outage(False)
    assert roles.roles_of("fin@example.com") == {"finops_admin", "viewer"}


def test_migration_files_follow_the_rules():
    from backend.core import migrations

    files = migrations.discover()
    assert files and files[0].name == "001_core"
    for m in files:
        assert "%%" not in m.text, f"{m.name}: SQL runs without params — write a single %"
    assert (Path(migrations.MIGRATIONS_DIR) / "__init__.py").exists() is False


def test_user_seen_is_recorded_off_the_request_thread(local_lakebase):
    import time

    from fastapi.testclient import TestClient

    import app as app_module
    from conftest import as_user

    c = TestClient(app_module.create_app())
    assert c.get("/api/me", headers={**as_user("Seen.Person@Example.com"), "X-Forwarded-Preferred-Username": "Seen Person"}).status_code == 200
    rows: list = []
    for _ in range(100):
        rows = local_lakebase.query(f'SELECT email, display_name FROM "{local_lakebase.app_schema}".user_seen')
        if rows:
            break
        time.sleep(0.05)
    assert rows == [("seen.person@example.com", "Seen Person")]
