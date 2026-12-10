"""Access certification: materialise from the grant snapshot → activate → keep / revoke (→ remediation request) /
modify → bulk → close; never from synthetic data."""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediation"))
import workflow_testkit as kit  # noqa: E402
from conftest import needs_pg  # noqa: E402

pytestmark = [needs_pg]
H = kit.h


def _grant(securable, grantee, privilege, gtype="SERVICE_PRINCIPAL", inherited=None, owner=False, sensitive=None):
    import hashlib

    key = hashlib.sha1(f"{securable}|{grantee}|{privilege}|{inherited}".encode()).hexdigest()
    pk = {"SERVICE_PRINCIPAL": f"SP:{grantee}", "USER": f"USER:{grantee}", "GROUP": f"GROUP:{grantee}"}[gtype]
    return {"grant_key": key, "securable_type": "TABLE" if securable.count(".") == 2 else "SCHEMA",
            "securable_full_name": securable, "grantee": grantee, "principal_key": pk, "grantee_type": gtype,
            "privilege": privilege, "is_ownership": owner, "inherited_from": inherited, "grantor": kit.DEPLOYER,
            "is_sensitive": privilege in ("MANAGE", "ALL_PRIVILEGES", "OWNER") if sensitive is None else sensitive,
            "is_broad_grantee": False, "is_sandbox": securable.startswith(f"{kit.CAT}.{kit.SBX}"),
            "collected_at": dt.datetime.now(dt.timezone.utc)}


GRANTS = [
    _grant(kit.PII, kit.CONTRACTOR[0], "SELECT"),
    _grant(kit.PII, kit.CONTRACTOR[0], "MANAGE"),
    _grant(kit.LEDGER_TABLE, kit.ETL[0], "MODIFY"),
    _grant(kit.LEDGER_TABLE, "auditor.user@example.com", "SELECT", gtype="USER"),
    _grant(kit.PII, kit.DEPLOYER, "OWNER", gtype="USER", owner=True),
    _grant(kit.PII, "account users", "ALL_PRIVILEGES", gtype="GROUP", inherited=kit.CAT),
    _grant("prod_catalog.sales.orders", "analysts", "SELECT", gtype="GROUP"),
]


@pytest.fixture
def wf(monkeypatch, local_lakebase):
    fake = kit.setup(monkeypatch, local_lakebase, grants=GRANTS)
    kit.grant(local_lakebase, kit.SEC, "security_admin")
    kit.grant(local_lakebase, kit.APPROVER, "approver")
    return local_lakebase, fake


def _create(client, scope, user=kit.SEC, reviewer=None):
    return client.post("/api/certifications", headers=H(user),
                       json={"name": "Q4 sandbox access review", "scope": scope, "due_at": "2026-12-31", "reviewer": reviewer})


def test_campaign_lifecycle_keep_revoke_modify_close(client, wf):
    handle, fake = wf
    assert _create(client, {"securable_prefix": f"{kit.CAT}.{kit.SBX}"}, user=kit.VIEWER).status_code == 403
    assert _create(client, {}).json()["code"] == "invalid_scope"
    assert _create(client, {"bogus": 1}).json()["code"] == "invalid_scope"
    r = _create(client, {"securable_prefix": f"{kit.CAT}.{kit.SBX}"}, reviewer=kit.APPROVER)
    assert r.status_code == 200, r.text
    camp = r.json()
    assert camp["status"] == "draft" and camp["item_count"] == 4 and camp["source"] == "lakebase"
    cid = camp["campaign_id"]
    d = client.get(f"/api/certifications/{cid}", headers=H(kit.VIEWER)).json()["data"]
    assert {(i["securable"], i["privilege"]) for i in d["items"]} == {
        (kit.PII, "SELECT"), (kit.PII, "MANAGE"), (kit.LEDGER_TABLE, "MODIFY"), (kit.LEDGER_TABLE, "SELECT")}, \
        "direct grants only — no ownership, no inherited rows, nothing outside the prefix"
    assert d["items"][0]["path"][0]["kind"] == "principal"
    items = {(i["securable"], i["privilege"]): i for i in d["items"]}
    manage = items[(kit.PII, "MANAGE")]
    early = client.post(f"/api/certifications/{cid}/items/{manage['item_id']}/decide", headers=H(kit.SEC),
                        json={"decision": "keep"})
    assert early.status_code == 409, "decisions only while active"
    assert client.post(f"/api/certifications/{cid}/activate", headers=H(kit.SEC), json={}).json()["status"] == "active"
    assert client.post(f"/api/certifications/{cid}/items/{manage['item_id']}/decide", headers=H(kit.SEC),
                       json={"decision": "revoke"}).json()["code"] == "comment_required"
    assert client.post(f"/api/certifications/{cid}/items/{manage['item_id']}/decide", headers=H(kit.VIEWER),
                       json={"decision": "keep"}).status_code == 403
    rv = client.post(f"/api/certifications/{cid}/items/{manage['item_id']}/decide", headers=H(kit.APPROVER),
                     json={"decision": "revoke", "comment": "contractor needs no MANAGE"})
    assert rv.status_code == 200, rv.text
    body = rv.json()
    assert body["decision"] == "revoke" and body["request_id"] == body["request"]["request_id"]
    req = body["request"]
    assert (req["origin_type"], req["action_type"], req["mode"], req["params"]["privileges"]) == (
        "certification", "uc_revoke", "live", ["MANAGE"])
    again = client.post(f"/api/certifications/{cid}/items/{manage['item_id']}/decide", headers=H(kit.SEC),
                        json={"decision": "keep"})
    assert again.status_code == 409 and again.json()["code"] == "already_decided"
    rest = [items[(kit.PII, "SELECT")]["item_id"], items[(kit.LEDGER_TABLE, "MODIFY")]["item_id"], "missing-id"]
    bulk = client.post(f"/api/certifications/{cid}/bulk-decide", headers=H(kit.SEC),
                       json={"item_ids": rest, "decision": "keep", "comment": "still needed"}).json()
    assert bulk["decided"] == 2 and len(bulk["items"]) == 2 and bulk["request_ids"] == [] and bulk["errors"][0]["item_id"] == "missing-id"
    mod = client.post(f"/api/certifications/{cid}/items/{items[(kit.LEDGER_TABLE, 'SELECT')]['item_id']}/decide",
                      headers=H(kit.SEC), json={"decision": "modify", "comment": "scope it to a view"})
    assert mod.json()["decision"] == "modify"
    prog = client.get(f"/api/certifications/{cid}", headers=H(kit.SEC)).json()["data"]["progress"]
    assert prog == {"total": 4, "decided": 4, "pending": 0, "keep": 2, "revoke": 1, "modify": 1, "pct": 100.0}
    lst = client.get("/api/certifications", headers=H(kit.VIEWER)).json()["data"]["items"]
    assert lst[0]["decided_count"] == 4 and lst[0]["progress"]["pct"] == 100.0
    closed = client.post(f"/api/certifications/{cid}/close", headers=H(kit.SEC), json={"reason": "quarter done"})
    assert closed.json()["status"] == "closed"
    assert client.post(f"/api/certifications/{cid}/close", headers=H(kit.SEC)).status_code == 409
    acts = [r[0] for r in kit.audit_rows(handle) if r[0].startswith("certification.")]
    assert acts.count("certification.decide") == 4 and "certification.create" in acts and "certification.close" in acts
    reqs = kit.app_rows(handle, "SELECT origin_type, origin_id FROM {app}.remediation_request")
    assert reqs == [("certification", manage["item_id"])]


def test_principal_keys_scope_and_never_synthetic(client, wf):
    handle, fake = wf
    r = _create(client, {"principal_keys": [f"SP:{kit.ETL[0]}"], "privileged_only": False})
    assert r.status_code == 200 and r.json()["item_count"] == 1, r.text
    assert _create(client, {"principal_keys": ["nokey"]}).json()["code"] == "invalid_scope"
    assert _create(client, {"securable_prefix": "nothing_matches"}).json()["code"] == "empty_scope"
    handle.query(f'DROP TABLE "{handle.serving_schema}".uc_grants')
    from backend.core import reader

    reader.invalidate()
    r = _create(client, {"securable_prefix": f"{kit.CAT}.{kit.SBX}"})
    assert r.status_code == 503 and r.json()["code"] == "snapshot_unavailable", "a campaign is never built from synthetic data"
