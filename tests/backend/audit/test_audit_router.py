"""Audit trail API: role-scoped listing, chain verification (and tamper detection), logged CSV export."""
from __future__ import annotations

import csv
import io
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "remediation"))
import workflow_testkit as kit  # noqa: E402
from conftest import needs_pg  # noqa: E402

pytestmark = [needs_pg]
H = kit.h


@pytest.fixture
def trail(monkeypatch, local_lakebase):
    kit.setup(monkeypatch, local_lakebase)
    kit.grant(local_lakebase, kit.AUDITOR, "auditor")
    from backend.core import audit

    audit.record(kit.SEC, "request.submit", "request", "r1", {"reason": "x"})
    audit.record(kit.VIEWER, "alert.comment", "alert", "a1", {"text": "hi"})
    audit.record(kit.SEC, "request.approve", "request", "r1", {"BREAK_GLASS": True})
    return local_lakebase


def test_listing_is_role_scoped(client, trail):
    allrows = client.get("/api/audit", headers=H(kit.AUDITOR)).json()["data"]
    assert allrows["total"] == 3 and allrows["facets"]["action"]["request"] == 2
    own = client.get("/api/audit", headers=H(kit.VIEWER)).json()["data"]
    assert own["total"] == 1 and own["items"][0]["actor"] == kit.VIEWER and own["filters"]["own_entries_only"]
    spoof = client.get(f"/api/audit?actor={kit.SEC}", headers=H(kit.VIEWER)).json()["data"]
    assert spoof["total"] == 1 and spoof["items"][0]["actor"] == kit.VIEWER, "a viewer cannot read someone else's entries"
    f = client.get("/api/audit?action=request.*&subject_id=r1", headers=H(kit.AUDITOR)).json()["data"]
    assert [i["action"] for i in f["items"]] == ["request.approve", "request.submit"]
    assert client.get("/api/audit?since=not-a-date", headers=H(kit.AUDITOR)).status_code == 400


def test_verify_ok_then_detects_tampering(client, trail):
    assert client.get("/api/audit/verify", headers=H(kit.VIEWER)).status_code == 403
    v = client.get("/api/audit/verify", headers=H(kit.AUDITOR)).json()["data"]
    assert v["ok"] is True and v["checked"] == 3 and len(v["head_hash"]) == 64
    s = trail.app_schema
    with pytest.raises(Exception):
        trail.query(f'UPDATE "{s}".audit_log SET actor = %s WHERE subject_id = %s', ("mallory@example.com", "a1"))
    trail.query(f'ALTER TABLE "{s}".audit_log DISABLE TRIGGER audit_log_append_only')
    trail.query(f'UPDATE "{s}".audit_log SET actor = %s WHERE subject_id = %s', ("mallory@example.com", "a1"))
    trail.query(f'ALTER TABLE "{s}".audit_log ENABLE TRIGGER audit_log_append_only')
    bad = client.get("/api/audit/verify", headers=H(kit.AUDITOR)).json()["data"]
    assert bad["ok"] is False and bad["first_bad_seq"] is not None and "changed" in bad["reason"]


def test_export_is_logged_as_evidence(client, trail):
    assert client.get("/api/audit/export?format=csv", headers=H(kit.VIEWER)).status_code == 403
    assert client.get("/api/audit/export?format=json", headers=H(kit.AUDITOR)).status_code == 400
    r = client.get("/api/audit/export?format=csv&action=request.*", headers=H(kit.AUDITOR))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][:3] == ["seq", "at", "actor"] and len(rows) == 3
    logged = kit.app_rows(trail, "SELECT actor, kind, row_count, filters FROM {app}.export_log")
    assert logged == [(kit.AUDITOR, "audit_csv", 2, {"action": "request.*"})]
    assert r.headers["x-export-id"] and kit.audit_rows(trail, "export.csv")[0][4]["row_count"] == 2


def test_reads_never_5xx_when_the_store_is_down(client, trail):
    trail.outage(True)          # granted roles are unreadable too → use a bootstrap admin
    r = client.get("/api/audit", headers=H(kit.DEPLOYER))
    assert r.status_code == 200 and r.json()["source"] == "synthetic" and r.json()["data"]["items"] == []
    v = client.get("/api/audit/verify", headers=H(kit.DEPLOYER))
    assert v.status_code == 200 and v.json()["data"]["ok"] is None
