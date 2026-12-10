"""Posture score maths, compliance status rules and the diff / history vocabularies."""
from __future__ import annotations

import math

import pytest

from conftest import as_user

V = as_user("viewer@corp.example")


# ---------------------------------------------------------------------------------------------- posture

def test_posture_formula_exact_values():
    from backend.security import posture

    assert posture.score({})["score"] == 100 and posture.score({})["grade"] == "A"
    one_critical = 45 * (1 - math.exp(-15 / 45))
    assert posture.score({"critical": 1})["score"] == round(100 - one_critical) == 87
    p = posture.score({"critical": 3, "high": 12, "medium": 11, "low": 3})
    expected = 100 - sum(posture.penalty(s, n) for s, n in (("critical", 3), ("high", 12), ("medium", 11), ("low", 3)))
    assert p["score"] == round(expected) == 31 and p["grade"] == "F"
    assert p["breakdown"]["critical"]["penalty"] == round(posture.penalty("critical", 3), 2)


def test_posture_diminishing_returns_and_caps():
    from backend.security import posture

    scores = [posture.score({"high": n})["score"] for n in range(0, 40)]
    assert all(a >= b for a, b in zip(scores, scores[1:]))                      # monotonic
    drops = [a - b for a, b in zip(scores, scores[1:])]
    assert drops[0] >= drops[10] >= drops[30]                                    # diminishing
    assert posture.score({"low": 10_000})["score"] == 90                         # low alone never below 90
    assert posture.score({"critical": 10_000, "high": 10_000, "medium": 10_000, "low": 10_000})["score"] == 0
    assert posture.score({"medium": 1_000})["score"] == 85


def test_accepted_risk_counts_half():
    from backend.security import posture

    assert posture.score({"high": 0}, {"high": 2})["score"] == posture.score({"high": 1})["score"]


@pytest.mark.parametrize("value,grade", [(100, "A"), (90, "A"), (89, "B"), (80, "B"), (79, "C"), (70, "C"), (69, "D"),
                                         (60, "D"), (59, "F"), (0, "F"), (None, None)])
def test_grade_boundaries(value, grade):
    from backend.security import posture

    assert posture.grade(value) == grade


# ---------------------------------------------------------------------------------------------- compliance

def test_combine_never_passes_unknown():
    from backend.security.compliance import _combine

    assert _combine(["pass", "pass"]) == "pass"
    assert _combine(["pass", "unknown"]) == "partial"
    assert _combine(["unknown", "unknown"]) == "not_assessed" and _combine([]) == "not_assessed"
    assert _combine(["partial", "pass"]) == "partial"
    assert _combine(["fail", "pass", "unknown"]) == "fail"


def _controls(client) -> dict:
    body = client.get("/api/security/compliance", headers=V).json()
    return {(c["framework"], c["control_id"]): c for c in body["data"]["controls"]}, body


def test_compliance_on_the_synthetic_estate(client):
    controls, body = _controls(client)
    assert body["data"]["frameworks"] == ["SOC 2", "ISO 27001", "NIST 800-53", "HIPAA"]
    assert len(controls) == 18 and sum(body["data"]["summary"].values()) == 18
    expected = {("SOC 2", c) for c in ("CC6.1", "CC6.2", "CC6.3", "CC6.6", "CC7.2")} | \
        {("ISO 27001", c) for c in ("A.5.15", "A.5.16", "A.5.18", "A.8.2", "A.8.15")} | \
        {("NIST 800-53", c) for c in ("AC-2", "AC-5", "AC-6", "AU-6", "AU-9")} | \
        {("HIPAA", c) for c in ("164.308(a)(3)", "164.308(a)(4)", "164.312(b)")}
    assert set(controls) == expected
    cc61 = controls[("SOC 2", "CC6.1")]
    assert cc61["status"] == "fail" and "critical" in cc61["rationale"] and cc61["finding_ids"]
    # the app store is down in this test → audit chain cannot be verified → never a pass
    au9 = controls[("NIST 800-53", "AU-9")]
    assert au9["status"] == "not_assessed" and "could not be verified" in au9["rationale"]
    ac5 = controls[("NIST 800-53", "AC-5")]
    assert ac5["status"] == "fail"                                               # SoD violations are high
    assert all(c["status"] != "pass" or all(e["status"] == "pass" for e in c["elements"]) for c in controls.values())


def test_compliance_workflow_evidence_can_pass(client, monkeypatch):
    from backend.security import compliance

    ok = {"status": "pass", "detail": "ok"}
    for fn in ("_audit_chain", "_approvals", "_certification", "_monitoring"):
        monkeypatch.setattr(compliance, fn, lambda: dict(ok))
    controls, _ = _controls(client)
    assert controls[("NIST 800-53", "AU-9")]["status"] == "pass"
    # A.8.15 = audit chain + privilege-event telemetry (live in the synthetic coverage) → pass
    assert controls[("ISO 27001", "A.8.15")]["status"] == "pass"
    monkeypatch.setattr(compliance, "_certification", lambda: {"status": "partial", "detail": "no campaign closed in 90 days"})
    controls, _ = _controls(client)
    assert controls[("ISO 27001", "A.5.18")]["status"] in ("partial", "fail")
    assert "no campaign closed" in controls[("ISO 27001", "A.5.18")]["rationale"]


def test_compliance_not_available_telemetry_is_not_assessed_not_pass(client, monkeypatch):
    from backend.security import compliance

    monkeypatch.setattr(compliance, "CONTROLS", [("SOC 2", "CC6.6", "IdP only", (), (), (), ("idp_federation",))])
    controls, _ = _controls(client)
    c = controls[("SOC 2", "CC6.6")]
    assert c["status"] == "not_assessed" and "integration required" in c["rationale"]


# ---------------------------------------------------------------------------------------------- history vocabularies

@pytest.mark.parametrize("domain,expected", [
    ("uc", ["uc_grant", "ownership"]), ("workspace", ["workspace_acl"]), ("uc_grant", ["uc_grant"]),
    ("workspace_acl", ["workspace_acl"]), ("group_membership,admin", ["group_membership", "admin"]),
    (None, ["uc_grant", "ownership", "workspace_acl", "group_membership", "admin", "entitlement"])])
def test_diff_accepts_both_vocabularies(domain, expected):
    from backend.security import history

    assert history.diff_domains(domain) == expected


def test_diff_returns_the_perm_changes_vocabulary(client):
    d = client.get("/api/security/history/diff", params={"domain": "uc"}, headers=V).json()["data"]
    assert d["from_snapshot"] < d["to_snapshot"] and set(d["by_domain"]) == {"uc_grant", "ownership"}
    assert d["items"] and {i["domain"] for i in d["items"]} <= {"uc_grant", "ownership"}
    assert d["added"] == sum(v["added"] for v in d["by_domain"].values())
    bad = client.get("/api/security/history/diff", params={"domain": "nope"}, headers=V)
    assert bad.status_code == 400
    bad = client.get("/api/security/history/diff", params={"from_snapshot": "yesterday"}, headers=V)
    assert bad.status_code == 400 and bad.json()["code"] == "invalid_snapshot"
    adm = client.get("/api/security/history/diff", params={"domain": "admin", "from_snapshot": "20261101000000",
                                                           "to_snapshot": "20261208060000"}, headers=V).json()["data"]
    assert {i["domain"] for i in adm["items"]} == {"admin"} and adm["added"] >= 1 and adm["removed"] >= 1


def test_snapshot_trends_use_counts_keys_and_nulls(client, monkeypatch):
    from backend.core import reader
    from backend.data import fixtures

    snaps = [dict(s) for s in fixtures.rows("perm_snapshots")]
    snaps[0]["counts"] = ('{"findings_critical": 3, "findings_high": 5, "findings_medium": 0, "findings_low": 1, '
                          '"findings_total": 9, "workspace_admins": 12, "privileged_identities": 40}')
    orig = fixtures.rows
    monkeypatch.setattr(fixtures, "rows", lambda t: snaps if t == "perm_snapshots" else orig(t))
    reader.reset()
    d = client.get("/api/security/overview", headers=V).json()["data"]
    last = d["findings_trend"][-1]
    assert (last["critical"], last["high"], last["medium"], last["low"], last["total"]) == (3, 5, 0, 1, 9)
    assert d["privileged_trend"][-1]["workspace_admins"] == 12 and d["privileged_trend"][-1]["privileged"] == 40
    older = d["findings_trend"][0]
    assert older["critical"] is None and older["total"] == 22 and d["privileged_trend"][0]["workspace_admins"] is None


def test_compliance_counts_are_exact_beyond_the_sample(client, monkeypatch):
    """1 200 critical findings + 5 medium LEAST_PRIVILEGE ones: the 1 000-row id sample is all critical, yet the
    least-privilege evidence still counts its 5 (a capped list would have reported a false pass)."""
    import sys
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from security_testkit import custom_estate, use_estate

    from backend.core import reader
    from backend.data import fixtures

    base = dict(fixtures.rows("risk_findings")[0])
    rows = [dict(base, finding_id=f"c{i:05d}", rule_id="SEC-UC-001", category="EXCESSIVE_ACCESS", severity="critical",
                 is_sandbox=False) for i in range(1200)]
    rows += [dict(base, finding_id=f"m{i:05d}", rule_id="SEC-UC-003", category="LEAST_PRIVILEGE", severity="medium",
                  is_sandbox=False) for i in range(5)]
    est = custom_estate()
    est["risk_findings"] = rows
    est["coverage"] = [r for r in fixtures.rows("coverage")]
    use_estate(monkeypatch, est)
    reader.force_tier("synthetic")
    body = client.get("/api/security/compliance", headers=V).json()
    controls = {(c["framework"], c["control_id"]): c for c in body["data"]["controls"]}
    a518 = controls[("ISO 27001", "A.5.18")]                      # DORMANT_PRIVILEGED + LEAST_PRIVILEGE
    assert a518["evidence"]["open_findings"]["medium"] == 5 and a518["status"] != "pass"
    assert controls[("SOC 2", "CC6.1")]["evidence"]["open_findings"]["critical"] == 1200
    assert body["data"]["finding_ids_sample"] == 1000 and body["data"]["findings_considered"] >= 1205
