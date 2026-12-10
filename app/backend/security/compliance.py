"""Compliance view: SOC 2 · ISO 27001:2022 · NIST 800-53 rev5 · HIPAA Security Rule controls evaluated from evidence.

Each control combines evidence ELEMENTS; every element is ``pass`` | ``partial`` | ``fail`` | ``unknown``:

* ``findings`` — open findings (status open / in_review / remediating, sandbox demo findings excluded) in the
  control's categories / rules: any critical or high → fail · only medium / low → partial · none → pass.
* ``approvals_enforced`` — ``pcc.approval_policy``: critical and high need ≥ 1 approver, no self-approval, no
  break-glass on critical, and the ``approval_sod_check`` trigger exists → pass, else fail.
* ``certification_90d`` — an access-certification campaign closed in the last 90 days → pass, else partial.
* ``audit_chain`` — ``core.audit.verify_chain()`` recomputes the hash chain → pass / fail.
* ``alert_monitoring`` — the alerts poller completed a cycle in the last 30 min → pass, else partial.
* ``telemetry:<source_key>`` — the ``coverage`` row: live → pass · partial → partial · not_available → unknown.

Control status = fail if any element fails; else partial if any element is partial or SOME elements are unknown;
pass only when every element passed; ``not_assessed`` when every element is unknown. Unknown never becomes pass.
"""
from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from typing import Any

from backend.core import lakebase, reader
from backend.security import findings, sod, state
from backend.security.common import SEVERITIES, aligned, with_notes

log = logging.getLogger("pcc.security.compliance")

FRAMEWORKS = ["SOC 2", "ISO 27001", "NIST 800-53", "HIPAA"]

# (framework, control_id, title, categories, rule_ids, workflow elements, telemetry source keys)
CONTROLS: list[tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]] = [
    ("SOC 2", "CC6.1", "Logical access security over protected information assets",
     ("EXCESSIVE_ACCESS", "SENSITIVE_EXPOSURE"), (), (), ("uc_grants", "workspace_acls")),
    ("SOC 2", "CC6.2", "Registration, authorisation and removal of user access",
     ("ORPHANED_IDENTITY", "DORMANT_PRIVILEGED"), (), ("certification_90d",), ("scim_workspace", "activity")),
    ("SOC 2", "CC6.3", "Role-based access, least privilege and segregation of duties",
     ("LEAST_PRIVILEGE", "SOD_VIOLATION", "ADMIN_SPRAWL"), (), ("approvals_enforced", "certification_90d"),
     ("uc_grants",)),
    ("SOC 2", "CC6.6", "Logical access from outside the system boundary (tokens, federation, MFA)",
     ("CONFIG_RISK",), (), (), ("workspace_acls", "idp_federation")),
    ("SOC 2", "CC7.2", "Monitoring of system components for anomalies and privilege changes",
     ("PRIVILEGE_ESCALATION",), (), ("alert_monitoring",), ("audit_privilege_events",)),
    ("ISO 27001", "A.5.15", "Access control", ("EXCESSIVE_ACCESS", "SENSITIVE_EXPOSURE"), (), (),
     ("uc_grants", "workspace_acls")),
    ("ISO 27001", "A.5.16", "Identity management", ("ORPHANED_IDENTITY",), (), (), ("scim_workspace",)),
    ("ISO 27001", "A.5.18", "Access rights (provisioning, review, removal)", ("DORMANT_PRIVILEGED", "LEAST_PRIVILEGE"),
     (), ("certification_90d",), ("activity",)),
    ("ISO 27001", "A.8.2", "Privileged access rights", ("ADMIN_SPRAWL", "PRIVILEGE_ESCALATION"),
     ("SEC-ADM-002", "SEC-ADM-003", "SEC-UC-004", "SEC-UC-007"), (), ("scim_workspace", "account_admins")),
    ("ISO 27001", "A.8.15", "Logging", (), (), ("audit_chain",), ("audit_privilege_events",)),
    ("NIST 800-53", "AC-2", "Account management", ("ORPHANED_IDENTITY", "DORMANT_PRIVILEGED"), (),
     ("certification_90d",), ("scim_workspace", "activity")),
    ("NIST 800-53", "AC-5", "Separation of duties", ("SOD_VIOLATION",), (), ("approvals_enforced",), ()),
    ("NIST 800-53", "AC-6", "Least privilege", ("LEAST_PRIVILEGE", "EXCESSIVE_ACCESS", "ADMIN_SPRAWL"), (), (),
     ("uc_grants", "workspace_acls")),
    ("NIST 800-53", "AU-6", "Audit record review, analysis and reporting", ("PRIVILEGE_ESCALATION",), (),
     ("alert_monitoring",), ("audit_privilege_events",)),
    ("NIST 800-53", "AU-9", "Protection of audit information", (), (), ("audit_chain",), ()),
    ("HIPAA", "164.308(a)(3)", "Workforce security (authorisation, clearance, termination)",
     ("ORPHANED_IDENTITY", "DORMANT_PRIVILEGED"), (), ("certification_90d",), ("scim_workspace",)),
    ("HIPAA", "164.308(a)(4)", "Information access management", ("SENSITIVE_EXPOSURE", "EXCESSIVE_ACCESS",
                                                                  "LEAST_PRIVILEGE"), (), ("approvals_enforced",),
     ("data_classification",)),
    ("HIPAA", "164.312(b)", "Audit controls", (), (), ("audit_chain",), ("audit_privilege_events",)),
]
_ORDER = {"fail": 0, "partial": 1, "pass": 2, "unknown": 3}

_chain_cache: dict[str, Any] = {"at": 0.0, "value": None}
_chain_lock = threading.Lock()
CHAIN_TTL_S = 60.0


def _audit_chain() -> dict:
    with _chain_lock:
        if time.time() - _chain_cache["at"] < CHAIN_TTL_S and _chain_cache["value"] is not None:
            return dict(_chain_cache["value"])
    from backend.core import audit

    try:
        v = audit.verify_chain()
        out = {"status": "pass" if v["ok"] else "fail", "checked": v["checked"], "first_bad_seq": v["first_bad_seq"],
               "verified_at": v["verified_at"],
               "detail": f"hash chain verified over {v['checked']} audit rows" if v["ok"]
               else f"audit chain broken at seq {v['first_bad_seq']}: {v['reason']}"}
    except Exception as exc:  # noqa: BLE001
        out = {"status": "unknown", "detail": f"audit chain could not be verified ({str(getattr(exc, 'detail', exc))[:120]})"}
    with _chain_lock:
        _chain_cache.update(at=time.time(), value=out)
    return dict(out)


def _approvals() -> dict:
    try:
        rows = {r["risk"]: r for r in lakebase.app_query(
            "SELECT risk, approvals_required, allow_break_glass, allow_self FROM approval_policy")}
        from backend.core import migrations

        missing = migrations.self_check(["approval_sod_check", "approval_request_approver_uq"])
    except Exception as exc:  # noqa: BLE001
        return {"status": "unknown", "detail": f"approval policy unavailable ({str(getattr(exc, 'detail', exc))[:120]})"}
    problems = []
    for risk in ("critical", "high"):
        r = rows.get(risk)
        if not r:
            problems.append(f"no {risk} approval policy")
            continue
        if int(r.get("approvals_required") or 0) < 1:
            problems.append(f"{risk} requests need no approver")
        if r.get("allow_self"):
            problems.append(f"{risk} requests may be self-approved")
    if rows.get("critical", {}).get("allow_break_glass"):
        problems.append("critical requests allow break-glass self-approval")
    if missing:
        problems.append(f"database guard(s) missing: {', '.join(missing)}")
    if problems:
        return {"status": "fail", "detail": "; ".join(problems), "policy": rows}
    return {"status": "pass", "policy": rows,
            "detail": "critical/high changes need a second approver (approver ≠ requester, enforced by a database trigger)"}


def _certification() -> dict:
    try:
        rows = lakebase.app_query(
            "SELECT count(*) FILTER (WHERE status = 'closed' AND updated_at >= now() - interval '90 days') AS closed_90d, "
            "count(*) FILTER (WHERE status = 'active') AS active FROM cert_campaign")
    except Exception as exc:  # noqa: BLE001
        return {"status": "unknown", "detail": f"certification campaigns unavailable ({str(getattr(exc, 'detail', exc))[:120]})"}
    closed = int(rows[0]["closed_90d"] or 0) if rows else 0
    active = int(rows[0]["active"] or 0) if rows else 0
    if closed:
        return {"status": "pass", "closed_90d": closed, "active": active,
                "detail": f"{closed} access-certification campaign(s) closed in the last 90 days"}
    return {"status": "partial", "closed_90d": 0, "active": active,
            "detail": "no access-certification campaign closed in the last 90 days"
                      + (f" ({active} active)" if active else "")}


def _monitoring() -> dict:
    try:
        rows = lakebase.app_query("SELECT max(last_ok_at) AS last_ok, max(last_run_at) AS last_run FROM poller_status")
    except Exception as exc:  # noqa: BLE001
        return {"status": "unknown", "detail": f"alerts poller status unavailable ({str(getattr(exc, 'detail', exc))[:120]})"}
    last_ok = rows[0].get("last_ok") if rows else None
    if last_ok is None:
        return {"status": "partial", "detail": "the near-real-time alerts poller has not completed a cycle yet",
                "last_ok_at": None}
    age = dt.datetime.now(dt.timezone.utc) - (last_ok if last_ok.tzinfo else last_ok.replace(tzinfo=dt.timezone.utc))
    from backend.core.jsonutil import iso_ts

    if age <= dt.timedelta(minutes=30):
        return {"status": "pass", "last_ok_at": iso_ts(last_ok), "detail": "alerts poller healthy (last cycle "
                f"{int(age.total_seconds() // 60)} min ago)"}
    return {"status": "partial", "last_ok_at": iso_ts(last_ok),
            "detail": f"alerts poller last succeeded {int(age.total_seconds() // 3600)} h ago"}


def _telemetry(cov: dict[str, dict], key: str) -> dict:
    row = cov.get(key)
    if row is None:
        return {"status": "unknown", "detail": f"coverage of {key} not reported"}
    st = row.get("status")
    label = row.get("label") or key
    if st == "live":
        return {"status": "pass", "detail": f"{label}: live"}
    if st == "partial":
        return {"status": "partial", "detail": f"{label}: partial — {row.get('detail') or ''}".strip(" —")}
    need = row.get("integration_required")
    return {"status": "unknown", "detail": f"{label}: not available" + (f" — integration required: {need}" if need else "")}


def _open_counts(pre: dict) -> tuple[dict[tuple[str, str, str], int], reader.ReadResult]:
    """EXACT open-finding counts by (category, rule_id, severity) — sandbox excluded, the workflow overlay applied,
    SoD findings added. (A capped list would under-count and could turn a control into a false pass.)"""
    states = pre["states"]
    triaged = sorted(states)
    out = reader.parallel({
        "agg": lambda: reader.aggregate("risk_findings", group_by=["category", "rule_id", "severity"],
                                        measures={"n": ("count", "*")}, where={"is_sandbox": False}),
        "tri": lambda: reader.read_table("risk_findings", where={"finding_id": triaged, "is_sandbox": False},
                                         columns=["finding_id", "category", "rule_id", "severity"]) if triaged else None,
    })
    agg = out["agg"]
    counts: dict[tuple[str, str, str], int] = {}
    for r in agg.rows:
        k = (str(r.get("category")), str(r.get("rule_id")), str(r.get("severity")))
        counts[k] = counts.get(k, 0) + int(r.get("n") or 0)
    for r in (out["tri"].rows if out["tri"] is not None else []):
        if state.state_of(states, r["finding_id"])["status"] not in state.ACTIVE:
            k = (str(r.get("category")), str(r.get("rule_id")), str(r.get("severity")))
            counts[k] = max(0, counts.get(k, 0) - 1)
    sod_rows, _note = sod.align_sod(agg, pre["caps"], pre["sod"])
    for f in sod_rows:
        if state.state_of(states, f["finding_id"])["status"] in state.ACTIVE:
            k = ("SOD_VIOLATION", f["rule_id"], str(f["severity"]))
            counts[k] = counts.get(k, 0) + 1
    return counts, agg


def evaluate() -> tuple[dict, reader.ReadResult]:
    pre = findings.prefetch()
    out = reader.parallel({
        "counts": lambda: _open_counts(pre),
        "sample": lambda: findings.list_findings(status="active", sandbox=False, limit=1000, sort="severity", pre=pre),
        "coverage": lambda: reader.read_table("coverage"),
        "approvals": _approvals,
        "certification": _certification,
        "chain": _audit_chain,
        "monitoring": _monitoring,
    })
    counts, agg_res = out["counts"]
    f_data, f_res = out["sample"]
    cov_rows, cov_note = aligned(agg_res, out["coverage"], "coverage")
    cov = {r["source_key"]: r for r in cov_rows}
    sample = f_data["items"]
    workflow = {"approvals_enforced": out["approvals"], "certification_90d": out["certification"],
                "audit_chain": out["chain"], "alert_monitoring": out["monitoring"]}
    controls = []
    for fw, cid, title, cats, rules, wf, tele in CONTROLS:
        elements: list[tuple[str, dict]] = []
        evidence: dict[str, Any] = {}
        ids: list[str] = []
        if cats or rules:
            hit = {k: n for k, n in counts.items() if n and (k[0] in cats or k[1] in rules)}
            by_sev = {sv: sum(n for k, n in hit.items() if k[2] == sv) for sv in SEVERITIES}
            evidence["open_findings"] = by_sev
            evidence["rules"] = sorted({k[1] for k in hit})
            ids = [f["finding_id"] for f in sample if f.get("category") in cats or f.get("rule_id") in rules][:50]
            if by_sev["critical"] or by_sev["high"]:
                el = {"status": "fail", "detail": _fmt_findings(by_sev, evidence["rules"])}
            elif by_sev["medium"] or by_sev["low"]:
                el = {"status": "partial", "detail": _fmt_findings(by_sev, evidence["rules"])}
            else:
                el = {"status": "pass", "detail": "no open findings in "
                      + ", ".join([c.lower().replace("_", " ") for c in cats] + list(rules))}
            elements.append(("findings", el))
        for w in wf:
            el = workflow[w]
            elements.append((w, el))
            evidence[w] = {k: v for k, v in el.items() if k not in ("detail", "policy")}
        for t in tele:
            el = _telemetry(cov, t)
            elements.append((f"telemetry:{t}", el))
            evidence.setdefault("telemetry", {})[t] = el["status"]
        status = _combine([e["status"] for _n, e in elements])
        rationale = "; ".join(e["detail"] for _n, e in sorted(elements, key=lambda x: _ORDER[x[1]["status"]])
                              if e.get("detail"))
        controls.append({"framework": fw, "control_id": cid, "title": title, "status": status,
                         "rationale": rationale, "evidence": evidence, "finding_ids": ids,
                         "elements": [{"element": n, "status": e["status"], "detail": e.get("detail")}
                                      for n, e in elements]})
    summary = {st: sum(1 for c in controls if c["status"] == st) for st in ("pass", "fail", "partial", "not_assessed")}
    data = {"frameworks": FRAMEWORKS, "controls": controls, "summary": summary,
            "method": "status = worst evidence element; unknown evidence never passes (see backend.security.compliance)",
            "findings_considered": sum(counts.values()), "finding_ids_sample": len(sample)}
    used = [agg_res, f_res] + ([out["coverage"]] if cov_note is None else [])
    return data, with_notes(reader.combine(*used), cov_note, pre["state_note"], *pre["sod_notes"])


def _combine(statuses: list[str]) -> str:
    if not statuses or all(s == "unknown" for s in statuses):
        return "not_assessed"
    if "fail" in statuses:
        return "fail"
    if "partial" in statuses or "unknown" in statuses:
        return "partial"
    return "pass"


def _fmt_findings(by_sev: dict[str, int], rules: list[str]) -> str:
    parts = [f"{n} {s}" for s, n in by_sev.items() if n]
    return f"open findings: {', '.join(parts)}" + (f" ({', '.join(rules[:8])}{'…' if len(rules) > 8 else ''})" if rules else "")


def empty() -> dict:
    return {"frameworks": FRAMEWORKS, "controls": [], "summary": {"pass": 0, "fail": 0, "partial": 0, "not_assessed": 0}}


__all__ = ["evaluate", "CONTROLS", "FRAMEWORKS"]
