"""``/api/overview/security`` (executive) and ``/api/security/overview`` (the security landing page)."""
from __future__ import annotations

from typing import Any

from backend.core import reader
from backend.core.jsonutil import loads
from backend.security import findings, posture
from backend.security.common import SEVERITIES, aligned, dormant_threshold, with_notes

OPEN_ALERT_STATES = ("open", "acknowledged", "in_review", "remediating")


def _app_counts() -> reader.ReadResult:
    """Open security alerts by severity + pending approvals from the app store (``pcc``)."""
    pg = ("SELECT 'alert' AS kind, severity AS k, count(*) AS n FROM alert WHERE category = 'security' "
          "AND status IN ('open', 'acknowledged', 'in_review', 'remediating') GROUP BY severity "
          "UNION ALL SELECT 'pending', 'pending_approval', count(*) FROM remediation_request "
          "WHERE status = 'pending_approval'")
    return reader.read_sql("sec.overview.app", pg_sql=pg, wh_sql=None, fixture=[])


def _admins() -> reader.ReadResult:
    return reader.aggregate("principals", group_by=["principal_type", "is_workspace_admin", "is_metastore_admin",
                                                    "is_account_admin"], measures={"n": ("count", "*")})


def _privileged() -> reader.ReadResult:
    return reader.aggregate("privileged_identities", group_by=["principal_key", "principal_type", "is_sandbox"],
                            measures={"dormant": ("min", "dormant_days"), "n": ("count", "*")})


def _broad() -> tuple[reader.ReadResult, reader.ReadResult]:
    uc = reader.aggregate("uc_grants", group_by=[], measures={"n": ("count", "*")},
                          where={"is_broad_grantee": True, "is_sensitive": True, "inherited_from": None})
    ws = reader.aggregate("workspace_acls", group_by=[], measures={"n": ("count", "*")},
                          where={"is_broad_grantee": True, "is_sensitive": True, "inherited": False})
    return uc, ws


def _snapshots(limit: int) -> reader.ReadResult:
    return reader.read_table("perm_snapshots", order_by="collected_at desc", limit=limit)


def _last_event() -> reader.ReadResult:
    return reader.aggregate("privilege_events", group_by=[], measures={"last": ("max", "event_time")})


def _n(rows: list[dict]) -> int:
    return int(rows[0].get("n") or 0) if rows else 0


def executive() -> tuple[dict, reader.ReadResult]:
    data, res, _summary = _executive()
    return data, res


def _executive() -> tuple[dict, reader.ReadResult, dict]:
    dormant_days = dormant_threshold()
    out = reader.parallel({
        "findings": lambda: findings.open_summary(include_top=5),   # 2 concurrent rounds inside
        "app": _app_counts,
        "admins": _admins,
        "privileged": _privileged,
        "broad": _broad,
        "snap": lambda: _snapshots(1),
        "event": _last_event,
    })
    summary, f_res = out["findings"]
    base = f_res
    notes: list[str | None] = []
    used: list[reader.ReadResult] = []

    def real(res: reader.ReadResult, what: str) -> list[dict]:
        rows, note = aligned(base, res, what)
        notes.append(note)
        if note is None:
            used.append(res)
        return rows

    adm_rows = real(out["admins"], "principals")
    adm: dict[str, Any] = {"workspace": 0, "metastore": None, "account": None, "service_principal_admins": 0,
                           "metastore_admin_groups": 0, "metastore_unknown": 0, "account_unknown": 0}
    for r in adm_rows:
        n = int(r.get("n") or 0)
        if r.get("principal_type") == "GROUP":
            if r.get("is_metastore_admin") is True:
                adm["metastore_admin_groups"] += n
            continue
        if r.get("is_workspace_admin"):
            adm["workspace"] += n
            if r.get("principal_type") == "SERVICE_PRINCIPAL":
                adm["service_principal_admins"] += n
        # unknown ≠ false: NULL means the membership could not be expanded (account group / account API)
        for col, key in (("is_metastore_admin", "metastore"), ("is_account_admin", "account")):
            v = r.get(col)
            if v is None:
                adm[f"{key}_unknown"] += n
            else:
                adm[key] = (adm[key] or 0) + (n if v else 0)
    if not adm_rows:
        adm = {"workspace": None, "metastore": None, "account": None, "service_principal_admins": None,
               "metastore_admin_groups": None, "metastore_unknown": None, "account_unknown": None}

    priv_rows = [r for r in real(out["privileged"], "privileged_identities") if not r.get("is_sandbox")]
    principals_priv: dict[str, dict] = {}
    for r in priv_rows:
        k = r["principal_key"]
        p = principals_priv.setdefault(k, {"type": r.get("principal_type"), "dormant": None})
        d = r.get("dormant")
        if d is not None:
            p["dormant"] = d if p["dormant"] is None else min(p["dormant"], d)
    dormant_priv = sum(1 for p in principals_priv.values()
                       if p["type"] != "GROUP" and (p["dormant"] is None or p["dormant"] >= dormant_days))

    uc_res, ws_res = out["broad"]
    broad = _n(real(uc_res, "uc_grants")) + _n(real(ws_res, "workspace_acls"))

    alerts = {s: 0 for s in SEVERITIES}
    pending = 0
    app_res: reader.ReadResult = out["app"]
    for r in app_res.rows:
        if r.get("kind") == "alert" and r.get("k") in alerts:
            alerts[r["k"]] = int(r.get("n") or 0)
        elif r.get("kind") == "pending":
            pending = int(r.get("n") or 0)
    if app_res.source != "lakebase":
        notes.append(f"app store (alerts, approvals) unavailable: {app_res.degraded_reason or 'no data'}")

    snap_rows = real(out["snap"], "perm_snapshots")
    ev_rows = real(out["event"], "privilege_events")
    p = posture.score(summary["open_by_severity"], summary["accepted_by_severity"])
    data: dict[str, Any] = {
        "posture_score": p["score"], "posture_grade": p["grade"], "posture_method": p["method"],
        "posture_breakdown": p["breakdown"],
        "open_alerts": alerts,
        "findings": summary["open_by_severity"],
        "accepted_risk": summary["accepted_by_severity"],
        "sandbox_findings": summary["sandbox_open"],
        "admins": adm,
        "privileged_identities": len(principals_priv),
        "dormant_privileged": dormant_priv,
        "dormant_threshold_days": dormant_days,
        "orphaned_identities": summary["orphaned_identities"],
        "broad_grants": broad,
        "sensitive_exposures": summary["sensitive_exposures"],
        "sod_violations": summary["sod_violations"],
        "pending_approvals": pending,
        "last_snapshot": ({"snapshot_id": snap_rows[0]["snapshot_id"], "collected_at": snap_rows[0]["collected_at"],
                           "status": snap_rows[0].get("status")} if snap_rows else None),
        "last_event_at": ev_rows[0].get("last") if ev_rows else None,
        "top_findings": summary["top"],
    }
    res = reader.combine(f_res, *used)
    return data, with_notes(res, *notes), summary


def security_page() -> tuple[dict, reader.ReadResult]:
    out = reader.parallel({
        "exec": _executive,
        "snaps": lambda: _snapshots(30),
        "coverage": lambda: reader.read_table("coverage", where={"domain": "security"}, order_by="source_key"),
    })
    data, res, summary = out["exec"]
    snaps = list(reversed(out["snaps"].rows))
    findings_trend, privileged_trend = [], []
    for s in snaps:
        counts = loads(s.get("counts"), {}) or {}
        by_sev = counts.get("findings_by_severity") if isinstance(counts.get("findings_by_severity"), dict) else {}

        def num(*keys: str, src: dict = counts) -> Any:
            for k in keys:
                if src.get(k) is not None:
                    return src[k]
            return None

        findings_trend.append({"snapshot_id": s["snapshot_id"], "collected_at": s["collected_at"],
                               **{sev: num(f"findings_{sev}") if num(f"findings_{sev}") is not None
                                  else by_sev.get(sev) for sev in SEVERITIES},
                               "total": num("findings_total", "findings")})
        privileged_trend.append({"snapshot_id": s["snapshot_id"], "collected_at": s["collected_at"],
                                 "workspace_admins": num("workspace_admins"),
                                 "privileged": num("privileged_identities")})
    cov_rows, cov_note = aligned(res, out["coverage"], "coverage")
    snap_rows, snap_note = aligned(res, out["snaps"], "perm_snapshots")
    if not snap_rows:
        findings_trend, privileged_trend = [], []
    data.update({"findings_by_category": summary["by_category"], "findings_trend": findings_trend,
                 "privileged_trend": privileged_trend, "coverage": cov_rows})
    used = [r for r, n in ((out["snaps"], snap_note), (out["coverage"], cov_note)) if n is None]
    return data, with_notes(reader.combine(res, *used), cov_note, snap_note)


def empty() -> dict:
    return {"posture_score": None, "posture_grade": None, "open_alerts": {s: 0 for s in SEVERITIES},
            "findings": {s: 0 for s in SEVERITIES},
            "admins": {"workspace": None, "metastore": None, "account": None, "service_principal_admins": None},
            "privileged_identities": None, "dormant_privileged": None, "orphaned_identities": None,
            "broad_grants": None, "sensitive_exposures": None, "sod_violations": None, "pending_approvals": None,
            "last_snapshot": None, "last_event_at": None, "top_findings": []}


def empty_page() -> dict:
    return {**empty(), "findings_by_category": [], "findings_trend": [], "privileged_trend": [], "coverage": []}
