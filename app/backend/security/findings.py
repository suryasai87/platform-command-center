"""Findings: collector ``risk_findings`` + the app's SoD findings, overlaid with ``pcc.finding_state``.

Paging is exact across both sources: SQL returns the first ``offset + limit`` collector rows in the requested order,
the (small) SoD list is filtered in Python with the same predicates, the two are merge-sorted and sliced. Status
filtering uses the overlay as id lists (``finding_state`` is small), so it works on every tier.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from backend.core import catalog, reader
from backend.core.errors import BadRequest
from backend.core.jsonutil import loads, parse_ts
from backend.security import sod, sqlq, state
from backend.security.common import SEVERITIES, merge_facets, normalize_path, with_notes
from backend.security.sqlq import And, Eq, In, Not, Order, Search

TABLE = "risk_findings"
CATEGORIES = ("ADMIN_SPRAWL", "PRIVILEGE_ESCALATION", "EXCESSIVE_ACCESS", "ORPHANED_IDENTITY", "DORMANT_PRIVILEGED",
              "SOD_VIOLATION", "LEAST_PRIVILEGE", "SENSITIVE_EXPOSURE", "CONFIG_RISK")
SEARCH_COLS = ("title", "principal_name", "securable", "rule_id", "privilege")
FACETS = ("category", "severity")
SORTS = {
    "severity": [Order("severity", rank=sqlq.SEVERITY_RANK), Order("last_seen_at", True), Order("finding_id")],
    "last_seen_at": [Order("last_seen_at"), Order("finding_id")],
    "first_seen_at": [Order("first_seen_at"), Order("finding_id")],
    "rule_id": [Order("rule_id"), Order("finding_id")],
    "category": [Order("category"), Order("severity", rank=sqlq.SEVERITY_RANK), Order("finding_id")],
    "principal_name": [Order("principal_name"), Order("finding_id")],
    "title": [Order("title"), Order("finding_id")],
}
MAX_WINDOW = 20_000
JSON_FIELDS = ("evidence", "remediation_params")


def decode(row: dict) -> dict:
    out = dict(row)
    out["permission_path"] = normalize_path(row.get("permission_path"))
    for f in JSON_FIELDS:
        if isinstance(out.get(f), str):
            out[f] = loads(out[f], out[f])
    out.setdefault("source", "collector")
    return out


def _csv(value: str | None, allowed: tuple[str, ...] | None = None, upper: bool = False) -> list[str]:
    vals = [v.strip() for v in (value or "").split(",") if v.strip()]
    vals = [v.upper() if upper else v.lower() if allowed is SEVERITIES else v for v in vals]
    if allowed is not None:
        bad = [v for v in vals if v not in allowed]
        if bad:
            raise BadRequest(f"unknown value(s) {bad} (one of {', '.join(allowed)})", code="invalid_filter")
    return vals


def build_cond(*, category: str | None = None, severity: str | None = None, rule_id: str | None = None,
               q: str | None = None, sandbox: bool | None = None, principal_key: str | None = None,
               securables: list[str] | None = None) -> sqlq.Cond:
    parts: list[sqlq.Cond] = []
    cats = _csv(category, CATEGORIES, upper=True)
    if cats:
        parts.append(In("category", cats))
    sevs = _csv(severity, SEVERITIES)
    if sevs:
        parts.append(In("severity", sevs))
    rules = _csv(rule_id)
    if rules:
        parts.append(In("rule_id", rules))
    if q and q.strip():
        parts.append(Search(SEARCH_COLS, q.strip()[:200]))
    if sandbox is not None:
        parts.append(Eq("is_sandbox", bool(sandbox)))
    if principal_key:
        parts.append(Eq("principal_key", principal_key))
    if securables is not None:
        parts.append(In("securable", securables))
    return And(*parts)


def _status_cond(states: dict[str, dict], wanted: set[str] | None) -> sqlq.Cond | None:
    if wanted is None:
        return None
    mode, ids = state.status_filter(states, wanted)
    if mode == "exclude":
        return Not(In("finding_id", ids)) if ids else None
    return In("finding_id", ids)


def _sod_findings(base: reader.ReadResult, principal_key: str | None = None) -> tuple[list[dict], list[str]]:
    viols, _caps, notes = sod.evaluate(base, principal_key)
    return [sod.as_finding(v) for v in viols], notes


def _sod_matches(f: dict, cond: sqlq.Cond, types: dict[str, str]) -> bool:
    return cond.match(f, types)


def prefetch(principal_key: str | None = None) -> dict:
    """The inputs every findings view needs before it can build its SQL — loaded CONCURRENTLY: the workflow
    overlay (finding states) and the SoD engine (rules, capabilities, broad-group sizes)."""
    out = reader.parallel({"states": state.load_states, "sod": lambda: sod.evaluate(None, principal_key)})
    states, state_note = out["states"]
    viols, caps, sod_notes = out["sod"]
    return {"states": states, "state_note": state_note, "sod": [sod.as_finding(v) for v in viols], "caps": caps,
            "sod_notes": sod_notes}


def list_findings(*, category: str | None = None, severity: str | None = None, status: str | None = None,
                  rule_id: str | None = None, q: str | None = None, sandbox: bool | None = None,
                  limit: int = 100, offset: int = 0, sort: str | None = None,
                  principal_key: str | None = None, pre: dict | None = None) -> tuple[dict, reader.ReadResult]:
    limit, offset = sqlq.clamp_limit(limit), sqlq.clamp_offset(offset)
    wanted = state.parse_statuses(status)
    order = sqlq.parse_sort(sort, SORTS, "severity")
    pre = pre or prefetch(principal_key)
    states, state_note = pre["states"], pre["state_note"]
    base_cond = build_cond(category=category, severity=severity, rule_id=rule_id, q=q, sandbox=sandbox,
                           principal_key=principal_key)
    status_cond = _status_cond(states, wanted)
    cond = And(base_cond, status_cond)
    window = min(offset + limit, MAX_WINDOW)
    state_ids = sorted(states)
    out = reader.parallel({
        "rows": lambda: sqlq.select("findings.page", TABLE, cond=cond, order=order, limit=window),
        "counts": lambda: sqlq.counts("findings.page", TABLE, cond=cond, facets=FACETS),
        "base_total": lambda: sqlq.counts("findings.base", TABLE, cond=base_cond),
        "triaged": lambda: sqlq.select("findings.triaged", TABLE, cond=And(base_cond, In("finding_id", state_ids)),
                                       columns=["finding_id"], limit=len(state_ids) or 1) if state_ids else None,
    })
    rows_res: reader.ReadResult = out["rows"]
    total, facets, counts_res = out["counts"]
    base_total = out["base_total"][0]
    res = reader.combine(rows_res, counts_res)
    res.table = TABLE

    # SoD findings (same predicates, evaluated in Python) — never synthetic ones in a live view
    types = dict(catalog.spec(TABLE).columns)
    sod_all, sod_note = sod.align_sod(rows_res, pre["caps"], pre["sod"])
    if principal_key:
        sod_all = [f for f in sod_all if f["principal_key"] == principal_key]
    sod_base = [f for f in sod_all if _sod_matches(f, base_cond, types)]
    sod_rows = [f for f in sod_base if status_cond is None or _sod_matches(f, status_cond, types)]

    # status facet (computed without the status filter): triaged collector ids + SoD findings
    status_facet: dict[str, int] = {}
    triaged_ids = [r["finding_id"] for r in (out["triaged"].rows if out["triaged"] is not None else [])]
    open_n = base_total
    for fid in triaged_ids:
        st = state.state_of(states, fid)["status"]
        if st != "open":
            status_facet[st] = status_facet.get(st, 0) + 1
            open_n -= 1
    status_facet["open"] = max(0, open_n)
    for f in sod_base:
        st = state.state_of(states, f["finding_id"])["status"]
        status_facet[st] = status_facet.get(st, 0) + 1

    merged = sqlq.sort_rows([decode(r) for r in rows_res.rows] + sod_rows, order)[offset: offset + limit]
    state.attach(merged, states)
    facets = merge_facets(facets, {"category": _count(sod_rows, "category"), "severity": _count(sod_rows, "severity")})
    facets["status"] = status_facet
    data = {"items": merged, "total": total + len(sod_rows), "facets": facets,
            "status_filter": sorted(wanted) if wanted is not None else "all"}
    return data, with_notes(res, state_note, sod_note, *pre["sod_notes"])


def _count(rows: list[dict], col: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        v = str(r.get(col))
        out[v] = out.get(v, 0) + 1
    return out


def find(finding_id: str) -> tuple[dict | None, reader.ReadResult]:
    """One finding by id (collector row, else an SoD finding) — (row | None, the read it came from)."""
    res = reader.read_table(TABLE, where={"finding_id": finding_id}, limit=1)
    if res.rows:
        return decode(res.rows[0]), res
    viols, caps, _notes = sod.evaluate(None)
    for v in viols:
        if v["finding_id"] == finding_id:
            return sod.as_finding(v), caps
    return None, res


# ---------------------------------------------------------------------------------------------- summaries

def open_summary(include_top: int = 5, pre: dict | None = None) -> tuple[dict, reader.ReadResult]:
    """Counts of OPEN findings (effective status ∈ open / in_review / remediating) by severity and category, plus
    the posture inputs (accepted risk counted separately), sandbox findings split out and the top findings.
    Two concurrent rounds: (states ∥ SoD ∥ counts by severity × category) → (triaged rows ∥ top page)."""
    first = reader.parallel({
        "pre": (lambda: pre) if pre is not None else prefetch,
        "agg": lambda: reader.aggregate(TABLE, group_by=["severity", "category", "is_sandbox"],
                                        measures={"n": ("count", "*")}),
    })
    pre, agg = first["pre"], first["agg"]
    states, state_note = pre["states"], pre["state_note"]
    triaged = sorted(states)
    second = reader.parallel({
        "tri": lambda: reader.read_table(TABLE, where={"finding_id": triaged},
                                         columns=["finding_id", "severity", "category", "is_sandbox"]) if triaged else None,
        "top": lambda: list_findings(sandbox=False, limit=include_top, sort="severity", pre=pre) if include_top else None,
    })
    tri = second["tri"]
    counts: dict[tuple[str, str, bool], int] = {}
    for r in agg.rows:
        k = (str(r.get("severity")), str(r.get("category")), bool(r.get("is_sandbox")))
        counts[k] = counts.get(k, 0) + int(r.get("n") or 0)
    accepted: dict[str, int] = {s: 0 for s in SEVERITIES}
    for r in (tri.rows if tri is not None else []):
        st = state.state_of(states, r["finding_id"])["status"]
        if st in state.ACTIVE:
            continue
        k = (str(r.get("severity")), str(r.get("category")), bool(r.get("is_sandbox")))
        counts[k] = max(0, counts.get(k, 0) - 1)
        if st == "accepted_risk" and not k[2]:
            accepted[k[0]] = accepted.get(k[0], 0) + 1
    sod_rows, sod_note = sod.align_sod(agg, pre["caps"], pre["sod"])
    sod_open = [f for f in sod_rows if state.state_of(states, f["finding_id"])["status"] in state.ACTIVE]
    for f in sod_rows:
        if state.state_of(states, f["finding_id"])["status"] == "accepted_risk":
            accepted[f["severity"]] = accepted.get(f["severity"], 0) + 1
    for f in sod_open:
        k = (f["severity"], "SOD_VIOLATION", False)
        counts[k] = counts.get(k, 0) + 1
    by_sev = {s: 0 for s in SEVERITIES}
    by_cat: dict[str, dict[str, int]] = {}
    sandbox = 0
    for (sev, cat, sbx), n in counts.items():
        if not n:
            continue
        if sbx:
            sandbox += n
            continue
        if sev in by_sev:
            by_sev[sev] += n
        c = by_cat.setdefault(cat, {s: 0 for s in SEVERITIES})
        if sev in c:
            c[sev] += n
    top = second["top"][0]["items"] if second["top"] is not None else []
    res = reader.combine(agg, *(x for x in (tri,) if x is not None))
    res.table = TABLE
    summary = {
        "open_by_severity": by_sev,
        "accepted_by_severity": accepted,
        "by_category": [{"category": c, **v} for c, v in sorted(by_cat.items())],
        "sandbox_open": sandbox,
        "sod_violations": len(sod_open),
        "sod_violations_total": len(sod_rows),
        "orphaned_identities": sum(v for (s, c, b), v in counts.items() if c == "ORPHANED_IDENTITY" and not b),
        "sensitive_exposures": sum(v for (s, c, b), v in counts.items() if c == "SENSITIVE_EXPOSURE" and not b),
        "top": top,
    }
    return summary, with_notes(res, state_note, sod_note, *pre["sod_notes"])


def validate_expiry(status: str, expires_at: Any) -> dt.datetime | None:
    if expires_at in (None, ""):
        return None
    if status != "accepted_risk":
        raise BadRequest("expires_at only applies to accepted_risk", code="invalid_expiry")
    ts = parse_ts(expires_at)
    if ts is None:
        raise BadRequest("expires_at must be an ISO-8601 timestamp", code="invalid_expiry")
    ts = ts.replace(tzinfo=dt.timezone.utc)
    now = dt.datetime.now(dt.timezone.utc)
    if ts <= now:
        raise BadRequest("expires_at must be in the future", code="invalid_expiry")
    if ts > now + dt.timedelta(days=366):
        raise BadRequest("accepted risk must be re-reviewed within a year (expires_at ≤ 365 days)", code="invalid_expiry")
    return ts
