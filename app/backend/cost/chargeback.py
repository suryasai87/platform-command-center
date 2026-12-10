"""Showback / chargeback by an organisational dimension + the labour estimate (``contracts/api.md`` → Cost).

* **direct** — billed cost (``cost_daily.billed_cost``) whose usage carries the dimension (tags + the
  ``pcc.cost_mapping`` overlay, exactly as the explorer); spend without it is reported as ``unattributed_billed``.
* **proportional** — the unattributed billed cost is spread over the keys by each key's share of the attributed
  billed cost of the month: ``allocated_shared_k = unattributed × direct_k / Σ direct``. Allocations are rounded to
  cents with the largest-remainder rule, so ``Σ total_k`` equals the month's billed total exactly. Basis of
  ``allocated_shared`` / ``total`` = **allocated** (the rule text is ``method``).
* **labour** — ``labor_activity.active_hours`` × ``pcc.rate_card`` hourly rate (basis **estimate**). Hours are
  per admin, so a labour column per key exists only for ``dimension=identity``. Ticket / support effort is not in
  any log → ``not_available`` (integration: ServiceNow / Jira).
"""
from __future__ import annotations

import csv
import datetime as dt
import io
import math
from typing import Any

from backend.core import audit, reader, writes
from backend.core.errors import BadRequest
from backend.core.reader import ReadResult
from backend.cost import dims as D
from backend.cost import engine, store
from backend.cost import mappings as mapping_mod
from backend.cost.basis import CHARGEBACK_COLUMNS, LABOR_COLUMNS, money, pct, rnd
from backend.cost.common import month_end, month_start, parse_month, with_notes

DIMENSIONS = ("business_unit", "department", "team", "project", "cost_center", "workspace", "identity")
ALLOCATIONS = ("direct", "proportional")
MAX_KEYS = 1000
ADMIN_ROLE_FALLBACK = {"workspace_admin": "platform_admin", "metastore_admin": "platform_admin"}
LABOR_METHOD = ("labor_activity.active_hours (distinct 15-minute buckets with hands-on admin / operations actions in "
                "the workspace audit log × 0.25 h; console / API time only) × pcc.rate_card hourly rate for the role")
SUPPORT_DEFAULT = "ServiceNow / Jira (ITSM ticket and support effort)"


def _cents_allocation(total_cents: int, weights: list[float]) -> list[int]:
    """Split ``total_cents`` proportionally to ``weights`` (largest remainder → the parts sum exactly)."""
    wsum = sum(weights)
    if total_cents == 0 or wsum <= 0:
        return [0] * len(weights)
    raw = [total_cents * w / wsum for w in weights]
    floors = [math.floor(x) for x in raw]
    rest = total_cents - sum(floors)
    order = sorted(range(len(raw)), key=lambda i: (-(raw[i] - floors[i]), i))
    for i in order[:rest]:
        floors[i] += 1
    return floors


def _month_window(month: str | None, today: dt.date) -> tuple[dt.date, dt.date]:
    ms = parse_month(month, today)
    if ms > month_start(today):
        raise BadRequest("month is in the future", code="bad_month")
    return ms, min(month_end(ms), today)


def _rate_for(role: str | None, rates: dict[str, dict]) -> tuple[float | None, str | None]:
    if role and role in rates:
        return float(rates[role]["hourly_rate_usd"]), role
    fb = ADMIN_ROLE_FALLBACK.get(role or "")
    if fb and fb in rates:
        return float(rates[fb]["hourly_rate_usd"]), fb
    return None, None


def labor_rows(month_s: str) -> tuple[list[dict], ReadResult, store.AppRead]:
    got = reader.parallel({"rows": lambda: reader.read_table("labor_activity", where={"month": month_s}),
                           "rates": mapping_mod.rate_rows})
    res, rate_read = got["rows"], got["rates"]
    rates = {r["role"]: r for r in rate_read.rows}
    rows = []
    for r in res.rows:
        rate, rate_role = _rate_for(r.get("role"), rates)
        hours = r.get("active_hours")
        rows.append({"principal_key": r.get("principal_key"), "principal_name": r.get("principal_name"),
                     "role": r.get("role"), "active_hours": rnd(hours), "action_count": r.get("action_count"),
                     "rate": rnd(rate), "rate_role": rate_role,
                     "estimate": rnd(float(hours) * rate) if hours is not None and rate is not None else None})
    rows.sort(key=lambda x: (x["estimate"] is None, -(x["estimate"] or 0.0), x["principal_name"] or ""))
    return rows, res, rate_read


def _support(cov: ReadResult) -> dict:
    row = next((r for r in cov.rows if r.get("source_key") == "itsm"), None)
    return {"status": (row or {}).get("status") or "not_available",
            "integration_required": (row or {}).get("integration_required") or SUPPORT_DEFAULT,
            "detail": (row or {}).get("detail") or "ticket / support effort is not in any Databricks log"}


def labor(today: dt.date, month: str | None) -> tuple[dict, ReadResult, ReadResult]:
    ms, _ = _month_window(month, today)
    month_s = ms.isoformat()[:7]
    got = reader.parallel({
        "rows": lambda: labor_rows(month_s),
        "coverage": lambda: reader.read_table("coverage", where={"source_key": "itsm"}),
        "months": lambda: reader.aggregate("labor_activity", group_by=["month"],
                                           measures={"hours": ("sum", "active_hours")}),
    })
    rows, res, rate_read = got["rows"]
    total = sum(r["estimate"] for r in rows if r["estimate"] is not None)
    missing_rate = sorted({r["role"] for r in rows if r["rate"] is None and r["role"]})
    data = {"month": month_s, "rows": rows, "total": rnd(total),
            "total_money": money(total, "estimate", LABOR_METHOD), "hours": rnd(sum(r["active_hours"] or 0 for r in rows)),
            "basis": "estimate", "method": LABOR_METHOD, "column_basis": dict(LABOR_COLUMNS),
            "rates": rate_read.rows, "roles_without_rate": missing_rate,
            "months": sorted((r["month"] for r in got["months"].rows if r.get("month")), reverse=True),
            "support_effort": _support(got["coverage"])}
    return data, with_notes(reader.combine(res, got["coverage"], got["months"]), store.notes(rate_read)), res


def chargeback(today: dt.date, *, dimension: str, month: str | None, allocation: str,
               labour: bool = False) -> tuple[dict, ReadResult, ReadResult]:
    if dimension not in DIMENSIONS:
        raise BadRequest(f"dimension must be one of {', '.join(DIMENSIONS)}", code="bad_dimension")
    if allocation not in ALLOCATIONS:
        raise BadRequest("allocation must be direct or proportional", code="bad_allocation")
    dm = D.dim(dimension)
    ms, hi = _month_window(month, today)
    month_s = ms.isoformat()[:7]
    if dm.tag:
        m, mread = mapping_mod.current()
    else:
        m, mread = D.Mappings(), None
    fns: dict[str, Any] = {"rows": lambda: engine.explore_rows(dimension, cur_from=ms, to=hi, prev_from=ms, filters={},
                                                               mappings=m, basis="billed", limit=MAX_KEYS)}
    if labour:
        fns["labor"] = lambda: labor_rows(month_s)
    got = reader.parallel(fns)
    res: ReadResult = got["rows"]
    first = res.rows[0] if res.rows else {}
    grand = float(first.get("tot_billed") or 0.0)
    null_row = next((r for r in res.rows if r.get("key") is None), None)
    unattributed = float((null_row or {}).get("cur_billed") or 0.0)
    keyed = [r for r in res.rows if r.get("key") is not None][:MAX_KEYS]
    shown_direct = sum(float(r.get("cur_billed") or 0.0) for r in keyed)
    rest_direct = max(0.0, grand - unattributed - shown_direct)
    parts = [{"key": r["key"], "label": r.get("label") or r["key"], "direct": float(r.get("cur_billed") or 0.0)}
             for r in keyed]
    if rest_direct > 0.005:
        n_rest = int(first.get("n_keys") or 0) - len(keyed) - (1 if null_row else 0)
        parts.append({"key": "__rest__", "label": f"{max(n_rest, 1)} more keys", "direct": rest_direct})

    # cents arithmetic so Σ total == the month's billed total exactly
    grand_c = round(grand * 100)
    un_c = round(unattributed * 100)
    direct_c = [round(p["direct"] * 100) for p in parts]
    drift = (grand_c - un_c) - sum(direct_c)
    if direct_c and drift:
        idx = max(range(len(direct_c)), key=lambda i: direct_c[i])
        direct_c[idx] += drift
    if allocation == "proportional" and sum(direct_c) > 0:
        alloc_c = _cents_allocation(un_c, [float(c) for c in direct_c])
        remaining_un_c = 0
        method = (f"proportional: the month's unattributed billed cost (${un_c / 100:,.2f}, usage without a "
                  f"{dm.title.lower()}) is allocated to each {dm.title.lower()} by its share of the attributed billed "
                  f"cost in {month_s} — allocated_shared = unattributed × direct / Σ direct (cents, largest remainder)")
    else:
        alloc_c = [0] * len(parts)
        remaining_un_c = un_c
        method = (f"direct: billed cost (system.billing.cost effective_cost) attributed by {dm.title.lower()} in "
                  f"{month_s}; unattributed spend is shown separately, not allocated")
        if allocation == "proportional":
            method += " (nothing attributed this month, so nothing could be allocated)"
    if dm.tag:
        method += f"; {m.describe()}"

    labour_by_key: dict[str, float] = {}
    labor_reads: list[ReadResult] = []
    labour_info: dict[str, Any] | None = None
    if labour:
        lrows, lres, rate_read = got["labor"]
        labor_reads.append(lres)
        for r in lrows:
            key = (r.get("principal_key") or "").partition(":")[2] or r.get("principal_name")
            if r.get("estimate") is not None and key:
                labour_by_key[key.lower()] = labour_by_key.get(key.lower(), 0.0) + r["estimate"]
        labour_total = sum(labour_by_key.values())
        labour_info = {"total": money(labour_total, "estimate", LABOR_METHOD), "method": LABOR_METHOD,
                       "per_key": dimension == "identity",
                       "detail": None if dimension == "identity" else
                       f"labour hours are recorded per admin, not per {dm.title.lower()} — shown as a month total only "
                       "(group by identity for a per-person column)",
                       "rates_store": {"ok": rate_read.ok, "error": rate_read.error}}

    rows = []
    for p, dc, ac in zip(parts, direct_c, alloc_c):
        total_c = dc + ac
        row = {"key": p["key"], "label": p["label"], "direct_billed": dc / 100, "allocated_shared": ac / 100,
               "total": total_c / 100, "share_pct": pct(total_c, grand_c)}
        if labour and dimension == "identity":
            est = labour_by_key.get(str(p["key"]).lower())
            row["labour_estimate"] = rnd(est) if est is not None else None
        rows.append(row)
    rows.sort(key=lambda r: (r["key"] == "__rest__", -r["total"]))
    data = {"month": month_s, "from": ms.isoformat(), "to": hi.isoformat(), "dimension": dimension,
            "allocation": allocation, "rows": rows, "unattributed_billed": rnd(remaining_un_c / 100),
            "unattributed_before_allocation": rnd(un_c / 100),
            "unattributed_share_pct": pct(un_c, grand_c) or 0.0,
            "total": {"billed": money(grand_c / 100, "billed", "Σ cost_daily.billed_cost for the month"),
                      "allocated": money(sum(alloc_c) / 100, "allocated", method) if allocation == "proportional" else None},
            "method": method, "column_basis": dict(CHARGEBACK_COLUMNS), "labour": labour_info,
            "check": {"rows_total": round(sum(dc + ac for dc, ac in zip(direct_c, alloc_c)) / 100 + remaining_un_c / 100, 2),
                      "billed_total": round(grand_c / 100, 2)}}
    res_all = with_notes(reader.combine(res, *labor_reads), store.notes(mread))
    return data, res_all, res


# ---------------------------------------------------------------------------------------------- CSV export

CSV_HEADER = ["month", "dimension", "allocation", "key", "label", "direct_billed_usd (billed)",
              "allocated_shared_usd (allocated)", "total_usd (billed + allocated)", "share_pct",
              "labour_estimate_usd (estimate)"]


def to_csv(data: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_HEADER)
    for r in data["rows"]:
        w.writerow([data["month"], data["dimension"], data["allocation"], r["key"], r["label"], f"{r['direct_billed']:.2f}",
                    f"{r['allocated_shared']:.2f}", f"{r['total']:.2f}", "" if r["share_pct"] is None else r["share_pct"],
                    "" if r.get("labour_estimate") is None else f"{r['labour_estimate']:.2f}"])
    if data.get("unattributed_billed"):
        w.writerow([data["month"], data["dimension"], data["allocation"], D.UNATTRIBUTED_KEY, "Unattributed",
                    f"{data['unattributed_billed']:.2f}", "0.00", f"{data['unattributed_billed']:.2f}",
                    data.get("unattributed_share_pct"), ""])
    w.writerow([])
    w.writerow(["# method", data["method"]])
    w.writerow(["# basis", "billed = system.billing.cost effective_cost; allocated = spread by the rule above; "
                           "labour = estimate (labor_activity hours × pcc.rate_card)"])
    return buf.getvalue()


def log_export(user: Any, kind: str, filters: dict, row_count: int, request: Any = None) -> str:
    """Record the export in ``pcc.export_log`` + the audit chain (one transaction). 503 when it cannot be logged."""
    from psycopg.types.json import Jsonb

    writes.guard_write(user)
    with writes.transaction() as conn:
        r = conn.execute("INSERT INTO export_log (actor, kind, filters, row_count) VALUES (%s, %s, %s, %s) "
                         "RETURNING export_id", (user.email, kind, Jsonb(filters), row_count)).fetchone()
        audit.record(user.email, "export.csv", "export", r[0], {"kind": kind, "filters": filters, "row_count": row_count},
                     request=request, conn=conn)
    return r[0]
