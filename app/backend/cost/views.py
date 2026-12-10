"""Read views of the cost API (``contracts/api.md`` → Executive overview, Cost). Each returns
``(data, combined ReadResult, primary cost ReadResult)`` for ``common.anchored`` + ``reader.safe_read``."""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Any, Mapping, Sequence

from backend.core import reader
from backend.core.errors import BadRequest
from backend.core.jsonutil import parse_date
from backend.core.reader import ReadResult
from backend.cost import budgets, engine, recs, store
from backend.cost import dims as D
from backend.cost import mappings as mapping_mod
from backend.cost.basis import (
    ANOMALY_COLUMNS,
    BASIS_LEGEND,
    BILLED_METHOD,
    EXPLORE_COLUMNS,
    FORECAST_COLUMNS,
    HOURLY_COLUMNS,
    INVENTORY_COLUMNS,
    JOB_COLUMNS,
    LIST_METHOD,
    PROVISIONING_COLUMNS,
    QUERY_COLUMNS,
    delta_pct,
    money,
    pct,
    rnd,
)
from backend.cost.common import (
    clamp_limit,
    clamp_offset,
    decode_json,
    facets,
    month_end,
    month_start,
    page,
    prev_month_start,
    severity_key,
    sort_rows,
    text_match,
    window,
    with_notes,
)

ANOMALY_OPEN_DAYS = 7
ANOMALY_TREND_DAYS = 20
CLOSED_ALERT_STATUSES = ("remediated", "dismissed", "false_positive")
CLOUD_INFRA_DEFAULT = "AWS CUR / Azure Cost Management export"


# ---------------------------------------------------------------------------------------------- helpers

def _by_day(res: ReadResult, key_col: str | None = None) -> dict[Any, dict[dt.date, list[float]]]:
    """bucket rows → {key: {date: [billed, list]}}."""
    out: dict[Any, dict[dt.date, list[float]]] = defaultdict(lambda: defaultdict(lambda: [0.0, 0.0]))
    for r in res.rows:
        d = parse_date(r.get("bucket"))
        if d is None:
            continue
        acc = out[r.get(key_col) if key_col else None][d]
        acc[0] += float(r.get("billed_cost") or 0.0)
        acc[1] += float(r.get("list_cost") or 0.0)
    return out


def _sum_window(series: Mapping[dt.date, list[float]], lo: dt.date, hi: dt.date) -> tuple[float, float]:
    b = sum(v[0] for d, v in series.items() if lo <= d <= hi)
    lst = sum(v[1] for d, v in series.items() if lo <= d <= hi)
    return b, lst


def _sp_labels() -> tuple[dict[str, str], ReadResult]:
    """Display names of service principals (billing identities are application ids). A label lookup, not data:
    served from Lakebase only (never a slow warehouse round trip) and kept out of the envelope's source."""
    from contextlib import nullcontext

    synthetic = reader.pinned_tier() == "synthetic"
    with nullcontext() if synthetic else reader.tier_override("lakebase"):
        res = reader.read_table("principals", columns=["application_id", "display_name", "name"],
                                where={"principal_type": "SERVICE_PRINCIPAL"})
    if res.source != ("synthetic" if synthetic else "lakebase"):
        return {}, res
    labels = {}
    for r in res.rows:
        if r.get("application_id"):
            labels[r["application_id"]] = r.get("display_name") or r.get("name") or r["application_id"]
    return labels, res


def cloud_infra(cov: ReadResult) -> dict:
    row = next((r for r in cov.rows if r.get("source_key") == "cloud_infra_cost"), None)
    if row is None:
        return {"status": "not_available", "integration_required": CLOUD_INFRA_DEFAULT,
                "detail": "no coverage row for cloud infrastructure cost yet — treated as not available"}
    return {"status": row.get("status"), "integration_required": row.get("integration_required"),
            "detail": row.get("detail"), "last_collected_at": row.get("last_collected_at")}


def _cost_alerts() -> tuple[dict[str, dict], store.AppRead]:
    """``{dedupe_key: {alert_id, status}}`` of recent cost alerts (from the shared overlay read)."""
    read = store.state_part("alert")
    return {r["dedupe_key"]: r for r in read.rows if r.get("dedupe_key")}, read


def _mappings_if(needed: bool):
    """The cost_mapping overlay only when a tag dimension is involved (saves a read otherwise)."""
    if needed:
        return mapping_mod.current()
    from backend.cost.dims import Mappings

    return Mappings(), None


# ---------------------------------------------------------------------------------------------- overview

def overview(today: dt.date, days: int = 30, extended: bool = False) -> tuple[dict, ReadResult, ReadResult]:
    if not 1 <= days <= 90:
        raise BadRequest("days must be between 1 and 90", code="bad_days")
    ms = month_start(today)
    lo30 = today - dt.timedelta(days=days - 1)
    prev_lo = lo30 - dt.timedelta(days=days)
    # ONE parallel stage: app-store overlay (budgets, mappings, rec_state, cost alerts in one statement) + every read
    fns: dict[str, Any] = {
        **budgets.static_fetchers(today),
        "state": store.cost_state,
        "anomalies": lambda: reader.read_table("cost_anomalies", since=("usage_date", today - dt.timedelta(
            days=ANOMALY_OPEN_DAYS)), columns=["anomaly_id", "usage_date", "severity", "collected_at"]),
        "recs": lambda: reader.read_table("optimization_recs"),
        "coverage": lambda: reader.read_table("coverage", where={"source_key": "cloud_infra_cost"}),
    }
    if extended:
        no_map = D.Mappings()
        fns["by_resource"] = lambda: engine.explore_rows("resource", cur_from=lo30, to=today, prev_from=prev_lo,
                                                         filters={}, mappings=no_map, basis="billed", limit=10)
        fns["by_identity"] = lambda: engine.explore_rows("identity", cur_from=lo30, to=today, prev_from=prev_lo,
                                                         filters={}, mappings=no_map, basis="billed", limit=10)
        fns["sp_labels"] = _sp_labels
    got = reader.parallel(fns, max_workers=10)
    base: ReadResult = got["base"]
    budget_read = budgets.list_budgets()
    active = [budgets._normalise(r) for r in budget_read.rows]
    m, mread = mapping_mod.current()                       # cached by the state read above

    # month to date vs the same days of last month (billed + list)
    product_series = _by_day(base, "product")
    total: dict[dt.date, list[float]] = defaultdict(lambda: [0.0, 0.0])
    for series in product_series.values():
        for d, v in series.items():
            total[d][0] += v[0]
            total[d][1] += v[1]
    mtd, mtd_list = _sum_window(total, ms, today)
    pms = prev_month_start(today)
    prev_hi = min(pms + dt.timedelta(days=today.day - 1), ms - dt.timedelta(days=1))
    prev, _ = _sum_window(total, pms, prev_hi)
    through = max((d for d, v in total.items() if v[0] or v[1]), default=None)
    span = f"{ms.isoformat()}..{(through or today).isoformat()}"

    proj, _ = budgets.account_projection(today, base, got["forecasts"])

    statuses, used = budgets.compute_statuses(active, today, m, got) if active else ({}, [])
    budget_summary = budgets.summary(active, statuses, budget_read.ok, mtd)

    anomalies: ReadResult = got["anomalies"]
    alerts, alert_read = _cost_alerts()
    open_anomalies = [a for a in anomalies.rows
                      if (alerts.get(f"cost:anomaly:{a['anomaly_id']}") or {}).get("status") not in CLOSED_ALERT_STATUSES]

    rec_res: ReadResult = got["recs"]
    rec_states = recs.read_states()
    rec_items = recs.overlay(decode_json([dict(r) for r in rec_res.rows], "evidence", "action_params"), rec_states)
    savings = recs.savings_summary(rec_items)

    trend = []
    for d in (lo30 + dt.timedelta(days=k) for k in range(days)):
        v = total.get(d)
        trend.append({"date": d.isoformat(), "billed_cost": rnd(v[0]) if v else 0.0, "list_cost": rnd(v[1]) if v else 0.0})
    by_product = []
    for product, series in product_series.items():
        b, lst = _sum_window(series, lo30, today)
        if b or lst:
            by_product.append({"product": product, "billed_cost": rnd(b), "list_cost": rnd(lst)})
    by_product.sort(key=lambda r: -(r["billed_cost"] or 0.0))
    total_window = sum(r["billed_cost"] or 0.0 for r in by_product)
    for r in by_product:
        r["share_pct"] = pct(r["billed_cost"], total_window)

    data: dict[str, Any] = {
        "month": ms.isoformat()[:7], "data_through": through.isoformat() if through else None,
        "mtd": money(mtd, "billed", f"{BILLED_METHOD}, {span}"),
        "mtd_list": money(mtd_list, "list", f"{LIST_METHOD}, {span}"),
        "discount": money(mtd_list - mtd, "billed", "list − billed this month (negotiated discount)"),
        "prev_period": money(prev, "billed", f"{BILLED_METHOD}, {pms.isoformat()}..{prev_hi.isoformat()} (same days of "
                                             "last month)"),
        "mtd_change_pct": delta_pct(mtd, prev),
        "projected_month_end": money(proj.projected, "estimate", proj.method),
        "budgets": budget_summary,
        "anomalies_open": len(open_anomalies),
        "anomalies_open_rule": f"detected in the last {ANOMALY_OPEN_DAYS} days and not resolved / dismissed in the "
                               "alert workflow",
        "savings_potential": savings["total_est_monthly_savings"],
        "savings_not_quantified": savings["not_quantified"],
        "top_recs": recs.top(rec_items, 5),
        "by_product": by_product,
        "trend_30d": trend,
        "window": {"from": lo30.isoformat(), "to": today.isoformat(), "days": days},
        "cloud_infra": cloud_infra(got["coverage"]),
    }
    reads = [base, got["forecasts"], anomalies, rec_res, got["coverage"], *used]
    if extended:
        labels, _ = got["sp_labels"]
        ws_rows: dict[str, dict] = {}
        for r in got["dim:workspace"].rows:
            d = parse_date(r.get("bucket"))
            if d is None or not (prev_lo <= d <= today):
                continue
            w = ws_rows.setdefault(r["workspace"], {"workspace_id": r["workspace"], "workspace_name": r.get("workspace__label"),
                                                    "billed_cost": 0.0, "list_cost": 0.0, "prev": 0.0})
            if d >= lo30:
                w["billed_cost"] += r.get("billed_cost") or 0.0
                w["list_cost"] += r.get("list_cost") or 0.0
            else:
                w["prev"] += r.get("billed_cost") or 0.0
        ws_total = sum(w["billed_cost"] for w in ws_rows.values())
        data["by_workspace"] = sorted(({"workspace_id": w["workspace_id"], "workspace_name": w["workspace_name"],
                                        "billed_cost": rnd(w["billed_cost"]), "list_cost": rnd(w["list_cost"]),
                                        "share_pct": pct(w["billed_cost"], ws_total),
                                        "delta_pct_vs_prev": delta_pct(w["billed_cost"], w["prev"])}
                                       for w in ws_rows.values()), key=lambda r: -(r["billed_cost"] or 0.0))[:25]
        data["top_resources"] = []
        for r in _explore_rows(got["by_resource"], D.dim("resource"), "billed", 10)[0]:
            rtype, _, rid = (r["key"] or "").partition(":")
            data["top_resources"].append({"resource_type": rtype, "resource_id": rid, "resource_key": r["key"],
                                          "resource_name": r["label"], "billed_cost": r["billed_cost"],
                                          "share_pct": r["share_pct"]})
        data["top_identities"] = [{"identity": r["key"], "identity_type": r.get("identity_type"),
                                   "label": labels.get(r["key"]) or r["key"], "billed_cost": r["billed_cost"],
                                   "share_pct": r["share_pct"]}
                                  for r in _explore_rows(got["by_identity"], D.dim("identity"), "billed", 10)[0]]
        data["basis_legend"] = BASIS_LEGEND
        reads += [got["dim:workspace"], got["by_resource"], got["by_identity"]]
    res = with_notes(reader.combine(*reads), store.notes(budget_read, mread, alert_read, rec_states))
    return data, res, base


# ---------------------------------------------------------------------------------------------- explorer

def _explore_rows(res: ReadResult, dm: D.Dim, basis: str, limit: int,
                  labels: Mapping[str, str] | None = None) -> tuple[list[dict], dict, dict]:
    """→ (keyed rows, totals, unattributed) from ``engine.explore_rows`` output."""
    rows = res.rows
    first = rows[0] if rows else {}
    tot_b = float(first.get("tot_billed") or 0.0)
    tot_l = float(first.get("tot_list") or 0.0)
    tot_pb = float(first.get("tot_prev_billed") or 0.0)
    tot_pl = float(first.get("tot_prev_list") or 0.0)
    tot_measure = tot_b if basis == "billed" else tot_l
    null_row = next((r for r in rows if r.get("key") is None), None)
    keyed = [r for r in rows if r.get("key") is not None][:limit]
    n_keys = int(first.get("n_keys") or 0) - (1 if null_row else 0)
    out = []
    for r in keyed:
        cur_b, cur_l = r.get("cur_billed"), r.get("cur_list")
        measure = cur_b if basis == "billed" else cur_l
        prev_m = r.get("prev_billed") if basis == "billed" else r.get("prev_list")
        label = r.get("label") or (labels or {}).get(r["key"]) or r["key"]
        item = {"key": r["key"], "label": label, "billed_cost": rnd(cur_b),
                "list_cost": rnd(cur_l), "usage_quantity": rnd(r.get("cur_qty"), 4),
                "share_pct": pct(measure, tot_measure), "prev_billed_cost": rnd(r.get("prev_billed")),
                "delta_pct_vs_prev": delta_pct(measure, prev_m) if measure is not None else None}
        if dm.name == "resource":
            item["resource_type"] = r["key"].partition(":")[0]
            item["resource_id"] = r["key"].partition(":")[2]
        elif dm.name == "identity":
            item["identity_type"] = r.get("extra")
            if labels and labels.get(r["key"]):
                item["label"] = labels[r["key"]]
        elif dm.name == "sku":
            item["usage_unit"] = r.get("extra")
        out.append(item)
    un_b = float((null_row or {}).get("cur_billed") or 0.0)
    un_l = float((null_row or {}).get("cur_list") or 0.0)
    unattributed = {"billed_cost": rnd(un_b), "list_cost": rnd(un_l),
                    "share_pct": pct(un_b if basis == "billed" else un_l, tot_measure) or 0.0}
    totals = {"billed_cost": rnd(tot_b), "list_cost": rnd(tot_l), "prev_billed_cost": rnd(tot_pb),
              "prev_list_cost": rnd(tot_pl), "delta_pct_vs_prev": delta_pct(tot_b if basis == "billed" else tot_l,
                                                                             tot_pb if basis == "billed" else tot_pl),
              "keys": max(n_keys, 0)}
    return out, totals, unattributed


def explore(today: dt.date, *, group_by: str, frm: str | None, to: str | None, grain: str, basis: str,
            filters: Mapping[str, Sequence[str]], limit: int | None, top: int | None) -> tuple[dict, ReadResult, ReadResult]:
    dm = D.dim(group_by)
    if grain not in ("day", "week", "month"):
        raise BadRequest("grain must be day, week or month", code="bad_grain")
    if basis not in ("billed", "list"):
        raise BadRequest("basis must be billed or list", code="bad_basis")
    limit = clamp_limit(limit, 50)
    top_n = max(1, min(int(top or 6), 20, limit))
    lo, hi = window(frm, to, 30, today)
    n_days = (hi - lo).days + 1
    prev_from = lo - dt.timedelta(days=n_days)
    m, mread = _mappings_if(dm.tag or any(D.dim(f).tag for f in filters))
    fns: dict[str, Any] = {
        "rows": lambda: engine.explore_rows(group_by, cur_from=lo, to=hi, prev_from=prev_from, filters=filters,
                                            mappings=m, basis=basis, limit=limit),
        "series": lambda: engine.explore_series(group_by, cur_from=lo, to=hi, grain=grain, filters=filters,
                                                mappings=m, basis=basis, top=top_n),
    }
    if dm.name == "identity":
        fns["labels"] = _sp_labels
    got = reader.parallel(fns)
    labels, _ = got.get("labels", ({}, None))
    rows, totals, unattributed = _explore_rows(got["rows"], dm, basis, limit, labels)
    label_of = {r["key"]: r["label"] for r in rows}
    series = [{"date": r["bucket"], "key": r["skey"], "billed_cost": rnd(r.get("billed_cost")),
               "list_cost": rnd(r.get("list_cost"))} for r in got["series"].rows]
    keys_in_series = []
    for s in series:
        if s["key"] not in keys_in_series:
            keys_in_series.append(s["key"])
    series_keys = [{"key": k, "label": "Other" if k == D.OTHER_KEY else "Unattributed" if k == D.UNATTRIBUTED_KEY
                    else label_of.get(k) or (labels or {}).get(k) or k} for k in keys_in_series]
    data = {
        "group_by": group_by, "dimension": {"name": dm.name, "title": dm.title, "tag": dm.tag},
        "from": lo.isoformat(), "to": hi.isoformat(), "grain": grain, "basis": basis, "filters": dict(filters),
        "previous": {"from": prev_from.isoformat(), "to": (lo - dt.timedelta(days=1)).isoformat()},
        "rows": rows, "series": series, "series_keys": series_keys, "total": totals, "unattributed": unattributed,
        "truncated": totals["keys"] > len(rows), "column_basis": {**EXPLORE_COLUMNS,
                                                                  "share_pct": basis, "delta_pct_vs_prev": basis},
        "method": (f"{'billed' if basis == 'billed' else 'list'} cost from cost_daily; "
                   + (m.describe() if dm.tag or any(D.dim(f).tag for f in filters) else "no tag overlay needed")
                   + f"; unattributed = no {dm.title.lower()} on the usage record"),
        "null_token": D.NONE_TOKEN,
    }
    res = with_notes(reader.combine(got["rows"], got["series"]), store.notes(mread))
    return data, res, got["rows"]


# ---------------------------------------------------------------------------------------------- resource detail

def resource_detail(today: dt.date, resource_type: str, resource_id: str) -> tuple[dict, ReadResult, ReadResult]:
    rtype = (resource_type or "").upper()
    cost_type = D.RESOURCE_TYPE_ALIASES.get(rtype, rtype)
    inv_types = sorted({rtype, cost_type} | ({"LAKEBASE_PROJECT"} if cost_type == "LAKEBASE" else set()))
    inv_keys = [f"{t}:{resource_id}" for t in inv_types]
    rkey = f"{cost_type}:{resource_id}"
    lo = today - dt.timedelta(days=29)
    flt = {"resource": [rkey]}
    fns = {
        "inventory": lambda: reader.read_table("compute_inventory", where={"resource_key": inv_keys}),
        "utilization": lambda: reader.read_table("utilization", where={"resource_key": inv_keys}),
        "trend": lambda: engine.aggregate([], since=lo, until=today, by_date=True, filters=flt),
        "by_identity": lambda: engine.aggregate(["identity"], since=lo, until=today, filters=flt),
        "by_sku": lambda: engine.aggregate(["sku"], since=lo, until=today, filters=flt),
        "recs": lambda: reader.read_table("optimization_recs", where={"resource_id": resource_id}),
    }
    if cost_type == "JOB":
        fns["job"] = lambda: reader.read_table("job_cost", where={"job_id": resource_id})
    fns["alerts"] = lambda: store.state_part("alert")
    fns["states"] = recs.read_states
    got = reader.parallel(fns, max_workers=10)
    alerts = got["alerts"]
    alerts.rows = sorted((a for a in alerts.rows if a.get("resource") in (resource_id, rkey)),
                         key=lambda a: a.get("detected_at") or "", reverse=True)[:50]
    by_day = {parse_date(r["bucket"]): r for r in got["trend"].rows if r.get("bucket")}
    trend = [{"date": (lo + dt.timedelta(days=k)).isoformat(),
              "billed_cost": rnd((by_day.get(lo + dt.timedelta(days=k)) or {}).get("billed_cost")) or 0.0,
              "list_cost": rnd((by_day.get(lo + dt.timedelta(days=k)) or {}).get("list_cost")) or 0.0}
             for k in range(30)]
    total_b = sum(t["billed_cost"] or 0.0 for t in trend)
    by_identity = sorted(({"identity": r.get("identity"), "identity_type": r.get("identity__extra"),
                           "billed_cost": rnd(r.get("billed_cost")), "list_cost": rnd(r.get("list_cost")),
                           "share_pct": pct(r.get("billed_cost"), total_b)} for r in got["by_identity"].rows),
                         key=lambda r: -(r["billed_cost"] or 0.0))
    by_sku = sorted(({"sku": r.get("sku"), "usage_unit": r.get("sku__extra"), "billed_cost": rnd(r.get("billed_cost")),
                      "usage_quantity": rnd(r.get("usage_quantity"), 4)} for r in got["by_sku"].rows),
                    key=lambda r: -(r["billed_cost"] or 0.0))
    inventory = got["inventory"].rows[0] if got["inventory"].rows else None
    if inventory:
        decode_json([inventory], "tags")
    rec_rows = decode_json([dict(r) for r in got["recs"].rows], "evidence", "action_params")
    rec_items = recs.overlay(rec_rows, got["states"])
    name = (inventory or {}).get("resource_name") or next(
        (r.get("resource_name") for r in rec_rows if r.get("resource_name")), None)
    data = {
        "resource": {"resource_type": rtype, "resource_id": resource_id, "resource_key": rkey, "resource_name": name},
        "found": bool(inventory or total_b or rec_rows or got["utilization"].rows),
        "inventory": inventory, "utilization": got["utilization"].rows[0] if got["utilization"].rows else None,
        "trend": trend, "billed_cost_30d": money(total_b, "billed", f"{BILLED_METHOD}, {lo}..{today}"),
        "by_identity": by_identity, "by_sku": by_sku, "recs": rec_items, "alerts": alerts.rows,
        "job": (got["job"].rows[0] if got.get("job") and got["job"].rows else None),
        "column_basis": {"billed_cost": "billed", "list_cost": "list", "billed_cost_30d": "billed",
                         "est_monthly_savings": "estimate"},
        "note": "utilization.requests NULL = not measured (no AI Gateway usage tracking) — not zero",
    }
    reads = [got[k] for k in ("trend", "inventory", "utilization", "by_identity", "by_sku", "recs")] + (
        [got["job"]] if "job" in got else [])
    return data, with_notes(reader.combine(*reads), store.notes(alerts)), got["trend"]


# ---------------------------------------------------------------------------------------------- simple lists

def queries(*, warehouse_id: str | None, executed_by: str | None, workspace_id: str | None, q: str | None,
            limit: int | None, offset: int | None) -> tuple[dict, ReadResult, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    where = {k: v for k, v in (("warehouse_id", warehouse_id), ("executed_by", executed_by),
                               ("workspace_id", workspace_id)) if v}
    res = reader.read_table("cost_by_query", where=where or None, order_by="attributed_list_cost desc",
                            limit=None if q else offset + limit)
    rows = [r for r in res.rows if text_match(r, q, ("query_preview", "statement_id", "executed_by"))]
    decode_json(rows, "query_tags")
    data = {"items": page(rows, limit, offset), "total": len(rows), "basis": "list",
            "column_basis": dict(QUERY_COLUMNS),
            "note": "attributed cost is list-priced (system.billing.attributed_cost) and covers SQL warehouse statements"}
    return data, res, res


def jobs(*, q: str | None, compute_kind: str | None, failed_only: bool, workspace_id: str | None, sort: str | None,
         limit: int | None, offset: int | None) -> tuple[dict, ReadResult, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    where = {k: v for k, v in (("compute_kind", compute_kind), ("workspace_id", workspace_id)) if v}
    res = reader.read_table("job_cost", where=where or None)
    rows = [r for r in res.rows if (not failed_only or (r.get("failed_runs") or 0) > 0)
            and text_match(r, q, ("job_name", "job_id", "run_as", "creator"))]
    rows = sort_rows(rows, sort, ("billed_cost", "failed_run_cost", "runs", "failed_runs", "avg_duration_min",
                                  "last_run_at", "job_name"), "-billed_cost")
    data = {"items": page(rows, limit, offset), "total": len(rows), "facets": facets(res.rows, "compute_kind"),
            "column_basis": dict(JOB_COLUMNS),
            "totals": {"billed_cost": money(sum(r.get("billed_cost") or 0 for r in rows), "billed", f"{BILLED_METHOD}, 30 days"),
                       "failed_run_cost": money(sum(r.get("failed_run_cost") or 0 for r in rows), "estimate",
                                                "cost of runs whose result_state ≠ SUCCEEDED (SKIPPED excluded)")}}
    return data, res, res


INVENTORY_SORTS = ("billed_cost_30d", "idle_running_hours", "running_hours", "avg_cpu_pct", "resource_name",
                   "last_state_change_at", "created_at", "query_count", "requests")


def inventory(*, resource_type: str | None, idle: bool, q: str | None, workspace_id: str | None, state: str | None,
              sort: str | None, limit: int | None, offset: int | None) -> tuple[dict, ReadResult, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    where = {k: v for k, v in (("resource_type", resource_type), ("workspace_id", workspace_id)) if v}
    got = reader.parallel({
        "inv": lambda: reader.read_table("compute_inventory", where=where or None),
        "util": lambda: reader.read_table("utilization", where={"resource_type": resource_type} if resource_type else None),
    })
    util = {u["resource_key"]: u for u in got["util"].rows}
    rows = []
    for r in got["inv"].rows:
        u = util.get(r["resource_key"]) or {}
        item = {**r, **{k: u.get(k) for k in ("running_hours", "avg_cpu_pct", "p95_cpu_pct", "avg_mem_pct",
                                               "query_count", "idle_running_hours", "requests")}}
        item["idle_pct"] = pct(u.get("idle_running_hours"), u.get("running_hours"))
        rows.append(item)
    decode_json(rows, "tags")
    rows = [r for r in rows if (not idle or (r.get("idle_running_hours") or 0) >= 1)
            and (not state or (r.get("state") or "").upper() == state.upper())
            and text_match(r, q, ("resource_name", "resource_id", "owner", "node_type", "warehouse_size"))]
    rows = sort_rows(rows, sort, INVENTORY_SORTS, "-idle_running_hours" if idle else "-billed_cost_30d")
    data = {"items": page(rows, limit, offset), "total": len(rows),
            "facets": facets(got["inv"].rows, "resource_type", "state"), "column_basis": dict(INVENTORY_COLUMNS),
            "idle_rule": "idle = ≥ 1 idle running hour in the last 7 days (warehouse up with no query in the hour; "
                         "clusters: running with no activity)",
            "note": "utilization covers 7 days; requests NULL = not measured (no AI Gateway usage tracking), not zero"}
    res = reader.combine(got["inv"], got["util"])
    return data, res, got["inv"]


def anomalies(today: dt.date, *, severity: str | None, scope_type: str | None, since: str | None,
              limit: int | None, offset: int | None) -> tuple[dict, ReadResult, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    from backend.cost.common import parse_day

    lo = parse_day(since, "since") or (today - dt.timedelta(days=30))
    where = {k: v for k, v in (("severity", severity), ("scope_type", scope_type)) if v}
    got = reader.parallel({"rows": lambda: reader.read_table("cost_anomalies", where=where or None,
                                                              since=("usage_date", lo)),
                           "alerts": _cost_alerts,
                           "trends": lambda: engine.anomaly_trends(since=lo, until=today, where=where,
                                                                   days=ANOMALY_TREND_DAYS)})
    res = got["rows"]
    alerts, alert_read = got["alerts"]
    rows = decode_json([dict(r) for r in res.rows], "top_drivers")
    by_anomaly: dict[str, dict[str, float]] = defaultdict(dict)
    for t in got["trends"].rows:
        by_anomaly[t["anomaly_id"]][t["bucket"]] = t.get("billed_cost") or 0.0
    for r in rows:
        day = parse_date(r.get("usage_date"))
        pts = by_anomaly.get(r["anomaly_id"], {})
        r["trend"] = [] if day is None else [
            {"date": d.isoformat(), "billed_cost": rnd(pts.get(d.isoformat(), 0.0))}
            for d in (day + dt.timedelta(days=k) for k in range(-ANOMALY_TREND_DAYS, ANOMALY_TREND_DAYS + 1))
            if d <= today]
    for r in rows:
        a = alerts.get(f"cost:anomaly:{r['anomaly_id']}")
        r["alert"] = {"alert_id": a["alert_id"], "status": a["status"]} if a else None
        r["delta_cost"] = rnd((r.get("actual_cost") or 0) - (r.get("expected_cost") or 0))
    rows.sort(key=lambda r: (severity_key(r.get("severity")),
                             -((parse_date(r.get("usage_date")) or dt.date.min).toordinal()),
                             -(r.get("z_score") or 0.0)))
    data = {"items": page(rows, limit, offset), "total": len(rows), "facets": facets(rows, "severity", "scope_type"),
            "since": lo.isoformat(), "column_basis": {**ANOMALY_COLUMNS, "delta_cost": "billed", "trend": "billed"},
            "trend_days": ANOMALY_TREND_DAYS,
            "method": "robust z-score of daily billed cost vs the trailing 28-day median (MAD); critical z≥6 & Δ≥$500 · "
                      "high z≥4.5 & Δ≥$200 · medium z≥3.5 & Δ≥$50; expected_cost is an estimate"}
    return data, with_notes(reader.combine(res, got["trends"]), store.notes(alert_read)), res


def provisioning(today: dt.date, *, unusual: bool | None, since: str | None, actor: str | None,
                 resource_type: str | None, limit: int | None, offset: int | None) -> tuple[dict, ReadResult, ReadResult]:
    limit, offset = clamp_limit(limit), clamp_offset(offset)
    from backend.cost.common import parse_day

    lo = parse_day(since, "since") or (today - dt.timedelta(days=30))
    where = {k: v for k, v in (("is_unusual", unusual), ("actor", actor), ("resource_type", resource_type))
             if v is not None and v != ""}
    res = reader.read_table("provisioning_events", where=where or None, since=("event_time", lo),
                            order_by="event_time desc")
    data = {"items": page(res.rows, limit, offset), "total": len(res.rows),
            "facets": facets(res.rows, "resource_type", "is_unusual", "is_gpu"), "since": lo.isoformat(),
            "column_basis": dict(PROVISIONING_COLUMNS),
            "unusual_rule": "GPU, > 8 workers, warehouse ≥ Large, or an actor who never provisioned before",
            "method": "est_hourly_cost = estimate from list_prices (null when the size is unknown)"}
    return data, res, res


def hourly(*, hours: int, workspace_id: str | None, product: str | None) -> tuple[dict, ReadResult, ReadResult]:
    if not 1 <= hours <= 72:
        raise BadRequest("hours must be between 1 and 72", code="bad_hours")
    now = dt.datetime.now(dt.UTC).replace(tzinfo=None, minute=0, second=0, microsecond=0)
    where = {k: v for k, v in (("workspace_id", workspace_id), ("billing_origin_product", product)) if v}

    def read(lo: dt.datetime) -> ReadResult:
        return reader.read_table("cost_hourly", where=where or None, since=("usage_hour", lo), order_by="usage_hour")

    from backend.cost.common import synthetic_today

    synthetic_anchor = dt.datetime.combine(synthetic_today(), dt.time(6))
    if reader.pinned_tier() == "synthetic":
        res = read(synthetic_anchor - dt.timedelta(hours=hours))
    else:
        res = read(now - dt.timedelta(hours=hours))
        if res.source == "synthetic":   # live tiers failed: show the synthetic estate's own last hours
            with reader.tier_override("synthetic"):
                fallback = read(synthetic_anchor - dt.timedelta(hours=hours))
            res = ReadResult(fallback.rows, "synthetic", fallback.as_of, res.degraded_reason, res.table, res.home)
    totals: dict[str, list[float]] = defaultdict(lambda: [0.0, 0.0])
    for r in res.rows:
        totals[r["usage_hour"]][0] += r.get("billed_cost") or 0.0
        totals[r["usage_hour"]][1] += r.get("list_cost") or 0.0
    series = [{"usage_hour": h, "billed_cost": rnd(v[0]), "list_cost": rnd(v[1])} for h, v in sorted(totals.items())]
    data = {"items": res.rows, "total": len(res.rows), "series": series, "hours": hours,
            "column_basis": dict(HOURLY_COLUMNS),
            "note": "usage_hour is the UTC hour start; the latest hours are incomplete until billing catches up"}
    return data, res, res


def forecast(today: dt.date, *, scope_type: str, scope_key: str | None) -> tuple[dict, ReadResult, ReadResult]:
    if scope_type not in ("total", "workspace", "product"):
        raise BadRequest("scope_type must be total, workspace or product", code="bad_scope")
    if scope_type != "total" and not scope_key:
        raise BadRequest("scope_key is required for workspace / product forecasts", code="bad_scope")
    where: dict[str, Any] = {"scope_type": scope_type}
    if scope_type != "total":
        where["scope_key"] = scope_key
    got = reader.parallel({
        "rows": lambda: reader.read_table("cost_forecast", where=where, order_by="forecast_date"),
        "keys": lambda: reader.aggregate("cost_forecast", group_by=["scope_type", "scope_key"],
                                         measures={"projected": ("max", "projected_month_end")}),
    })
    rows = got["rows"].rows
    series = [{"date": r["forecast_date"], "actual_cost": rnd(r.get("actual_cost")), "forecast_cost": rnd(r.get("forecast_cost")),
               "p10": rnd(r.get("p10")), "p90": rnd(r.get("p90"))} for r in rows]
    last = rows[-1] if rows else {}
    keys: dict[str, list[dict]] = defaultdict(list)
    for r in got["keys"].rows:
        keys[r["scope_type"]].append({"scope_key": r["scope_key"], "projected_month_end": rnd(r.get("projected"))})
    for v in keys.values():
        v.sort(key=lambda x: -(x["projected_month_end"] or 0.0))
    data = {"scope_type": scope_type, "scope_key": scope_key if scope_type != "total" else (last.get("scope_key") or "all"),
            "series": series, "month_to_date": rnd(last.get("month_to_date")),
            "projected_month_end": rnd(last.get("projected_month_end")), "method": last.get("method"),
            "money": {"month_to_date": money(last.get("month_to_date"), "billed", BILLED_METHOD + " (collector run)"),
                      "projected_month_end": money(last.get("projected_month_end"), "estimate",
                                                   f"MTD billed + forecast remainder ({last.get('method') or 'n/a'})")},
            "month_end": month_end(today).isoformat(), "column_basis": dict(FORECAST_COLUMNS),
            "available": {k: v[:200] for k, v in keys.items()}}
    return data, reader.combine(got["rows"], got["keys"]), got["rows"]
