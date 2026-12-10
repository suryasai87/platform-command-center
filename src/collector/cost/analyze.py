"""analyze_cost — cost_anomalies, cost_forecast, optimization_recs from the gold tables collect_cost wrote.

The maths lives in the pure modules (anomaly.py, forecast.py, recs.py — unit-tested offline); this task only loads
the inputs (gold tables + a few narrow system-table reads), runs the rules on the driver and writes the results.
first_seen_at (recs) and detected_at (anomalies) are carried over from the previous run's table.
"""
import os
import sys

_d = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else os.getcwd()
_ROOT = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--root"), None)
if _ROOT:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
else:
    while _d != os.path.dirname(_d) and not os.path.isdir(os.path.join(_d, "collector", "common")):
        _d = os.path.dirname(_d)
    sys.path.insert(0, _d)

import datetime as dt  # noqa: E402
import json  # noqa: E402
from collections import defaultdict  # noqa: E402

from collector.common import spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.cost import anomaly, forecast, recs  # noqa: E402
from collector.cost import helpers as H  # noqa: E402
from collector.cost import model  # noqa: E402

TASK = "analyze_cost"
EVAL_DAYS = 30

ANOMALY_DDL = ("anomaly_id STRING, usage_date DATE, scope_type STRING, scope_key STRING, scope_label STRING, "
               "actual_cost DOUBLE, expected_cost DOUBLE, mad DOUBLE, z_score DOUBLE, deviation_pct DOUBLE, "
               "severity STRING, top_drivers STRING, detected_at TIMESTAMP")
FORECAST_DDL = ("scope_type STRING, scope_key STRING, forecast_date DATE, actual_cost DOUBLE, forecast_cost DOUBLE, "
                "p10 DOUBLE, p90 DOUBLE, method STRING, month_to_date DOUBLE, projected_month_end DOUBLE")
RECS_DDL = ("rec_id STRING, rec_type STRING, severity STRING, title STRING, resource_type STRING, resource_id STRING, "
            "resource_name STRING, workspace_id STRING, owner STRING, evidence STRING, est_monthly_savings DOUBLE, "
            "savings_basis STRING, action_type STRING, action_params STRING, is_sandbox BOOLEAN, first_seen_at TIMESTAMP")


def _extra(p):
    p.add_argument("--thresholds", default="", help="JSON overrides of recs.DEFAULT_THRESHOLDS")
    p.add_argument("--forecast-days", dest="forecast_days", type=int, default=30)


class A:
    def __init__(self, spark, args, snap):
        self.spark, self.args, self.snap = spark, args, snap
        self.now = spark_io.snapshot_ts(snap)
        self.today = self.now.date()
        self.ws = spark_io.workspace_ids(args)
        self.ws_in = H.in_list(self.ws)
        self.t = recs.thresholds(json.loads(args.thresholds) if args.thresholds else None)
        self.rows: dict = {}

    def gold(self, table):
        return spark_io.fq(self.args, table)

    def exists(self, table):
        return spark_io.table_exists(self.spark, self.gold(table))

    def collect(self, statement):
        return [r.asDict() for r in spark_io.sql(self.spark, statement).collect()]

    def write(self, rows, ddl, table, transform=None, **kw):
        df = spark_io.rows_to_df(self.spark, rows or [{}], ddl)
        if not rows:
            df = df.limit(0)
        if transform:
            df = transform(df)
        n = spark_io.write_gold(self.spark, df, self.args, table, snapshot_id=self.snap, **kw)
        self.rows[table] = n
        return n

    def carry(self, table, key, col):
        if not self.exists(table):
            return {}
        return {r[key]: r[col] for r in self.collect(f"SELECT {key}, {col} FROM {self.gold(table)}") if r[col]}


# ───────────────────────────────────────────────────────────────────────── daily inputs ──
def load_daily(a: A):
    lo = a.today - dt.timedelta(days=89)
    rows = a.collect(f"""
SELECT usage_date, workspace_id, max(workspace_name) AS workspace_name, billing_origin_product AS product, sku_name,
       resource_type, resource_id, max(resource_name) AS resource_name, identity, sum(billed_cost) AS billed
FROM {a.gold('cost_daily')}
WHERE usage_date >= {H.date_lit(lo)} AND workspace_id IN ({a.ws_in})
GROUP BY usage_date, workspace_id, billing_origin_product, sku_name, resource_type, resource_id, identity""")
    H.log(f"loaded {len(rows)} daily cost points")
    return rows


def rkey(r):
    return f"{r['resource_type']}:{r['resource_id']}" if r["resource_id"] else f"OTHER:{r['product']}"


# ───────────────────────────────────────────────────────────────────────── anomalies ──
def build_anomalies(a: A, daily):
    scopes = {s: defaultdict(lambda: defaultdict(float)) for s in anomaly.SCOPE_TYPES}
    labels = {s: {} for s in anomaly.SCOPE_TYPES}
    child = {"workspace": defaultdict(lambda: defaultdict(lambda: defaultdict(float))),
             "product": defaultdict(lambda: defaultdict(lambda: defaultdict(float))),
             "sku": defaultdict(lambda: defaultdict(lambda: defaultdict(float))),
             "resource": defaultdict(lambda: defaultdict(lambda: defaultdict(float))),
             "identity": defaultdict(lambda: defaultdict(lambda: defaultdict(float)))}
    res_labels, id_labels = {}, {}
    for r in daily:
        d, b = r["usage_date"], float(r["billed"] or 0)
        if d >= a.today:
            continue  # incomplete day
        rk = rkey(r)
        res_labels[rk] = f"{r['resource_type']} · {r['resource_name'] or r['resource_id'] or r['product']}"
        ident = r["identity"]
        keys = {"workspace": r["workspace_id"], "product": r["product"], "sku": r["sku_name"], "resource": rk,
                "identity": ident}
        labels["workspace"][r["workspace_id"]] = r["workspace_name"] or r["workspace_id"]
        labels["product"][r["product"]] = r["product"]
        labels["sku"][r["sku_name"]] = r["sku_name"]
        labels["resource"][rk] = res_labels[rk]
        if ident:
            labels["identity"][ident] = ident
            id_labels[ident] = ident
        for s, k in keys.items():
            if k:
                scopes[s][k][d] += b
        for s in ("workspace", "product", "sku"):
            if keys[s]:
                child[s][keys[s]][rk][d] += b
        if ident:
            child["resource"][rk][ident][d] += b
            child["identity"][ident][rk][d] += b
    eval_days = [a.today - dt.timedelta(days=i) for i in range(EVAL_DAYS, 0, -1)]
    min_delta = min(x[2] for x in anomaly.SEVERITY_RULES)
    previous = a.carry("cost_anomalies", "anomaly_id", "detected_at")
    out = []
    for s in anomaly.SCOPE_TYPES:
        child_kind = "identity" if s == "resource" else "resource"
        child_labels = id_labels if s == "resource" else res_labels
        for key, pts in scopes[s].items():
            if max((pts.get(d, 0.0) for d in eval_days), default=0.0) < min_delta:
                continue  # cannot reach the smallest $ threshold
            for row in anomaly.detect(s, key, labels[s].get(key), pts, eval_days, children=child[s].get(key),
                                      child_labels=child_labels, child_kind=child_kind):
                row["top_drivers"] = json.dumps(row["top_drivers"])
                row["detected_at"] = previous.get(row["anomaly_id"], a.now)
                out.append(row)
    sev = defaultdict(int)
    for r in out:
        sev[r["severity"]] += 1
    a.rows["anomalies_by_severity"] = dict(sev)
    a.write(out, ANOMALY_DDL, "cost_anomalies")
    H.log(f"anomalies: {dict(sev)}")


# ───────────────────────────────────────────────────────────────────────── forecast ──
def build_forecast(a: A, daily):
    series = defaultdict(lambda: defaultdict(float))
    for r in daily:
        b = float(r["billed"] or 0)
        series[("total", "all")][r["usage_date"]] += b
        series[("workspace", r["workspace_id"])][r["usage_date"]] += b
        series[("product", r["product"])][r["usage_date"]] += b
    last = a.today - dt.timedelta(days=1)
    end = forecast.horizon_end(a.today, a.args.forecast_days)
    fit_lo = last - dt.timedelta(days=forecast.FIT_DAYS - 1)
    out = []
    summary = {}
    for (stype, skey), pts in sorted(series.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        hist = {d: v for d, v in pts.items() if d <= last}
        if not any(v for d, v in hist.items() if d >= fit_lo):
            continue  # no spend in the fit window
        rows, mdl = forecast.forecast_series(hist, last, end)
        fc = {r["forecast_date"]: r["forecast_cost"] for r in rows}
        mtd, proj = forecast.month_projection(hist, fc, a.today, pts.get(a.today, 0.0))
        for r in rows:
            out.append({"scope_type": stype, "scope_key": skey, **r, "method": mdl["method"],
                        "month_to_date": mtd, "projected_month_end": proj})
        if stype == "total":
            summary = {"month_to_date": round(mtd, 2), "projected_month_end": round(proj, 2), "method": mdl["method"]}
    a.rows["forecast_total"] = summary
    a.write(out, FORECAST_DDL, "cost_forecast")
    H.log(f"forecast total: {summary}")


# ───────────────────────────────────────────────────────────────────────── recommendations ──
def _by_key(rows, key="resource_key"):
    return {r[key]: r for r in rows}


def cluster_inputs(a: A, inv, util, cost7):
    out = []
    ids = [r["resource_id"] for r in inv if r["resource_type"] == "CLUSTER" and (r["cluster_source"] or "").upper() in recs.ALL_PURPOSE_SOURCES]
    hourly = defaultdict(list)
    if ids:
        lo = (a.now - dt.timedelta(days=7)).replace(tzinfo=None)
        for r in a.collect(f"""
SELECT workspace_id, cluster_id, date_trunc('hour', start_time) AS h,
       avg(cpu_user_percent + cpu_system_percent) AS cpu,
       least(count(DISTINCT CASE WHEN driver THEN date_trunc('minute', start_time) END) / 60.0, 1.0) AS frac
FROM system.compute.node_timeline
WHERE workspace_id IN ({a.ws_in}) AND start_time >= {H.ts_lit(lo)} AND cluster_id IN ({H.in_list(ids)})
GROUP BY 1, 2, 3"""):
            hourly[(r["workspace_id"], r["cluster_id"])].append((r["h"], float(r["cpu"] or 0), float(r["frac"] or 0)))
    for r in inv:
        if r["resource_type"] != "CLUSTER":
            continue
        u = util.get(r["resource_key"], {})
        mn, mx = r["min_workers"], r["max_workers"]
        out.append({
            "cluster_id": r["resource_id"], "cluster_name": r["resource_name"], "workspace_id": r["workspace_id"],
            "owner": r["owner"], "state": r["state"], "cluster_source": r["cluster_source"],
            "autotermination_minutes": r["autotermination_minutes"], "node_type": r["node_type"],
            "num_workers": mn if mn == mx else None, "autoscale_min": mn, "autoscale_max": mx,
            "dbr_version": r["dbr_version"], "is_sandbox": r["is_sandbox"],
            "running_hours_7d": u.get("running_hours"), "avg_cpu_pct": u.get("avg_cpu_pct"),
            "p95_cpu_pct": u.get("p95_cpu_pct"), "billed_7d": cost7.get(("CLUSTER", r["workspace_id"], r["resource_id"]), {}).get("billed"),
            "billed_30d": r["billed_cost_30d"], "hourly": hourly.get((r["workspace_id"], r["resource_id"]), [])})
    return out


def warehouse_inputs(a: A, inv, util, cost7, cost30, prices):
    whs = [r for r in inv if r["resource_type"] == "SQL_WAREHOUSE"]
    # list price of each workspace's main SQL SKU (serverless / classic) for warehouses that were never billed
    lo30 = a.today - dt.timedelta(days=29)
    ws_sku = {(r["workspace_id"], bool(r["is_serverless"])): r["sku"] for r in a.collect(f"""
SELECT workspace_id, is_serverless, max_by(sku_name, billed) AS sku FROM (
  SELECT workspace_id, is_serverless, sku_name, sum(billed_cost) AS billed FROM {a.gold('cost_daily')}
  WHERE billing_origin_product = 'SQL' AND usage_date >= {H.date_lit(lo30)} AND workspace_id IN ({a.ws_in})
  GROUP BY 1, 2, 3) GROUP BY 1, 2""")}
    # replay 7 days of queries for warehouses whose auto-stop is above the threshold (or disabled)
    flagged = []
    for r in whs:
        stop = r["auto_stop_mins"]
        high = a.t["autostop_high_mins_serverless"] if r["is_serverless"] else a.t["autostop_high_mins_classic"]
        if stop is not None and (int(stop) == 0 or int(stop) > int(high)):
            flagged.append(r)
    intervals = defaultdict(list)
    if flagged:
        lo = (a.now - dt.timedelta(days=7)).replace(tzinfo=None)
        for q in a.collect(f"""
SELECT workspace_id, compute.warehouse_id AS wid, start_time, end_time FROM system.query.history
WHERE workspace_id IN ({a.ws_in}) AND start_time >= {H.ts_lit(lo)}
  AND compute.warehouse_id IN ({H.in_list(sorted({r['resource_id'] for r in flagged}))})"""):
            intervals[(q["workspace_id"], q["wid"])].append((q["start_time"], q["end_time"]))
    out = []
    for r in whs:
        u = util.get(r["resource_key"], {})
        key = ("SQL_WAREHOUSE", r["workspace_id"], r["resource_id"])
        c30, c7 = cost30.get(key, {}), cost7.get(key, {})
        rec = {
            "warehouse_id": r["resource_id"], "name": r["resource_name"], "workspace_id": r["workspace_id"],
            "owner": r["owner"], "size": r["warehouse_size"], "auto_stop_mins": r["auto_stop_mins"], "state": r["state"],
            "is_serverless": r["is_serverless"], "is_sandbox": r["is_sandbox"],
            "running_hours_7d": u.get("running_hours"), "idle_running_hours_7d": u.get("idle_running_hours"),
            "sessions_7d": u.get("sessions"), "query_count_7d": u.get("query_count"), "p95_exec_ms": u.get("p95_exec_ms"),
            "queued_queries_7d": u.get("queued_queries"), "spill_queries_7d": u.get("spill_queries"),
            "billed_30d": c30.get("billed") if c30 else r["billed_cost_30d"], "dbu_30d": c30.get("dbu"),
            "billed_7d": c7.get("billed"), "list_price_per_dbu": prices.get(c30.get("sku")) if c30 else None,
            "fallback_list_price_per_dbu": prices.get(ws_sku.get((r["workspace_id"], bool(r["is_serverless"])))
                                                      or ws_sku.get((r["workspace_id"], True)))}
        if r in flagged:
            iv = intervals.get((r["workspace_id"], r["resource_id"]), [])
            rec_stop = a.t["recommended_autostop_mins_serverless"] if r["is_serverless"] else \
                a.t["recommended_autostop_mins_classic"]
            stop = int(r["auto_stop_mins"])
            if stop > 0:
                rec["sim_hours_current"] = round(recs.autostop_running_hours(iv, stop), 4)
                rec["sim_hours_recommended"] = round(recs.autostop_running_hours(iv, rec_stop), 4)
        out.append(rec)
    return out


def serving_inputs(a: A, inv, util, cost7, cost30):
    lo = (a.now - dt.timedelta(days=7)).replace(tzinfo=None)
    hours = {(r["workspace_id"], r["e"]): int(r["hrs"]) for r in a.collect(f"""
SELECT workspace_id, usage_metadata.endpoint_name AS e, count(DISTINCT date_trunc('hour', usage_start_time)) AS hrs
FROM system.billing.usage
WHERE workspace_id IN ({a.ws_in}) AND usage_date >= {H.date_lit(lo.date())} AND usage_start_time >= {H.ts_lit(lo)}
  AND billing_origin_product = 'MODEL_SERVING' AND usage_metadata.endpoint_name IS NOT NULL
GROUP BY 1, 2""")}
    out = []
    for r in inv:
        if r["resource_type"] != "SERVING_ENDPOINT":
            continue
        name = r["resource_id"]
        u = util.get(r["resource_key"], {})
        ppt = name.startswith("databricks-") or (r["state_source"] == "api" and not r["warehouse_size"])
        out.append({
            "endpoint_name": name, "workspace_id": r["workspace_id"], "creator": r["owner"], "is_sandbox": r["is_sandbox"],
            "is_pay_per_token": ppt, "billed_7d": cost7.get(("SERVING_ENDPOINT", r["workspace_id"], name), {}).get("billed"),
            "billed_30d": cost30.get(("SERVING_ENDPOINT", r["workspace_id"], name), {}).get("billed"),
            "requests_7d": u.get("requests"), "usage_tracking": r["usage_tracking_enabled"],
            "scale_to_zero": r["scale_to_zero_enabled"], "workload_size": r["warehouse_size"],
            "workload_type": r["node_type"], "billed_hours_7d": hours.get((r["workspace_id"], name), 0)})
    return out


def untagged_inputs(a: A, tag_keys):
    lo = a.today - dt.timedelta(days=29)
    untag = " AND ".join(f"tag_{t} IS NULL" for t in model.TAG_COLUMNS)
    rows = a.collect(f"""
SELECT workspace_id, max(workspace_name) AS workspace_name, resource_type, resource_id, max(resource_name) AS resource_name,
       sum(billed_cost) AS total, sum(CASE WHEN {untag} THEN billed_cost ELSE 0 END) AS untagged
FROM {a.gold('cost_daily')} WHERE usage_date >= {H.date_lit(lo)} AND workspace_id IN ({a.ws_in})
GROUP BY workspace_id, resource_type, resource_id""")
    per_ws = {}
    for r in rows:
        w = per_ws.setdefault(r["workspace_id"], {"workspace_id": r["workspace_id"], "workspace_name": r["workspace_name"],
                                                  "total_30d": 0.0, "untagged_30d": 0.0, "res": [], "tag_keys": tag_keys})
        w["total_30d"] += float(r["total"] or 0)
        w["untagged_30d"] += float(r["untagged"] or 0)
        if float(r["untagged"] or 0) > 0:
            w["res"].append({"resource_type": r["resource_type"], "resource_id": r["resource_id"],
                             "resource_name": r["resource_name"], "untagged_billed_30d": round(float(r["untagged"]), 2)})
    for w in per_ws.values():
        w["top"] = sorted(w.pop("res"), key=lambda x: -x["untagged_billed_30d"])[:10]
    return list(per_ws.values())


def build_recs(a: A):
    inv = a.collect(f"SELECT * FROM {a.gold('compute_inventory')} WHERE workspace_id IN ({a.ws_in})")
    util = _by_key(a.collect(f"SELECT * FROM {a.gold('utilization')}"))
    lo7, lo30 = a.today - dt.timedelta(days=7), a.today - dt.timedelta(days=29)

    def cost_map(lo):
        return {(r["resource_type"], r["workspace_id"], r["resource_id"]): r for r in a.collect(f"""
SELECT resource_type, workspace_id, resource_id, sum(billed_cost) AS billed,
       sum(CASE WHEN usage_unit = 'DBU' THEN usage_quantity END) AS dbu, max_by(sku_name, billed_cost) AS sku
FROM {a.gold('cost_daily')} WHERE usage_date >= {H.date_lit(lo)} AND resource_id IS NOT NULL AND workspace_id IN ({a.ws_in})
GROUP BY 1, 2, 3""")}
    cost7, cost30 = cost_map(lo7), cost_map(lo30)
    prices = {r["sku_name"]: r["price_usd"] for r in a.collect(f"SELECT sku_name, price_usd FROM {a.gold('list_prices')}")}
    jobs = a.collect(f"SELECT * FROM {a.gold('job_cost')} WHERE workspace_id IN ({a.ws_in})")
    tag_keys = list(model.TAG_COLUMNS)
    out: list[dict] = []
    counts = defaultdict(int)
    for c in cluster_inputs(a, inv, util, cost7):
        out += recs.cluster_recs(c, a.t)
    for w in warehouse_inputs(a, inv, util, cost7, cost30, prices):
        out += recs.warehouse_recs(w, a.t)
    for j in jobs:
        out += recs.job_recs({**j, "jobs_to_all_purpose_price_ratio": j.get("all_purpose_jobs_price_ratio"),
                              "all_purpose_hours": j.get("all_purpose_task_hours"),
                              "last_run_at": str(j.get("last_run_at")) if j.get("last_run_at") else None}, a.t)
    for e in serving_inputs(a, inv, util, cost7, cost30):
        out += recs.serving_recs(e, a.t)
    for u in untagged_inputs(a, tag_keys):
        out += recs.untagged_recs(u, a.t)
    previous = a.carry("optimization_recs", "rec_id", "first_seen_at")
    seen = set()
    rows = []
    for r in out:
        if r["rec_id"] in seen:
            continue
        seen.add(r["rec_id"])
        counts[r["rec_type"]] += 1
        rows.append({**r, "evidence": json.dumps(r["evidence"], sort_keys=True, default=str),
                     "action_params": json.dumps(r["action_params"], sort_keys=True) if r["action_params"] is not None else None,
                     "first_seen_at": previous.get(r["rec_id"], a.now)})
    rows.sort(key=lambda r: -(r["est_monthly_savings"] or 0))
    a.rows["recs_by_type"] = dict(counts)
    a.rows["recs_est_monthly_savings"] = round(sum(r["est_monthly_savings"] or 0 for r in rows), 2)
    from pyspark.sql import functions as F

    a.write(rows, RECS_DDL, "optimization_recs", history=True,
            transform=lambda df: df.withColumn("est_monthly_savings", F.col("est_monthly_savings").cast("decimal(18,2)")))
    H.log(f"recs: {dict(counts)} total est ${a.rows['recs_est_monthly_savings']:,.2f}/month")


def run(spark, args, snap):
    a = A(spark, args, snap)
    with H.timed("load daily"):
        daily = load_daily(a)
    with H.timed("anomalies"):
        build_anomalies(a, daily)
    with H.timed("forecast"):
        build_forecast(a, daily)
    with H.timed("recs"):
        build_recs(a)
    return a.rows


def main():
    args = parse_args(_extra)
    spark_io.run_task("collect", TASK, run, args)


# serverless spark_python_task executes the file with __file__ = None (and __name__ may not be "__main__")
if __name__ == "__main__" or globals().get("__file__") is None:
    main()
