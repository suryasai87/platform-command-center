"""collect_cost — cost-domain gold tables from system tables + live workspace APIs (contracts/data_contract.md → Cost).

Writes: cost_daily (90 d), cost_by_query (top 5 000, 30 d), job_cost (30 d), compute_inventory, utilization (7 d),
workspaces, estate_summary (+ hist), list_prices, labor_activity, and the cost rows of `coverage`.
Every number is billed (effective_cost) or list (list_cost) as labelled; estimates are only produced by analyze.py,
except job_cost.failed_run_cost and job_cost.all_purpose_cost (both basis estimate, see their method below).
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

from collector.common import spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.cost import helpers as H  # noqa: E402
from collector.cost import labor, model  # noqa: E402

TASK = "collect_cost"
NON_SUCCESS_EXCLUDED = ("SUCCEEDED", "SKIPPED")  # SKIPPED runs never started (no spend) — not counted as failed


def _extra(p):
    p.add_argument("--tag-keys", dest="tag_keys", default="",
                   help="JSON {logical tag: [custom_tags keys…]} (defaults: model.DEFAULT_TAG_KEYS)")
    p.add_argument("--days", type=int, default=90, help="cost_daily window (days, incl. today)")
    p.add_argument("--labor-months", dest="labor_months", type=int, default=3,
                   help="labor_activity: current month + N-1 previous months")


# ───────────────────────────────────────────────────────────────────────── context ──
class Ctx:
    def __init__(self, spark, args, snap):
        self.spark, self.args, self.snap = spark, args, snap
        self.now = spark_io.snapshot_ts(snap)
        self.today = self.now.date()
        self.ws = spark_io.workspace_ids(args)
        self.self_ws = spark_io.current_workspace_id()
        self.ws_in = H.in_list(self.ws)
        self.tag_keys = model.parse_tag_keys(args.tag_keys)
        self.sandbox = H.sandbox_keys(spark, args)
        self.rows: dict = {}
        self.coverage: list[dict] = []
        self.w = None
        if self.self_ws in self.ws:
            try:
                self.w = H.workspace_client()
            except Exception as e:  # noqa: BLE001
                H.log(f"WARN no workspace client ({e}) — API inventory skipped")

    def sql(self, statement):
        return spark_io.sql(self.spark, statement)

    def write(self, df, table, **kw):
        n = spark_io.write_gold(self.spark, df, self.args, table, snapshot_id=self.snap, **kw)
        self.rows[table] = n
        return n

    def cov(self, key, label, status, detail, row_count=None, integration=None, docs=None):
        self.coverage.append({"source_key": key, "domain": "cost", "label": label, "status": status,
                              "detail": detail, "row_count": row_count, "last_collected_at": self.now,
                              "integration_required": integration, "docs_url": docs})


def _latest(table: str, id_cols: str, ws_in: str, cols: str, extra_where: str = "") -> str:
    """Latest row per id of an SCD system table (by change_time)."""
    return (f"SELECT {cols} FROM (SELECT *, row_number() OVER (PARTITION BY workspace_id, {id_cols} "
            f"ORDER BY change_time DESC) AS _rn FROM {table} WHERE workspace_id IN ({ws_in}) {extra_where}) WHERE _rn = 1")


# ───────────────────────────────────────────────────────────────────────── cost_daily ──
def joined_billing_sql(c: Ctx, start_ts: dt.datetime) -> str:
    """system.billing.cost ⟕ system.billing.usage (related_usage_record_id = record_id) with flat m_* metadata."""
    meta = ",\n       ".join(model.meta_select_sql())
    run_as = "u.identity_metadata.run_as"
    owned_by = "u.identity_metadata.owned_by"
    created_by = "u.identity_metadata.created_by"
    return f"""
SELECT c.workspace_id, c.record_type, c.usage_start_time, c.billing_origin_product, c.sku_name,
       CAST(c.list_cost AS DOUBLE) AS list_cost, CAST(c.effective_cost AS DOUBLE) AS effective_cost,
       u.record_id IS NOT NULL AS matched, u.usage_unit, CAST(u.usage_quantity AS DOUBLE) AS usage_quantity,
       u.custom_tags, u.product_features.is_serverless AS pf_is_serverless,
       {run_as} AS id_run_as, {owned_by} AS id_owned_by, {created_by} AS id_created_by,
       {meta}
FROM system.billing.cost c
LEFT JOIN system.billing.usage u
  ON c.related_usage_record_id = u.record_id
 AND u.workspace_id IN ({c.ws_in})
 AND u.usage_date >= {H.date_lit((start_ts - dt.timedelta(days=2)).date())}
WHERE c.workspace_id IN ({c.ws_in}) AND c.usage_start_time >= {H.ts_lit(start_ts)}"""


def build_cost_daily(c: Ctx):
    start = dt.datetime.combine(c.today - dt.timedelta(days=c.args.days - 1), dt.time())
    rtype, rid, rname = model.resource_sql("billing_origin_product")
    ident, ident_type = model.identity_sql("id_run_as", "id_owned_by", "id_created_by")
    tags = ",\n       ".join(model.tags_sql(c.tag_keys, "custom_tags"))
    c.spark.sql(joined_billing_sql(c, start)).createOrReplaceTempView("pcc_billing_joined")

    # coverage: join match rate over the window
    m = c.sql("""SELECT count(*) AS n, count_if(matched) AS matched, sum(effective_cost) AS billed,
                        sum(CASE WHEN matched THEN effective_cost END) AS billed_matched,
                        min(CASE WHEN NOT matched THEN usage_start_time END) AS first_unmatched
                 FROM pcc_billing_joined""").collect()[0].asDict()
    n, matched = int(m["n"] or 0), int(m["matched"] or 0)
    rate_rows = (matched / n) if n else 0.0
    rate_cost = (float(m["billed_matched"] or 0) / float(m["billed"])) if m["billed"] else 0.0
    c.cov("billing_cost_usage_join", "system.billing.cost ⋈ system.billing.usage",
          "live" if rate_rows >= 0.99 else "partial",
          f"cost.related_usage_record_id = usage.record_id over {c.args.days} d: {matched:,} of {n:,} cost rows matched "
          f"({rate_rows * 100:.2f} %), {rate_cost * 100:.2f} % of billed $; unmatched rows (from "
          f"{m['first_unmatched']}) are the newest hours not yet in usage — they still count with null metadata",
          row_count=n)
    H.log(f"usage join match rate rows={rate_rows:.4%} cost={rate_cost:.4%} (n={n})")

    c.spark.sql(f"""
SELECT to_date(usage_start_time) AS usage_date, workspace_id, billing_origin_product, sku_name, usage_unit,
       coalesce(pf_is_serverless, upper(sku_name) LIKE '%SERVERLESS%') AS is_serverless,
       {rtype} AS resource_type, {rid} AS resource_id, {rname} AS usage_name,
       nullif(trim(m_job_id), '') AS job_id, nullif(trim(m_dlt_pipeline_id), '') AS pipeline_id,
       nullif(trim(m_warehouse_id), '') AS warehouse_id, nullif(trim(m_cluster_id), '') AS cluster_id,
       coalesce(nullif(trim(m_endpoint_name), ''), nullif(trim(m_ai_gateway_endpoint_name), '')) AS endpoint_name,
       nullif(trim(m_app_name), '') AS app_name,
       {ident} AS identity, {ident_type} AS identity_type,
       {tags},
       usage_quantity, list_cost, effective_cost
FROM pcc_billing_joined""").createOrReplaceTempView("pcc_billing_rows")

    lakebase_names = []
    if c.w is not None:
        for p in c.api_projects:
            uid = p.get("uid")
            if uid:
                st = p.get("status") or {}
                lakebase_names.append({"workspace_id": c.self_ws, "uid": uid,
                                       "name": p.get("project_id") or st.get("display_name") or uid})
    spark_io.rows_to_df(c.spark, lakebase_names or [{"workspace_id": None, "uid": None, "name": None}],
                        "workspace_id STRING, uid STRING, name STRING").createOrReplaceTempView("pcc_lakebase_names")

    df = c.spark.sql(f"""
WITH agg AS (
  SELECT usage_date, workspace_id, billing_origin_product, sku_name, usage_unit, is_serverless, resource_type,
         resource_id, max(usage_name) AS usage_name, job_id, pipeline_id, warehouse_id, cluster_id, endpoint_name,
         app_name, identity, identity_type, tag_business_unit, tag_department, tag_team, tag_environment,
         tag_project, tag_cost_center,
         sum(usage_quantity) AS usage_quantity, sum(list_cost) AS list_cost, sum(effective_cost) AS billed_cost
  FROM pcc_billing_rows
  GROUP BY usage_date, workspace_id, billing_origin_product, sku_name, usage_unit, is_serverless, resource_type,
           resource_id, job_id, pipeline_id, warehouse_id, cluster_id, endpoint_name, app_name, identity,
           identity_type, tag_business_unit, tag_department, tag_team, tag_environment, tag_project, tag_cost_center
),
jobs AS ({_latest('system.lakeflow.jobs', 'job_id', c.ws_in, 'workspace_id, job_id, name')}),
pipes AS ({_latest('system.lakeflow.pipelines', 'pipeline_id', c.ws_in, 'workspace_id, pipeline_id, name')}),
whs AS ({_latest('system.compute.warehouses', 'warehouse_id', c.ws_in, 'workspace_id, warehouse_id, warehouse_name')}),
cls AS ({_latest('system.compute.clusters', 'cluster_id', c.ws_in, 'workspace_id, cluster_id, cluster_name')}),
wsn AS (SELECT workspace_id, workspace_name FROM system.access.workspaces_latest WHERE workspace_id IN ({c.ws_in}))
SELECT a.usage_date, a.workspace_id, wsn.workspace_name, a.billing_origin_product, a.sku_name, a.usage_unit,
       a.is_serverless, a.resource_type, a.resource_id,
       coalesce(CASE a.resource_type WHEN 'JOB' THEN jobs.name WHEN 'PIPELINE' THEN pipes.name
                                     WHEN 'SQL_WAREHOUSE' THEN whs.warehouse_name WHEN 'CLUSTER' THEN cls.cluster_name
                                     WHEN 'LAKEBASE' THEN lb.name END,
                a.usage_name, a.resource_id) AS resource_name,
       a.job_id, a.pipeline_id, a.warehouse_id, a.cluster_id, a.endpoint_name, a.app_name, a.identity, a.identity_type,
       a.tag_business_unit, a.tag_department, a.tag_team, a.tag_environment, a.tag_project, a.tag_cost_center,
       round(a.usage_quantity, 6) AS usage_quantity, round(a.list_cost, 6) AS list_cost,
       round(a.billed_cost, 6) AS billed_cost, round(a.list_cost - a.billed_cost, 6) AS discount_cost
FROM agg a
LEFT JOIN wsn ON wsn.workspace_id = a.workspace_id
LEFT JOIN jobs ON a.resource_type = 'JOB' AND jobs.workspace_id = a.workspace_id AND jobs.job_id = a.resource_id
LEFT JOIN pipes ON a.resource_type = 'PIPELINE' AND pipes.workspace_id = a.workspace_id AND pipes.pipeline_id = a.resource_id
LEFT JOIN whs ON a.resource_type = 'SQL_WAREHOUSE' AND whs.workspace_id = a.workspace_id AND whs.warehouse_id = a.resource_id
LEFT JOIN cls ON a.resource_type = 'CLUSTER' AND cls.workspace_id = a.workspace_id AND cls.cluster_id = a.resource_id
LEFT JOIN pcc_lakebase_names lb ON a.resource_type = 'LAKEBASE' AND lb.workspace_id = a.workspace_id AND lb.uid = a.resource_id""")
    n_rows = c.write(df, "cost_daily", cluster_by=["usage_date", "workspace_id"])

    # reconciliation: Σ billed (gold) vs Σ effective_cost (source) over the last 30 complete days
    lo, hi = c.today - dt.timedelta(days=30), c.today - dt.timedelta(days=1)
    gold = c.sql(f"SELECT sum(billed_cost) AS b, sum(list_cost) AS l FROM {spark_io.fq(c.args, 'cost_daily')} "
                 f"WHERE usage_date BETWEEN {H.date_lit(lo)} AND {H.date_lit(hi)}").collect()[0]
    src = c.sql(f"SELECT sum(effective_cost) AS b, sum(list_cost) AS l FROM system.billing.cost WHERE workspace_id IN "
                f"({c.ws_in}) AND to_date(usage_start_time) BETWEEN {H.date_lit(lo)} AND {H.date_lit(hi)}").collect()[0]
    gb, sb = float(gold["b"] or 0), float(src["b"] or 0)
    diff = (abs(gb - sb) / sb * 100) if sb else 0.0
    c.rows["reconciliation"] = {"window": f"{lo}..{hi}", "gold_billed": round(gb, 2), "source_effective": round(sb, 2),
                                "diff_pct": round(diff, 4)}
    H.log(f"reconciliation {lo}..{hi}: gold billed ${gb:,.2f} vs source effective_cost ${sb:,.2f} ({diff:.4f} %)")
    c.cov("billing_cost", "Billed cost (system.billing.cost)", "live",
          f"effective_cost = billed (after negotiated discounts), list_cost = list; {c.args.days} d at day × workspace × "
          f"sku × resource × identity grain. Reconciliation {lo}..{hi}: gold ${gb:,.2f} vs source ${sb:,.2f} "
          f"(Δ {diff:.4f} %).", row_count=n_rows)


# ───────────────────────────────────────────────────────────────────────── cost_by_query ──
def build_cost_by_query(c: Ctx):
    lo = c.today - dt.timedelta(days=30)
    df = c.spark.sql(f"""
WITH a AS (
  SELECT usage_metadata.sql.statement_id AS statement_id, workspace_id, min(usage_date) AS usage_date,
         max(usage_metadata.sql.warehouse_id) AS warehouse_id, max(identity_metadata.executed_by) AS executed_by_a,
         sum(CAST(active_usage_list_cost AS DOUBLE)) AS attributed_list_cost,
         max(to_json(granular_tags.query_tags)) AS tags_a
  FROM system.billing.attributed_cost
  WHERE workspace_id IN ({c.ws_in}) AND usage_date >= {H.date_lit(lo)}
    AND usage_metadata.sql.statement_id IS NOT NULL
  GROUP BY 1, 2
), top AS (SELECT * FROM a ORDER BY attributed_list_cost DESC LIMIT 5000),
q AS (
  SELECT statement_id, workspace_id, executed_by, statement_type, statement_text, total_duration_ms, read_bytes,
         compute.warehouse_id AS q_warehouse_id, query_tags
  FROM system.query.history
  WHERE workspace_id IN ({c.ws_in}) AND start_time >= {H.ts_lit(dt.datetime.combine(lo - dt.timedelta(days=2), dt.time()))}
)
SELECT top.statement_id, top.usage_date, top.workspace_id, coalesce(top.warehouse_id, q.q_warehouse_id) AS warehouse_id,
       coalesce(q.executed_by, top.executed_by_a) AS executed_by, q.statement_type,
       substr(q.statement_text, 1, 300) AS query_preview, q.total_duration_ms AS duration_ms, q.read_bytes,
       round(top.attributed_list_cost, 6) AS attributed_list_cost,
       coalesce(CASE WHEN size(q.query_tags) > 0 THEN to_json(q.query_tags) END, top.tags_a) AS query_tags
FROM top LEFT JOIN q ON q.statement_id = top.statement_id AND q.workspace_id = top.workspace_id""")
    n = c.write(df, "cost_by_query")
    stats = c.sql(f"""SELECT count(*) n, min(usage_date) lo, max(usage_date) hi, round(sum(active_usage_list_cost), 2) c
                     FROM system.billing.attributed_cost WHERE workspace_id IN ({c.ws_in})
                       AND usage_date >= {H.date_lit(lo)}""").collect()[0]
    c.cov("attributed_cost", "Per-statement attributed cost (system.billing.attributed_cost)",
          "live" if stats["n"] else "not_available",
          f"basis LIST (attributed cost is list-priced): {stats['n']:,} statement rows {stats['lo']}..{stats['hi']} "
          f"(${stats['c'] or 0:,} list); SQL warehouse statements only — other compute is not attributed per query. "
          f"cost_by_query keeps the top 5 000 by cost.", row_count=n)


# ───────────────────────────────────────────────────────────────────────── job_cost ──
def build_job_cost(c: Ctx):
    lo = c.today - dt.timedelta(days=29)
    lo_ts = dt.datetime.combine(lo, dt.time())
    excluded = H.in_list(NON_SUCCESS_EXCLUDED)
    c.spark.sql(f"""
SELECT workspace_id, nullif(trim(m_job_id), '') AS job_id, nullif(trim(m_job_run_id), '') AS run_id,
       CASE WHEN coalesce(pf_is_serverless, upper(sku_name) LIKE '%SERVERLESS%') THEN 'serverless'
            WHEN billing_origin_product = 'ALL_PURPOSE' THEN 'all_purpose' ELSE 'job_cluster' END AS kind,
       effective_cost
FROM pcc_billing_joined
WHERE usage_start_time >= {H.ts_lit(lo_ts)} AND nullif(trim(m_job_id), '') IS NOT NULL""").createOrReplaceTempView("pcc_job_billing")
    sbx = H.in_list(sorted(k.split(":", 1)[1] for k in c.sandbox if k.startswith("JOB:")) or ["-"])
    df = c.spark.sql(f"""
WITH runs AS (
  SELECT workspace_id, job_id, run_id, min(period_start_time) AS started_at, max(period_end_time) AS ended_at,
         max_by(result_state, period_end_time) FILTER (WHERE result_state IS NOT NULL AND result_state <> '') AS final_state
  FROM system.lakeflow.job_run_timeline
  WHERE workspace_id IN ({c.ws_in}) AND period_start_time >= {H.ts_lit(lo_ts - dt.timedelta(days=1))}
  GROUP BY 1, 2, 3
  HAVING min(period_start_time) >= {H.ts_lit(lo_ts)}
),
run_cost AS (SELECT workspace_id, job_id, run_id, sum(effective_cost) AS billed FROM pcc_job_billing GROUP BY 1, 2, 3),
job_billing AS (SELECT workspace_id, job_id, sum(effective_cost) AS billed FROM pcc_job_billing GROUP BY 1, 2),
kind AS (SELECT workspace_id, job_id, max_by(kind, billed) AS compute_kind
         FROM (SELECT workspace_id, job_id, kind, sum(effective_cost) AS billed FROM pcc_job_billing GROUP BY 1, 2, 3)
         GROUP BY 1, 2),
run_stats AS (
  SELECT r.workspace_id, r.job_id, count(*) AS runs,
         count_if(r.final_state IS NOT NULL AND r.final_state NOT IN ({excluded})) AS failed_runs,
         sum(CASE WHEN r.final_state IS NOT NULL AND r.final_state NOT IN ({excluded}) THEN rc.billed END) AS failed_run_cost,
         avg(CASE WHEN r.final_state IS NOT NULL THEN (unix_timestamp(r.ended_at) - unix_timestamp(r.started_at)) / 60.0 END) AS avg_duration_min,
         max(r.started_at) AS last_run_at
  FROM runs r LEFT JOIN run_cost rc ON rc.workspace_id = r.workspace_id AND rc.job_id = r.job_id AND rc.run_id = r.run_id
  GROUP BY 1, 2
),
meta AS ({_latest('system.lakeflow.jobs', 'job_id', c.ws_in,
                  'workspace_id, job_id, name, coalesce(run_as_user_name, run_as) AS run_as, creator_user_name, '
                  'trigger_type, paused, delete_time')}),
cl AS ({_latest('system.compute.clusters', 'cluster_id', c.ws_in, 'workspace_id, cluster_id, cluster_source')}),
ap_tasks AS (
  SELECT t.workspace_id, t.job_id, t.x.cluster_id AS cluster_id,
         sum(unix_timestamp(t.period_end_time) - unix_timestamp(t.period_start_time)) / 3600.0 AS hours
  FROM (SELECT tt.workspace_id, tt.job_id, tt.period_start_time, tt.period_end_time, x
        FROM system.lakeflow.job_task_run_timeline tt LATERAL VIEW explode(tt.compute) e AS x
        WHERE tt.workspace_id IN ({c.ws_in}) AND tt.period_start_time >= {H.ts_lit(lo_ts)}) t
  JOIN cl ON cl.workspace_id = t.workspace_id AND cl.cluster_id = t.x.cluster_id AND cl.cluster_source IN ('UI', 'API')
  WHERE t.x.cluster_id IS NOT NULL
  GROUP BY t.workspace_id, t.job_id, t.x.cluster_id
),
ap_rate AS (
  SELECT workspace_id, m_cluster_id AS cluster_id, sum(effective_cost) AS billed,
         count(DISTINCT date_trunc('hour', usage_start_time)) AS hours, max_by(sku_name, effective_cost) AS sku_name
  FROM pcc_billing_joined
  WHERE billing_origin_product = 'ALL_PURPOSE' AND usage_start_time >= {H.ts_lit(lo_ts)}
  GROUP BY 1, 2
),
prices AS (SELECT sku_name, CAST(pricing.default AS DOUBLE) AS price
           FROM system.billing.list_prices WHERE price_end_time IS NULL AND currency_code = 'USD'),
ap AS (
  SELECT t.workspace_id, t.job_id, sum(t.hours) AS ap_hours,
         sum(least(t.hours * r.billed / greatest(r.hours, 1), r.billed)) AS ap_cost,
         max(pj.price / pa.price) AS ratio
  FROM ap_tasks t JOIN ap_rate r ON r.workspace_id = t.workspace_id AND r.cluster_id = t.cluster_id
  LEFT JOIN prices pa ON pa.sku_name = r.sku_name
  LEFT JOIN prices pj ON pj.sku_name = replace(r.sku_name, 'ALL_PURPOSE_COMPUTE', 'JOBS_COMPUTE')
  GROUP BY 1, 2
),
ids AS (SELECT workspace_id, job_id FROM job_billing UNION SELECT workspace_id, job_id FROM run_stats)
SELECT ids.job_id, ids.workspace_id, coalesce(meta.name, ids.job_id) AS job_name, meta.run_as,
       meta.creator_user_name AS creator, coalesce(kind.compute_kind, 'serverless') AS compute_kind,
       coalesce(rs.runs, 0) AS runs, coalesce(rs.failed_runs, 0) AS failed_runs,
       round(coalesce(jb.billed, 0), 6) AS billed_cost, round(coalesce(rs.failed_run_cost, 0), 6) AS failed_run_cost,
       round(rs.avg_duration_min, 2) AS avg_duration_min, rs.last_run_at,
       ids.job_id IN ({sbx}) AS is_sandbox,
       meta.trigger_type IN ('CRON', 'PERIODIC') AS has_schedule, meta.paused AS schedule_paused,
       round(ap.ap_hours, 3) AS all_purpose_task_hours, round(ap.ap_cost, 6) AS all_purpose_cost,
       round(ap.ratio, 4) AS all_purpose_jobs_price_ratio
FROM ids
LEFT JOIN job_billing jb ON jb.workspace_id = ids.workspace_id AND jb.job_id = ids.job_id
LEFT JOIN run_stats rs ON rs.workspace_id = ids.workspace_id AND rs.job_id = ids.job_id
LEFT JOIN kind ON kind.workspace_id = ids.workspace_id AND kind.job_id = ids.job_id
LEFT JOIN meta ON meta.workspace_id = ids.workspace_id AND meta.job_id = ids.job_id
LEFT JOIN ap ON ap.workspace_id = ids.workspace_id AND ap.job_id = ids.job_id""")
    c.write(df, "job_cost")


# ───────────────────────────────────────────────────────────────────────── API inventory ──
def fetch_api(c: Ctx):
    """Live state of the collector's own workspace (other workspaces: system tables only)."""
    c.api = {"clusters": [], "warehouses": [], "endpoints": [], "apps": [], "pools": []}
    c.api_projects = []
    c.api_endpoint_detail = {}
    c.api_lakebase_state = {}
    if c.w is None:
        return
    w = c.w
    calls = {
        "clusters": lambda: H.api_list(w, "/api/2.1/clusters/list", "clusters", {"page_size": 100}),
        "warehouses": lambda: H.api_get(w, "/api/2.0/sql/warehouses").get("warehouses") or [],
        "endpoints": lambda: H.api_get(w, "/api/2.0/serving-endpoints").get("endpoints") or [],
        "apps": lambda: H.api_list(w, "/api/2.0/apps", "apps", {"page_size": 100}),
        "pools": lambda: H.api_get(w, "/api/2.0/instance-pools/list").get("instance_pools") or [],
        "projects": lambda: H.api_list(w, "/api/2.0/postgres/projects", "projects", {"page_size": 100}),
    }
    keys = list(calls)
    results = H.parallel_map(lambda k: calls[k](), keys, workers=6)
    for k, v in zip(keys, results):
        if k == "projects":
            c.api_projects = v or []
        else:
            c.api[k] = v or []
        if v is None:
            c.api_failed = getattr(c, "api_failed", []) + [k]
    H.log("API inventory: " + ", ".join(f"{k}={len(c.api[k])}" for k in c.api) + f", projects={len(c.api_projects)}")

    def endpoint_detail(name):
        return name, H.api_get(w, f"/api/2.0/serving-endpoints/{name}")
    # provisioned (non pay-per-token) endpoints only: databricks-* are Databricks-hosted pay-per-token endpoints
    names = [e["name"] for e in c.api["endpoints"] if e.get("name") and not e["name"].startswith("databricks-")
             and not any((s.get("foundation_model") or s.get("external_model"))
                         for s in ((e.get("config") or {}).get("served_entities") or []))]
    for r in H.parallel_map(endpoint_detail, names, workers=8):
        if r:
            c.api_endpoint_detail[r[0]] = r[1]

    def lakebase_state(p):
        pid = p.get("project_id") or (p.get("name") or "").split("/")[-1]
        branches = H.api_list(w, f"/api/2.0/postgres/projects/{pid}/branches", "branches", {"page_size": 100})
        default = next((b for b in branches if (b.get("status") or {}).get("default")), branches[0] if branches else None)
        if not default:
            return p.get("uid"), {"state": "NO_BRANCH"}
        eps = H.api_list(w, f"/api/2.0/postgres/{default['name']}/endpoints", "endpoints", {"page_size": 100})
        rw = next((e for e in eps if (e.get("status") or {}).get("endpoint_type") == "ENDPOINT_TYPE_READ_WRITE"),
                  eps[0] if eps else None)
        st = (rw or {}).get("status") or {}
        return p.get("uid"), {"state": st.get("current_state") or (default.get("status") or {}).get("current_state"),
                              "min_cu": st.get("autoscaling_limit_min_cu"), "max_cu": st.get("autoscaling_limit_max_cu"),
                              "suspend": st.get("suspend_timeout_duration"),
                              "changed": (default.get("status") or {}).get("state_change_time")}
    for r in H.parallel_map(lakebase_state, c.api_projects, workers=8):
        if r and r[0]:
            c.api_lakebase_state[r[0]] = r[1]


INVENTORY_DDL = ("resource_key STRING, resource_type STRING, resource_id STRING, resource_name STRING, "
                 "workspace_id STRING, owner STRING, cluster_source STRING, state STRING, state_source STRING, "
                 "node_type STRING, driver_node_type STRING, min_workers BIGINT, max_workers BIGINT, "
                 "autotermination_minutes BIGINT, auto_stop_mins BIGINT, warehouse_size STRING, dbr_version STRING, "
                 "is_gpu BOOLEAN, is_serverless BOOLEAN, scale_to_zero_enabled BOOLEAN, usage_tracking_enabled BOOLEAN, "
                 "tags STRING, created_at TIMESTAMP, last_state_change_at TIMESTAMP")


def _secs(duration: str):
    try:
        return int(float(str(duration).rstrip("s")))
    except (TypeError, ValueError):
        return None


def api_inventory_rows(c: Ctx, gpu_nodes: set) -> list[dict]:
    ws = c.self_ws
    rows = []
    for cl in c.api["clusters"]:
        aut = cl.get("autoscale") or {}
        nw = cl.get("num_workers")
        rows.append({
            "resource_type": "CLUSTER", "resource_id": cl.get("cluster_id"), "resource_name": cl.get("cluster_name"),
            "owner": cl.get("creator_user_name") or (cl.get("single_user_name")), "cluster_source": cl.get("cluster_source"),
            "state": cl.get("state"), "node_type": cl.get("node_type_id"), "driver_node_type": cl.get("driver_node_type_id"),
            "min_workers": aut.get("min_workers", nw), "max_workers": aut.get("max_workers", nw),
            "autotermination_minutes": cl.get("autotermination_minutes"), "dbr_version": cl.get("spark_version"),
            "is_gpu": (cl.get("node_type_id") in gpu_nodes) or (cl.get("driver_node_type_id") in gpu_nodes),
            "is_serverless": False, "tags": H.jdump(cl.get("custom_tags") or {}),
            "created_at": H.ms_to_ts(cl.get("start_time")),
            "last_state_change_at": H.ms_to_ts(cl.get("terminated_time") or cl.get("last_restarted_time")
                                               or cl.get("last_state_loss_time"))})
    for wh in c.api["warehouses"]:
        tags = {t.get("key"): t.get("value") for t in ((wh.get("tags") or {}).get("custom_tags") or [])}
        rows.append({
            "resource_type": "SQL_WAREHOUSE", "resource_id": wh.get("id"), "resource_name": wh.get("name"),
            "owner": wh.get("creator_name"), "state": wh.get("state"), "node_type": wh.get("warehouse_type"),
            "min_workers": wh.get("min_num_clusters"), "max_workers": wh.get("max_num_clusters"),
            "auto_stop_mins": wh.get("auto_stop_mins"), "warehouse_size": wh.get("cluster_size"), "is_gpu": False,
            "is_serverless": bool(wh.get("enable_serverless_compute")), "tags": H.jdump(tags)})
    for ep in c.api["endpoints"]:
        name = ep.get("name")
        det = c.api_endpoint_detail.get(name) or ep
        ents = (det.get("config") or {}).get("served_entities") or []
        stz = [e.get("scale_to_zero_enabled") for e in ents if "scale_to_zero_enabled" in e]
        wtypes = [e.get("workload_type") for e in ents if e.get("workload_type")]
        tags = {t.get("key"): t.get("value") for t in (ep.get("tags") or [])}
        ut = ((ep.get("ai_gateway") or {}).get("usage_tracking_config") or {}).get("enabled")
        rows.append({
            "resource_type": "SERVING_ENDPOINT", "resource_id": name, "resource_name": name, "owner": ep.get("creator"),
            "state": (ep.get("state") or {}).get("ready"), "node_type": ",".join(sorted(set(wtypes))) or None,
            "warehouse_size": ",".join(sorted({e.get("workload_size") for e in ents if e.get("workload_size")})) or None,
            "is_gpu": any(str(t).upper().startswith("GPU") for t in wtypes),
            "is_serverless": True, "scale_to_zero_enabled": (all(stz) if stz else None),
            "usage_tracking_enabled": bool(ut) if ut is not None else (True if name.startswith("databricks-") else None),
            "tags": H.jdump(tags), "created_at": H.ms_to_ts(ep.get("creation_timestamp")),
            "last_state_change_at": H.ms_to_ts(ep.get("last_updated_timestamp"))})
    for pl in c.api["pools"]:
        rows.append({
            "resource_type": "INSTANCE_POOL", "resource_id": pl.get("instance_pool_id"),
            "resource_name": pl.get("instance_pool_name"), "state": pl.get("state"), "node_type": pl.get("node_type_id"),
            "min_workers": pl.get("min_idle_instances"), "max_workers": pl.get("max_capacity"),
            "autotermination_minutes": pl.get("idle_instance_autotermination_minutes"),
            "dbr_version": ",".join(pl.get("preloaded_spark_versions") or []) or None,
            "is_gpu": pl.get("node_type_id") in gpu_nodes, "is_serverless": False,
            "tags": H.jdump(pl.get("custom_tags") or {})})
    for ap in c.api["apps"]:
        cs = ap.get("compute_status") or {}
        rows.append({
            "resource_type": "APP", "resource_id": ap.get("id") or ap.get("name"), "resource_name": ap.get("name"),
            "owner": ap.get("creator"), "state": cs.get("state"), "node_type": ap.get("compute_size"),
            "is_gpu": False, "is_serverless": True, "tags": H.jdump({}),
            "created_at": H.iso_to_ts(ap.get("create_time")), "last_state_change_at": H.iso_to_ts(ap.get("update_time"))})
    for p in c.api_projects:
        st = p.get("status") or {}
        dflt = st.get("default_endpoint_settings") or {}
        live = c.api_lakebase_state.get(p.get("uid")) or {}
        lo_cu, hi_cu = live.get("min_cu", dflt.get("autoscaling_limit_min_cu")), live.get("max_cu", dflt.get("autoscaling_limit_max_cu"))
        susp = _secs(live.get("suspend") or dflt.get("suspend_timeout_duration"))
        rows.append({
            "resource_type": "LAKEBASE_PROJECT", "resource_id": p.get("uid") or p.get("project_id"),
            "resource_name": p.get("project_id") or st.get("display_name"), "owner": st.get("owner"),
            "state": live.get("state"), "node_type": (f"{lo_cu}-{hi_cu} CU" if lo_cu is not None else None),
            "auto_stop_mins": (susp // 60) if susp else None, "is_gpu": False, "is_serverless": True,
            "tags": H.jdump({"pg_version": st.get("pg_version"), "display_name": st.get("display_name")}),
            "created_at": H.iso_to_ts(p.get("create_time")),
            "last_state_change_at": H.iso_to_ts(live.get("changed") or p.get("update_time"))})
    for r in rows:
        r["workspace_id"] = ws
        r["state_source"] = "api"
    return [r for r in rows if r.get("resource_id")]


def build_inventory(c: Ctx):
    gpu_nodes = {r["node_type"] for r in c.sql("SELECT node_type FROM system.compute.node_types WHERE gpu_count > 0").collect()}
    api_rows = api_inventory_rows(c, gpu_nodes)
    for r in api_rows:
        r["resource_key"] = f"{r['resource_type']}:{r['resource_id']}"
    api_df = spark_io.rows_to_df(c.spark, api_rows or [{}], INVENTORY_DDL)
    if not api_rows:
        api_df = api_df.limit(0)
    api_df.createOrReplaceTempView("pcc_inv_api")
    others = [w for w in c.ws if w != c.self_ws or c.w is None]
    parts = ["SELECT * FROM pcc_inv_api"]
    if others:
        o_in = H.in_list(others)
        gpu_in = H.in_list(sorted(gpu_nodes) or ["-"])
        parts.append(f"""
SELECT concat('CLUSTER:', cluster_id), 'CLUSTER', cluster_id, cluster_name, workspace_id, owned_by, cluster_source,
       'UNKNOWN', 'system_table', worker_node_type, driver_node_type,
       coalesce(min_autoscale_workers, worker_count), coalesce(max_autoscale_workers, worker_count),
       auto_termination_minutes, CAST(NULL AS BIGINT), CAST(NULL AS STRING), dbr_version,
       worker_node_type IN ({gpu_in}) OR driver_node_type IN ({gpu_in}), false, CAST(NULL AS BOOLEAN), CAST(NULL AS BOOLEAN),
       to_json(tags), create_time, change_time
FROM ({_latest('system.compute.clusters', 'cluster_id', o_in, '*')}) WHERE delete_time IS NULL AND cluster_source IN ('UI', 'API')""")
        parts.append(f"""
SELECT concat('SQL_WAREHOUSE:', warehouse_id), 'SQL_WAREHOUSE', warehouse_id, warehouse_name, workspace_id, created_by,
       CAST(NULL AS STRING), 'UNKNOWN', 'system_table', warehouse_type, CAST(NULL AS STRING), min_clusters, max_clusters,
       CAST(NULL AS BIGINT), auto_stop_minutes, warehouse_size, CAST(NULL AS STRING), false,
       warehouse_type IN ('SERVERLESS', 'REAL_TIME'), CAST(NULL AS BOOLEAN), CAST(NULL AS BOOLEAN),
       to_json(tags), CAST(NULL AS TIMESTAMP), change_time
FROM ({_latest('system.compute.warehouses', 'warehouse_id', o_in, '*')}) WHERE delete_time IS NULL""")
        parts.append(f"""
SELECT concat('SERVING_ENDPOINT:', endpoint_name), 'SERVING_ENDPOINT', endpoint_name, endpoint_name, workspace_id,
       created_by, CAST(NULL AS STRING), 'UNKNOWN', 'system_table', CAST(NULL AS STRING), CAST(NULL AS STRING),
       CAST(NULL AS BIGINT), CAST(NULL AS BIGINT), CAST(NULL AS BIGINT), CAST(NULL AS BIGINT), CAST(NULL AS STRING),
       CAST(NULL AS STRING), CAST(NULL AS BOOLEAN), true, CAST(NULL AS BOOLEAN), CAST(NULL AS BOOLEAN),
       CAST(NULL AS STRING), CAST(NULL AS TIMESTAMP), change_time
FROM (SELECT *, row_number() OVER (PARTITION BY workspace_id, endpoint_name ORDER BY change_time DESC) AS _rn
      FROM system.serving.served_entities WHERE workspace_id IN ({o_in})) WHERE _rn = 1 AND endpoint_delete_time IS NULL""")
        parts.append(f"""
SELECT concat('INSTANCE_POOL:', instance_pool_id), 'INSTANCE_POOL', instance_pool_id, instance_pool_name, workspace_id,
       CAST(NULL AS STRING), CAST(NULL AS STRING), 'UNKNOWN', 'system_table', node_type, CAST(NULL AS STRING),
       min_idle_instances, max_capacity, idle_instance_autotermination_minutes, CAST(NULL AS BIGINT),
       CAST(NULL AS STRING), preloaded_spark_version, node_type IN ({gpu_in}), false, CAST(NULL AS BOOLEAN),
       CAST(NULL AS BOOLEAN), to_json(tags), create_time, change_time
FROM ({_latest('system.compute.instance_pools', 'instance_pool_id', o_in, '*')}) WHERE delete_time IS NULL""")
    c.spark.sql(" UNION ALL ".join(f"({p})" for p in parts)).createOrReplaceTempView("pcc_inv_all")
    sbx = H.in_list(sorted(c.sandbox) or ["-"])
    lo = c.today - dt.timedelta(days=29)
    df = c.spark.sql(f"""
WITH cost AS (
  SELECT workspace_id,
         CASE resource_type WHEN 'LAKEBASE' THEN 'LAKEBASE_PROJECT' ELSE resource_type END AS resource_type,
         resource_id, sum(billed_cost) AS billed
  FROM {spark_io.fq(c.args, 'cost_daily')} WHERE usage_date >= {H.date_lit(lo)} AND resource_id IS NOT NULL
  GROUP BY 1, 2, 3
)
SELECT i.*, round(cost.billed, 6) AS billed_cost_30d, i.resource_key IN ({sbx}) AS is_sandbox
FROM pcc_inv_all i
LEFT JOIN cost ON cost.workspace_id = i.workspace_id AND cost.resource_type = i.resource_type AND cost.resource_id = i.resource_id""")
    c.write(df, "compute_inventory")


# ───────────────────────────────────────────────────────────────────────── utilization ──
def build_utilization(c: Ctx):
    now = c.now.replace(tzinfo=None)
    lo = now - dt.timedelta(days=7)
    lo_l, now_l = H.ts_lit(lo), H.ts_lit(now)
    tracked = [e["name"] for e in c.api["endpoints"]
               if e.get("name") and (e["name"].startswith("databricks-") or
                                     ((e.get("ai_gateway") or {}).get("usage_tracking_config") or {}).get("enabled"))]
    tracked_in = H.in_list(tracked or ["-"])
    self_l = H.in_list([c.self_ws])
    df = c.spark.sql(f"""
WITH nt AS (
  SELECT workspace_id, cluster_id,
         sum(CASE WHEN driver THEN unix_timestamp(end_time) - unix_timestamp(start_time) END) / 3600.0 AS running_hours,
         avg(cpu_user_percent + cpu_system_percent) AS avg_cpu, percentile_approx(cpu_user_percent + cpu_system_percent, 0.95) AS p95_cpu,
         avg(mem_used_percent) AS avg_mem
  FROM system.compute.node_timeline
  WHERE workspace_id IN ({c.ws_in}) AND start_time >= {lo_l}
  GROUP BY 1, 2
),
ev AS (
  SELECT workspace_id, warehouse_id, event_time, event_type, cluster_count,
         lead(event_time) OVER (PARTITION BY workspace_id, warehouse_id ORDER BY event_time) AS next_time
  FROM system.compute.warehouse_events
  WHERE workspace_id IN ({c.ws_in}) AND event_time >= {lo_l} - INTERVAL 14 DAYS
),
up AS (
  SELECT workspace_id, warehouse_id, greatest(event_time, {lo_l}) AS s, least(coalesce(next_time, {now_l}), {now_l}) AS e,
         greatest(coalesce(cluster_count, 1), 1) AS clusters
  FROM ev WHERE event_type IN ('STARTING', 'RUNNING', 'SCALED_UP', 'SCALED_DOWN')
            AND coalesce(next_time, {now_l}) > {lo_l}
),
up_hours AS (
  SELECT workspace_id, warehouse_id, h, clusters,
         (unix_timestamp(least(e, h + INTERVAL 1 HOUR)) - unix_timestamp(greatest(s, h))) / 3600.0 AS frac
  FROM up LATERAL VIEW explode(sequence(date_trunc('hour', s), date_trunc('hour', e), INTERVAL 1 HOUR)) x AS h
  WHERE e > s
),
qh AS (
  SELECT workspace_id, compute.warehouse_id AS warehouse_id, start_time, coalesce(end_time, start_time) AS end_time,
         execution_duration_ms, waiting_at_capacity_duration_ms, spilled_local_bytes
  FROM system.query.history
  WHERE workspace_id IN ({c.ws_in}) AND start_time >= {lo_l} AND compute.warehouse_id IS NOT NULL
),
busy AS (
  SELECT DISTINCT workspace_id, warehouse_id, h
  FROM qh LATERAL VIEW explode(sequence(date_trunc('hour', start_time), date_trunc('hour', end_time), INTERVAL 1 HOUR)) x AS h
),
wh_time AS (
  SELECT u.workspace_id, u.warehouse_id, sum(u.frac * u.clusters) AS running_hours,
         sum(CASE WHEN b.h IS NULL THEN u.frac * u.clusters ELSE 0 END) AS idle_running_hours
  FROM up_hours u LEFT JOIN busy b ON b.workspace_id = u.workspace_id AND b.warehouse_id = u.warehouse_id AND b.h = u.h
  WHERE u.frac > 0
  GROUP BY 1, 2
),
sessions AS (
  SELECT workspace_id, warehouse_id, count_if(event_type = 'STARTING') AS sessions
  FROM ev WHERE event_time >= {lo_l} GROUP BY 1, 2
),
wh_q AS (
  SELECT workspace_id, warehouse_id, count(*) AS query_count,
         percentile_approx(execution_duration_ms, 0.95) AS p95_exec_ms,
         count_if(waiting_at_capacity_duration_ms > 0) AS queued, count_if(spilled_local_bytes > 0) AS spilled
  FROM qh GROUP BY 1, 2
),
wh AS (
  SELECT coalesce(t.workspace_id, q.workspace_id, s.workspace_id) AS workspace_id,
         coalesce(t.warehouse_id, q.warehouse_id, s.warehouse_id) AS warehouse_id,
         t.running_hours, t.idle_running_hours, s.sessions, q.query_count, q.p95_exec_ms, q.queued, q.spilled
  FROM wh_time t FULL OUTER JOIN wh_q q ON q.workspace_id = t.workspace_id AND q.warehouse_id = t.warehouse_id
  FULL OUTER JOIN sessions s ON s.workspace_id = coalesce(t.workspace_id, q.workspace_id)
                            AND s.warehouse_id = coalesce(t.warehouse_id, q.warehouse_id)
),
se AS (
  SELECT DISTINCT workspace_id, served_entity_id, endpoint_name FROM system.serving.served_entities
  WHERE workspace_id IN ({c.ws_in})
),
req AS (
  SELECT eu.workspace_id, se.endpoint_name, count(*) AS requests
  FROM system.serving.endpoint_usage eu JOIN se ON se.workspace_id = eu.workspace_id AND se.served_entity_id = eu.served_entity_id
  WHERE eu.workspace_id IN ({c.ws_in}) AND eu.request_time >= {lo_l}
  GROUP BY 1, 2
),
inv_ep AS (SELECT workspace_id, resource_id AS endpoint_name FROM pcc_inv_all WHERE resource_type = 'SERVING_ENDPOINT'),
ep AS (
  SELECT coalesce(i.workspace_id, r.workspace_id) AS workspace_id, coalesce(i.endpoint_name, r.endpoint_name) AS endpoint_name,
         CASE WHEN r.requests IS NOT NULL THEN r.requests
              WHEN coalesce(i.workspace_id, r.workspace_id) IN ({self_l}) AND coalesce(i.endpoint_name, r.endpoint_name) IN ({tracked_in}) THEN 0
         END AS requests
  FROM inv_ep i FULL OUTER JOIN req r ON r.workspace_id = i.workspace_id AND r.endpoint_name = i.endpoint_name
)
SELECT concat('CLUSTER:', cluster_id) AS resource_key, 'CLUSTER' AS resource_type, workspace_id,
       round(running_hours, 3) AS running_hours, round(avg_cpu, 2) AS avg_cpu_pct, round(p95_cpu, 2) AS p95_cpu_pct,
       round(avg_mem, 2) AS avg_mem_pct, CAST(NULL AS BIGINT) AS query_count, CAST(NULL AS DOUBLE) AS idle_running_hours,
       CAST(NULL AS BIGINT) AS sessions, CAST(NULL AS DOUBLE) AS p95_exec_ms, CAST(NULL AS BIGINT) AS queued_queries,
       CAST(NULL AS BIGINT) AS spill_queries, CAST(NULL AS BIGINT) AS requests
FROM nt
UNION ALL
SELECT concat('SQL_WAREHOUSE:', warehouse_id), 'SQL_WAREHOUSE', workspace_id, round(coalesce(running_hours, 0), 3),
       NULL, NULL, NULL, coalesce(query_count, 0), round(coalesce(idle_running_hours, 0), 3), coalesce(sessions, 0),
       p95_exec_ms, coalesce(queued, 0), coalesce(spilled, 0), NULL
FROM wh WHERE warehouse_id IS NOT NULL
UNION ALL
SELECT concat('SERVING_ENDPOINT:', endpoint_name), 'SERVING_ENDPOINT', workspace_id, NULL, NULL, NULL, NULL, NULL, NULL,
       NULL, NULL, NULL, NULL, requests
FROM ep WHERE endpoint_name IS NOT NULL""")
    n = c.write(df, "utilization")
    cnt = c.sql(f"SELECT count(*) n, count(DISTINCT cluster_id) cl FROM system.compute.node_timeline "
                f"WHERE workspace_id IN ({c.ws_in}) AND start_time >= {lo_l}").collect()[0]
    c.cov("node_timeline", "Cluster CPU / memory (system.compute.node_timeline)", "live" if cnt["n"] else "partial",
          f"{cnt['n']:,} node-minute rows for {cnt['cl']} classic clusters in 7 d; serverless compute (notebooks, jobs, "
          "SQL, apps) exposes no node telemetry, so CPU-based idle/undersize rules cover classic clusters only",
          row_count=int(cnt["n"]))
    qcnt = c.sql(f"SELECT count(*) n, count(DISTINCT compute.warehouse_id) wh FROM system.query.history "
                 f"WHERE workspace_id IN ({c.ws_in}) AND start_time >= {lo_l}").collect()[0]
    c.cov("query_history", "SQL statement history (system.query.history)", "live",
          f"{qcnt['n']:,} statements in 7 d ({qcnt['wh']} warehouses); drives warehouse idle hours (warehouse up with no "
          "query in the hour, from system.compute.warehouse_events) and cost_by_query", row_count=int(qcnt["n"]))
    c.cov("serving_usage", "Serving requests (system.serving.endpoint_usage)", "partial",
          f"request counts only for endpoints with AI Gateway usage tracking (and Databricks-hosted pay-per-token "
          f"endpoints); {len(tracked)} tracked endpoints in the collector workspace — others show requests = unknown",
          row_count=n)


# ───────────────────────────────────────────────────────────────────────── workspaces / estate ──
def build_workspaces(c: Ctx):
    lo = c.today - dt.timedelta(days=29)
    api_ok = c.w is not None and not getattr(c, "api_failed", None)
    cov_self = {"billing": "live", "compute_system_tables": "live", "compute_api": "live" if api_ok else "partial",
                "apps_lakebase_inventory": "live" if api_ok else "not_available", "labor_audit": "live"}
    cov_other = {"billing": "live", "compute_system_tables": "live", "compute_api": "not_available",
                 "apps_lakebase_inventory": "not_available", "labor_audit": "live"}
    df = c.spark.sql(f"""
WITH b AS (SELECT workspace_id, sum(effective_cost) AS billed FROM system.billing.cost
           WHERE workspace_id IN ({c.ws_in}) AND usage_start_time >= {H.ts_lit(dt.datetime.combine(lo, dt.time()))}
           GROUP BY 1),
ids AS (SELECT explode(array({c.ws_in})) AS workspace_id)
SELECT ids.workspace_id, wl.workspace_name, wl.workspace_url, wl.status, true AS is_monitored,
       ids.workspace_id = '{c.self_ws}' AS is_collector_workspace, round(coalesce(b.billed, 0), 6) AS billed_cost_30d,
       CASE WHEN ids.workspace_id = '{c.self_ws}' THEN '{json.dumps(cov_self, sort_keys=True)}'
            ELSE '{json.dumps(cov_other, sort_keys=True)}' END AS coverage
FROM ids LEFT JOIN system.access.workspaces_latest wl ON wl.workspace_id = ids.workspace_id
LEFT JOIN b ON b.workspace_id = ids.workspace_id""")
    c.write(df, "workspaces")
    est = c.spark.sql(f"""
WITH acct AS (SELECT workspace_id, sum(effective_cost) AS b, sum(list_cost) AS l FROM system.billing.cost
              WHERE usage_start_time >= {H.ts_lit(dt.datetime.combine(lo, dt.time()))} GROUP BY 1)
SELECT (SELECT count(*) FROM system.access.workspaces_latest) AS workspaces_total,
       (SELECT count_if(status = 'RUNNING') FROM system.access.workspaces_latest) AS workspaces_running,
       (SELECT count_if(b > 0) FROM acct) AS workspaces_with_spend_30d,
       (SELECT round(sum(b), 2) FROM acct) AS account_billed_30d,
       (SELECT round(sum(l), 2) FROM acct) AS account_list_30d,
       {len(c.ws)} AS monitored_workspaces""")
    c.write(est, "estate_summary", history=True)
    c.cov("account_estate", "Account estate counts (system.access.workspaces_latest + billing)", "live",
          "counts only (workspaces total / running / with spend, account billed & list 30 d) — names of workspaces that "
          "are not monitored are never stored", row_count=1)


# ───────────────────────────────────────────────────────────────────────── list prices ──
def build_list_prices(c: Ctx):
    df = c.spark.sql(f"""
WITH clouds AS (SELECT DISTINCT cloud FROM system.billing.usage WHERE workspace_id IN ({c.ws_in})
                  AND usage_date >= {H.date_lit(c.today - dt.timedelta(days=7))})
SELECT sku_name, cloud, usage_unit, price_usd FROM (
  SELECT p.sku_name, p.cloud, p.usage_unit, CAST(p.pricing.default AS DOUBLE) AS price_usd,
         row_number() OVER (PARTITION BY p.sku_name ORDER BY CASE WHEN p.cloud IN (SELECT cloud FROM clouds) THEN 0 ELSE 1 END,
                            p.price_start_time DESC) AS _rn
  FROM system.billing.list_prices p WHERE p.price_end_time IS NULL AND p.currency_code = 'USD'
) WHERE _rn = 1""")
    c.write(df, "list_prices")


# ───────────────────────────────────────────────────────────────────────── labour ──
def _admin_roles_fallback(c: Ctx, principals: list[str]) -> dict:
    """{email: role} from SCIM `admins` (direct members) + metastore owner, when the security tables are missing."""
    roles = {}
    if c.w is None or not principals:
        return roles
    try:
        g = H.api_get(c.w, "/api/2.0/preview/scim/v2/Groups", {"filter": 'displayName eq "admins"', "attributes": "members"})
        members = {m.get("value") for grp in (g.get("Resources") or []) for m in (grp.get("members") or [])}
        owner = (H.api_get(c.w, "/api/2.1/unity-catalog/metastore_summary") or {}).get("owner")

        def lookup(email):
            r = H.api_get(c.w, "/api/2.0/preview/scim/v2/Users", {"filter": f'userName eq "{email}"', "attributes": "id"})
            ids = {u.get("id") for u in (r.get("Resources") or [])}
            return email, bool(ids & members)
        for res in H.parallel_map(lookup, principals, workers=8):
            if res:
                email, is_admin = res
                roles[email] = "metastore_admin" if owner and owner.lower() == email else (
                    "workspace_admin" if is_admin else "operator")
    except Exception as e:  # noqa: BLE001
        H.log(f"WARN admin-role fallback failed: {e}")
    return roles


def build_labor(c: Ctx):
    first = c.today.replace(day=1)
    for _ in range(max(c.args.labor_months, 1) - 1):
        first = (first - dt.timedelta(days=1)).replace(day=1)
    lo_ts = H.ts_lit(dt.datetime.combine(first, dt.time()))
    pe = spark_io.fq(c.args, "privilege_events")
    union_pe = ""
    if spark_io.table_exists(c.spark, pe):
        kinds = H.in_list(sorted(labor.LABOR_CHANGE_KINDS))
        union_pe = f"""
  UNION ALL
  SELECT event_id, lower(actor) AS actor, event_time FROM {pe}
  WHERE event_time >= {lo_ts} AND actor_type = 'USER' AND actor LIKE '%@%' AND change_kind IN ({kinds})
    AND workspace_id IN ({c.ws_in})"""
    ev = f"""
  SELECT event_id, lower(user_identity.email) AS actor, event_time FROM system.access.audit
  WHERE workspace_id IN ({c.ws_in}) AND event_date >= {H.date_lit(first)}
    AND {labor.action_filter_sql()} AND {labor.human_filter_sql()}{union_pe}"""
    agg = c.sql(f"""
SELECT date_format(event_time, 'yyyy-MM') AS month, actor AS principal_name,
       count(DISTINCT floor(unix_timestamp(event_time) / {labor.BUCKET_SECONDS})) * {labor.HOURS_PER_BUCKET} AS active_hours,
       count(*) AS action_count
FROM (SELECT event_id, max(actor) AS actor, max(event_time) AS event_time FROM ({ev}) GROUP BY event_id)
GROUP BY 1, 2""").collect()
    rows = [r.asDict() for r in agg]
    people = sorted({r["principal_name"] for r in rows})
    roles: dict = {}
    pt = spark_io.fq(c.args, "principals")
    role_src = "security principals table"
    if spark_io.table_exists(c.spark, pt) and people:
        for r in c.sql(f"SELECT lower(name) AS name, is_workspace_admin, is_metastore_admin FROM {pt} "
                       f"WHERE principal_type = 'USER'").collect():
            roles[r["name"]] = labor.role_for(r["is_workspace_admin"], r["is_metastore_admin"])
    else:
        role_src = "SCIM admins group (direct members) + metastore owner"
        roles = _admin_roles_fallback(c, people)
    out = [{"month": r["month"], "principal_key": f"USER:{r['principal_name']}", "principal_name": r["principal_name"],
            "role": roles.get(r["principal_name"], "operator"), "active_hours": float(r["active_hours"]),
            "action_count": int(r["action_count"])} for r in rows]
    df = spark_io.rows_to_df(c.spark, out or [{}], "month STRING, principal_key STRING, principal_name STRING, role STRING, "
                                                  "active_hours DOUBLE, action_count BIGINT")
    if not out:
        df = df.limit(0)
    n = c.write(df, "labor_activity")
    c.cov("labor_audit", "Admin / ops effort (workspace audit log)", "live",
          f"{n} principal-months since {first}: distinct 15-min buckets × 0.25 h with management actions by humans "
          f"(SPs, internal service calls and automatic warehouse starts excluded; UC grant changes from privilege_events "
          f"resolved to the monitored workspaces). CLI/SDK automation run under a person's identity counts as that "
          f"person's time. Role from the {role_src}. Basis estimate.", row_count=n)


# ───────────────────────────────────────────────────────────────────────── coverage ──
def static_coverage(c: Ctx):
    cnt = c.sql(f"SELECT count(*) n FROM system.billing.cloud_infra_cost WHERE workspace_id IN ({c.ws_in}) "
                f"AND usage_date >= {H.date_lit(c.today - dt.timedelta(days=30))}").collect()[0]["n"]
    if cnt:
        c.cov("cloud_infra_cost", "Cloud infrastructure cost (system.billing.cloud_infra_cost)", "live",
              f"{cnt:,} rows in 30 d (VM / storage / network cost as billed by the cloud provider)", row_count=int(cnt))
    else:
        c.cov("cloud_infra_cost", "Cloud infrastructure cost (VM, storage, network)", "not_available",
              "system.billing.cloud_infra_cost has no rows for the monitored workspaces — totals are Databricks DBU spend "
              "only; cloud VM / storage / network cost is never estimated as if billed", row_count=0,
              integration="AWS CUR / Azure Cost Management export into a UC table",
              docs="https://docs.databricks.com/aws/en/admin/system-tables/billing")
    c.cov("itsm", "Support / ticket effort (ITSM)", "not_available",
          "ticket counts and handling effort are not in any Databricks log — labour shows hands-on admin time only",
          integration="ServiceNow/Jira ticket + effort export")
    c.cov("notifications", "Alert notifications (Slack / email)", "partial",
          "in-app only; Slack/email need a webhook/secret", integration="Slack webhook or SMTP relay stored as an app secret")
    api_ok = c.w is not None and not getattr(c, "api_failed", None)
    c.cov("compute_inventory_api", "Live compute inventory (workspace APIs)", "live" if api_ok and len(c.ws) == 1 else "partial",
          f"clusters, SQL warehouses, serving endpoints, instance pools, apps and Lakebase projects with live state for the "
          f"collector's workspace{'' if api_ok else ' (some API calls failed: ' + ', '.join(getattr(c, 'api_failed', [])) + ')'}; "
          "other monitored workspaces come from the latest system.compute / system.serving rows (no apps / Lakebase)",
          integration=None if len(c.ws) == 1 else "per-workspace collector for live state of other workspaces")


# ───────────────────────────────────────────────────────────────────────── main ──
def run(spark, args, snap):
    c = Ctx(spark, args, snap)
    H.log(f"workspaces={c.ws} self={c.self_ws} snapshot={snap} tag_keys={json.dumps(c.tag_keys)}")
    steps = [("api", fetch_api), ("cost_daily", build_cost_daily), ("cost_by_query", build_cost_by_query),
             ("job_cost", build_job_cost), ("compute_inventory", build_inventory), ("utilization", build_utilization),
             ("workspaces", build_workspaces), ("list_prices", build_list_prices), ("labor_activity", build_labor),
             ("coverage", static_coverage)]
    timings = {}
    for name, fn in steps:
        t0 = dt.datetime.now()
        with H.timed(name):
            fn(c)
        timings[name] = round((dt.datetime.now() - t0).total_seconds(), 1)
    spark_io.upsert_coverage(spark, args, c.coverage)
    c.rows["coverage_rows"] = len(c.coverage)
    c.rows["timings_s"] = timings
    return c.rows


def main():
    args = parse_args(_extra)
    spark_io.run_task("collect", TASK, run, args)


# serverless spark_python_task executes the file with __file__ = None (and __name__ may not be "__main__")
if __name__ == "__main__" or globals().get("__file__") is None:
    main()
