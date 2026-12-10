"""audit_events — privilege_events + provisioning_events from system.access.audit (one scan feeds both).

    --mode backfill      last --backfill-days (14) days, scanned day by day (≤ --parallel day scans at once)
    --mode incremental   from the watermark (max event_time in privilege_events − 15 min) to now
                         (falls back to a backfill when the table is empty)

Account-level Unity Catalog / accounts rows carry workspace_id = '0' with request_params.workspace_id, so the scan
filters `workspace_id IN (:ws, '0') AND coalesce(request_params['workspace_id'], workspace_id) IN (:ws, '0')` and
keeps every scan inside one event_date partition. Rows are parsed in Python (collector.common.audit_parse — pure,
unit-tested) and MERGEd on event_id; privilege_events keeps 90 days, provisioning_events 30 days.
est_hourly_cost is an ESTIMATE: SQL warehouses = public DBU/h of the size × list price of the workspace's SQL SKU;
clusters = (max workers × worker + driver) × observed list $ per node-hour of that node type on this workspace
(p90 of full billing hours, last 30 days); null when no basis exists (serverless / apps / serving / Lakebase).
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
import time  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from collector.common import audit_parse, policy  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.common.spark_io import (  # noqa: E402
    UTC, fq, get_spark, rows_to_df, run_task, sql_str, table_exists, upsert_coverage, utcnow, workspace_ids,
    write_gold)

PRIVILEGE_DDL = (
    "event_id STRING, event_time TIMESTAMP, workspace_id STRING, service_name STRING, action_name STRING, "
    "actor STRING, actor_type STRING, target_principal STRING, securable_type STRING, securable STRING, "
    "privileges_added STRING, privileges_removed STRING, change_kind STRING, is_sensitive BOOLEAN, status_code INT, "
    "source_ip STRING, user_agent STRING, request_params STRING, is_sandbox BOOLEAN")
PROVISIONING_DDL = (
    "event_id STRING, event_time TIMESTAMP, workspace_id STRING, actor STRING, action_name STRING, "
    "resource_type STRING, resource_id STRING, resource_name STRING, size_label STRING, is_gpu BOOLEAN, "
    "est_hourly_cost DOUBLE, is_unusual BOOLEAN, is_sandbox BOOLEAN")
WATERMARK_OVERLAP = dt.timedelta(minutes=15)
CLUSTER_PROVISIONING = frozenset(p for p in policy.PROVISIONING_ACTIONS if p[0] == "clusters")
_UNRESOLVED: set = set()


# ───────────────────────────────────────────────────────────── scan ──
def _in_list(values) -> str:
    return ", ".join(sql_str(v) for v in sorted(set(values)))


def action_filter_sql() -> str:
    """WHERE fragment selecting every privilege + provisioning action (policy catalogue)."""
    pairs = sorted((policy.ACL_ACTIONS | policy.PROVISIONING_ACTIONS) - CLUSTER_PROVISIONING)
    pair_sql = " OR ".join(f"(service_name = {sql_str(s)} AND action_name = {sql_str(a)})" for s, a in pairs)
    # classic clusters only: Databricks-managed serverless VMs (kind SERVERLESS_*, e.g. serverless notebooks, the
    # Git agent, serverless SQL) and serverless pipeline ("nephos") clusters are not customer-provisioned compute
    pair_sql += (" OR (service_name = 'clusters' AND action_name IN ("
                 + _in_list(a for _, a in CLUSTER_PROVISIONING) + ") "
                 "AND coalesce(request_params['kind'], '') NOT LIKE 'SERVERLESS%' "
                 "AND request_params['nephos_virtual_worker_size'] IS NULL)")
    return (
        "((service_name = 'unityCatalog' AND (action_name IN (" + _in_list(policy.UC_PERMISSION_ACTIONS) + ") "
        "OR (action_name IN (" + _in_list(policy.UC_OWNER_ACTIONS) + ") AND request_params['owner'] IS NOT NULL "
        # Databricks-managed `system` catalog: internal service principals re-assert the owners of
        # system.__internal_* schemas ~25 K times/day (not customer-actionable) — excluded. Grants ON system.*
        # (updatePermissions, e.g. SELECT on system.billing) are kept.
        "AND NOT (lower(coalesce(request_params['full_name_arg'], request_params['name_arg'], "
        "request_params['full_name'], request_params['name'], '')) RLIKE '^`?system`?([.]|$)'))))"
        " OR (service_name = 'accounts' AND action_name IN (" + _in_list(policy.ACCOUNTS_ACTIONS) + "))"
        " OR ((service_name LIKE 'serving%' OR service_name IN (" + _in_list(policy.SERVING_SERVICES) + ")) "
        "AND (lower(action_name) LIKE '%acl%' OR action_name LIKE 'create%'))"
        f" OR {pair_sql})"
    )


def scan_sql(ws: list[str], lo: dt.datetime, hi: dt.datetime) -> str:
    wl = _in_list(list(ws) + ["0"])
    day = lo.astimezone(UTC).date().isoformat()
    return (
        "SELECT event_id, event_time, workspace_id, service_name, action_name, user_identity.email AS actor, "
        "request_params, response.status_code AS status_code, response.result AS result, "
        "source_ip_address AS source_ip, user_agent "
        "FROM system.access.audit "
        f"WHERE event_date = DATE'{day}' "
        f"AND event_time >= TIMESTAMP'{lo.astimezone(UTC):%Y-%m-%d %H:%M:%S}' "
        f"AND event_time < TIMESTAMP'{hi.astimezone(UTC):%Y-%m-%d %H:%M:%S}' "
        f"AND workspace_id IN ({wl}) AND coalesce(request_params['workspace_id'], workspace_id) IN ({wl}) "
        f"AND {action_filter_sql()}"
    )


def day_chunks(start: dt.datetime, end: dt.datetime) -> list[tuple[dt.datetime, dt.datetime]]:
    """[start, end) split at UTC midnights (each chunk = one event_date partition)."""
    out, lo = [], start.astimezone(UTC)
    end = end.astimezone(UTC)
    while lo < end:
        nxt = dt.datetime.combine(lo.date() + dt.timedelta(days=1), dt.time(0), tzinfo=UTC)
        hi = min(nxt, end)
        out.append((lo, hi))
        lo = hi
    return out


def _ev(row) -> dict:
    d = row.asDict()
    t = d.get("event_time")
    if isinstance(t, dt.datetime) and t.tzinfo is None:
        d["event_time"] = t.replace(tzinfo=UTC)
    d["request_params"] = dict(d.get("request_params") or {})
    return d


def scan_chunk(spark, ws, lo, hi) -> list[dict]:
    t0 = time.time()
    rows = [_ev(r) for r in spark.sql(scan_sql(ws, lo, hi)).collect()]
    print(f"[audit_events] scanned {lo:%Y-%m-%d %H:%M} → {hi:%Y-%m-%d %H:%M} UTC: {len(rows)} events in {time.time() - t0:.0f}s")
    return rows


# ───────────────────────────────────────────────────────────── context ──
def _safe(label, fn, default):
    try:
        return fn()
    except Exception as e:  # noqa: BLE001
        print(f"[audit_events] WARN {label} unavailable: {type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
        return default


def build_context(spark, args, ws: list[str]) -> audit_parse.ParseContext:
    ctx = audit_parse.ParseContext(catalog=args.catalog, sandbox_schema=args.sandbox_schema)
    wl = _in_list(ws)

    def sandbox():
        t = fq(args, "sandbox_resources")
        if not table_exists(spark, t):
            return set()
        out = set()
        for r in spark.sql(f"SELECT resource_id, resource_name FROM {t}").collect():
            for v in (r.resource_id, r.resource_name):
                if v:
                    out.add(str(v).lower())
        return out

    def scim_names():
        t = fq(args, "principals")
        if not table_exists(spark, t):
            return {}
        return {r.scim_id: r.name for r in spark.sql(f"SELECT scim_id, name FROM {t} WHERE scim_id IS NOT NULL").collect()}

    def clusters():
        q = ("SELECT cluster_id, cluster_name, worker_node_type, driver_node_type, worker_count, min_autoscale_workers, "
             "max_autoscale_workers, cluster_source FROM system.compute.clusters "
             f"WHERE workspace_id IN ({wl}) QUALIFY row_number() OVER (PARTITION BY cluster_id ORDER BY change_time DESC) = 1")
        return {r.cluster_id: r.asDict() for r in spark.sql(q).collect()}

    def warehouses():
        q = ("SELECT warehouse_id, warehouse_name, warehouse_size, warehouse_type, min_clusters, max_clusters "
             f"FROM system.compute.warehouses WHERE workspace_id IN ({wl}) "
             "QUALIFY row_number() OVER (PARTITION BY warehouse_id ORDER BY change_time DESC) = 1")
        out = {}
        for r in spark.sql(q).collect():
            d = r.asDict()
            d["warehouse_size"] = _size_label(d.get("warehouse_size"))
            out[r.warehouse_id] = d
        return out

    def node_rates():
        q = f"""
        WITH latest AS (
          SELECT cluster_id, worker_node_type, driver_node_type, worker_count FROM system.compute.clusters
          WHERE workspace_id IN ({wl}) QUALIFY row_number() OVER (PARTITION BY cluster_id ORDER BY change_time DESC) = 1),
        p AS (SELECT sku_name, pricing.default AS price FROM system.billing.list_prices WHERE price_end_time IS NULL),
        u AS (
          SELECT usage_metadata.cluster_id AS cluster_id, usage_start_time, sum(usage_quantity * p.price) AS usd,
                 max(regexp_extract(u.sku_name, '(JOBS|ALL_PURPOSE|DLT)', 1)) AS kind
          FROM system.billing.usage u JOIN p ON u.sku_name = p.sku_name
          WHERE u.usage_date >= current_date() - 30 AND u.workspace_id IN ({wl}) AND u.usage_unit = 'DBU'
            AND u.usage_metadata.cluster_id IS NOT NULL AND u.sku_name NOT LIKE '%SERVERLESS%'
            AND timestampdiff(MINUTE, u.usage_start_time, u.usage_end_time) = 60
          GROUP BY 1, 2)
        SELECT l.worker_node_type AS node_type, u.kind, percentile_approx(u.usd / (l.worker_count + 1), 0.9) AS usd_node_hour
        FROM u JOIN latest l USING (cluster_id)
        WHERE l.worker_count IS NOT NULL AND l.worker_node_type = l.driver_node_type AND u.kind <> ''
        GROUP BY 1, 2"""
        out = {}
        for r in spark.sql(q).collect():
            rate = float(r.usd_node_hour)
            out[(r.node_type, r.kind)] = rate
            # ANY = the highest observed rate for the node type (conservative)
            out[(r.node_type, "ANY")] = max(rate, out.get((r.node_type, "ANY"), 0.0))
        return out

    def sql_prices():
        q = f"""
        SELECT l.sku_name, l.pricing.default AS price FROM system.billing.list_prices l
        WHERE l.price_end_time IS NULL AND l.sku_name IN (
          SELECT DISTINCT sku_name FROM system.billing.usage WHERE workspace_id IN ({wl}) AND usage_date >= current_date() - 30)"""
        used = {r.sku_name: float(r.price) for r in spark.sql(q).collect()}
        out = _classify_sql_prices(used)
        missing = [k for k in ("SERVERLESS", "PRO", "CLASSIC") if k not in out]
        if missing and used:
            # derive tier + region from any SKU the workspace bills, then look the SQL SKUs up by name
            any_sku = sorted(used)[0]
            tier = any_sku.split("_", 1)[0]
            region = next((s.split("_COMPUTE_", 1)[1] for s in used if "_COMPUTE_" in s), None)
            names = {"SERVERLESS": f"{tier}_SERVERLESS_SQL_COMPUTE" + (f"_{region}" if region else ""),
                     "PRO": f"{tier}_SQL_PRO_COMPUTE" + (f"_{region}" if region else ""),
                     "CLASSIC": f"{tier}_SQL_COMPUTE" + (f"_{region}" if region else "")}
            q2 = ("SELECT sku_name, pricing.default AS price FROM system.billing.list_prices WHERE price_end_time IS NULL "
                  f"AND sku_name IN ({_in_list(names[k] for k in missing)})")
            found = {r.sku_name: float(r.price) for r in spark.sql(q2).collect()}
            for k in missing:
                if names[k] in found:
                    out[k] = found[names[k]]
        return out

    def gpu_nodes():
        return {r.node_type for r in spark.sql(
            "SELECT DISTINCT node_type FROM system.compute.node_types WHERE gpu_count > 0").collect()}

    ctx.sandbox_ids = _safe("sandbox ledger", sandbox, set())
    ctx.scim_names = _safe("principals", scim_names, {})
    ctx.clusters = _safe("system.compute.clusters", clusters, {})
    ctx.warehouses = _safe("system.compute.warehouses", warehouses, {})
    ctx.node_rates = _safe("node rates", node_rates, {})
    ctx.sql_prices = _safe("SQL list prices", sql_prices, {})
    ctx.gpu_node_types = _safe("node types", gpu_nodes, set())
    print(f"[audit_events] context: sandbox ids {len(ctx.sandbox_ids)}, principals {len(ctx.scim_names)}, "
          f"clusters {len(ctx.clusters)}, warehouses {len(ctx.warehouses)}, node rates {len(ctx.node_rates)}, "
          f"sql prices {ctx.sql_prices}")
    return ctx


def _size_label(raw):
    """system.compute.warehouses size ('2X_SMALL', 'MEDIUM') → API label ('2X-Small', 'Medium')."""
    if not raw:
        return None
    s = str(raw).upper().replace("_", "-")
    for label in policy.WAREHOUSE_SIZE_DBU:
        if label.upper() == s:
            return label
    return str(raw)


def _classify_sql_prices(skus: dict) -> dict:
    out = {}
    for name, price in skus.items():
        n = name.upper()
        if "SERVERLESS_SQL" in n:
            out.setdefault("SERVERLESS", price)
        elif "SQL_PRO" in n:
            out.setdefault("PRO", price)
        elif "_SQL_COMPUTE" in n:
            out.setdefault("CLASSIC", price)
    return out


def resolve_scim_ids(ids: set, ctx: audit_parse.ParseContext, limit: int = 300) -> int:
    """Name unknown SCIM ids (ACL targets, token owners) through the workspace SCIM API (users → SPs → groups)."""
    todo = [i for i in sorted(ids) if i and str(i) not in ctx.scim_names and str(i) not in _UNRESOLVED][:limit]
    if not todo:
        return 0
    from databricks.sdk import WorkspaceClient

    w = WorkspaceClient()
    found = 0
    for sid in todo:
        for kind, attr in (("Users", "userName"), ("ServicePrincipals", "applicationId"), ("Groups", "displayName")):
            try:
                r = w.api_client.do("GET", f"/api/2.0/preview/scim/v2/{kind}/{sid}")
                name = r.get(attr) or r.get("displayName")
                if name:
                    ctx.scim_names[str(sid)] = name
                    found += 1
                    break
            except Exception:  # noqa: BLE001 — 404 for the wrong kind
                continue
        else:
            _UNRESOLVED.add(str(sid))  # deleted / account-only principal: keep "scim:<id>", do not ask again
    print(f"[audit_events] resolved {found}/{len(todo)} SCIM ids via the SCIM API")
    return found


def known_provisioners(spark, args, ws: list[str], before: dt.datetime) -> set:
    """Actors who provisioned before `before`: earlier provisioning_events + creators of existing clusters."""
    out = set()
    t = fq(args, "provisioning_events")
    ts = f"TIMESTAMP'{before.astimezone(UTC):%Y-%m-%d %H:%M:%S}'"
    if table_exists(spark, t):
        out |= {(r.actor or "").lower() for r in spark.sql(
            f"SELECT DISTINCT actor FROM {t} WHERE event_time < {ts}").collect() if r.actor}
    out |= _safe("cluster creators", lambda: {(r.owned_by or "").lower() for r in spark.sql(
        f"SELECT DISTINCT owned_by FROM system.compute.clusters WHERE workspace_id IN ({_in_list(ws)}) "
        f"AND create_time < {ts} AND owned_by IS NOT NULL").collect()}, set())
    return out


# ───────────────────────────────────────────────────────────── main ──
def watermark(spark, args):
    t = fq(args, "privilege_events")
    if not table_exists(spark, t):
        return None
    v = spark.sql(f"SELECT max(event_time) AS m FROM {t}").collect()[0].m
    if v is not None and v.tzinfo is None:
        v = v.replace(tzinfo=UTC)
    return v


def collect(spark, args, snapshot_id: str) -> dict:
    spark.conf.set("spark.sql.session.timeZone", "UTC")
    ws = workspace_ids(args)
    mode = (args.mode or "incremental").lower()
    now = utcnow()
    start = None
    if mode == "incremental":
        wm = watermark(spark, args)
        if wm is not None:
            start = wm - WATERMARK_OVERLAP
        else:
            print("[audit_events] no watermark yet → backfill")
            mode = "backfill"
    if mode == "backfill":
        start = now - dt.timedelta(days=args.backfill_days)
    elif mode != "incremental":
        raise ValueError(f"--mode must be backfill|incremental, got {args.mode!r}")
    chunks = day_chunks(start, now)
    print(f"[audit_events] mode={mode} workspaces={ws} window {start:%Y-%m-%d %H:%M} → {now:%Y-%m-%d %H:%M} UTC "
          f"({len(chunks)} day chunks)")
    ctx = build_context(spark, args, ws)
    known = known_provisioners(spark, args, ws, start)
    totals = {"privilege_events": 0, "provisioning_events": 0, "scanned": 0, "new_actor_flags": 0}
    kinds: dict = {}

    with ThreadPoolExecutor(max_workers=max(1, min(args.parallel, len(chunks)))) as pool:
        futures = [pool.submit(scan_chunk, spark, ws, lo, hi) for lo, hi in chunks]
        for (lo, hi), fut in zip(chunks, futures):  # chronological order (new-actor rule depends on it)
            events = fut.result()
            totals["scanned"] += len(events)
            unknown_ids = {e["request_params"].get(k) for e in events for k in ("targetUserId", "tokenCreatedBy")
                           if e["request_params"].get(k) and not e["request_params"].get("targetUserName")}
            resolve_scim_ids({i for i in unknown_ids if i}, ctx)
            priv, prov = [], []
            for e in events:
                p = audit_parse.parse_privilege_event(e, ctx)
                if p:
                    priv.append(p)
                    kinds[p["change_kind"]] = kinds.get(p["change_kind"], 0) + 1
                v = audit_parse.parse_provisioning_event(e, ctx)
                if v:
                    prov.append(v)
            totals["new_actor_flags"] += audit_parse.mark_new_actors(prov, known)
            if priv:
                totals["privilege_events"] += write_gold(
                    spark, rows_to_df(spark, priv, PRIVILEGE_DDL), args, "privilege_events", snapshot_id=snapshot_id,
                    mode="merge", merge_keys=["event_id"], cluster_by=["event_time"])
            if prov:
                totals["provisioning_events"] += write_gold(
                    spark, rows_to_df(spark, prov, PROVISIONING_DDL), args, "provisioning_events",
                    snapshot_id=snapshot_id, mode="merge", merge_keys=["event_id"], cluster_by=["event_time"])
            print(f"[audit_events] {lo:%Y-%m-%d}: {len(priv)} privilege, {len(prov)} provisioning events")

    # make sure both tables exist (an empty window still yields queryable tables) and apply retention
    for table, ddl, days in (("privilege_events", PRIVILEGE_DDL, policy.PRIVILEGE_EVENTS_RETAIN_DAYS),
                             ("provisioning_events", PROVISIONING_DDL, policy.PROVISIONING_EVENTS_RETAIN_DAYS)):
        t = fq(args, table)
        if not table_exists(spark, t):
            write_gold(spark, rows_to_df(spark, [], ddl), args, table, snapshot_id=snapshot_id, mode="append",
                       cluster_by=["event_time"])
        spark.sql(f"DELETE FROM {t} WHERE event_time < current_timestamp() - INTERVAL {days} DAYS")

    pe = fq(args, "privilege_events")
    stats = spark.sql(f"SELECT count(*) AS n, min(event_time) AS lo, max(event_time) AS hi FROM {pe}").collect()[0]
    upsert_coverage(spark, args, [{
        "source_key": "audit_privilege_events", "domain": "security", "label": "Privilege-change audit events",
        "status": "live",
        "detail": (f"system.access.audit → privilege_events ({stats.n} events, {stats.lo} → {stats.hi}); workspaces "
                   f"{','.join(ws)} + account-level rows (workspace_id '0'); last {mode} run scanned "
                   f"{totals['scanned']} events in {len(chunks)} day chunks. Covered: UC grants/revokes/owner changes, "
                   "account admin + group membership, identity lifecycle, PAT creation, workspace object ACLs, "
                   "secret ACLs, Lakebase roles. Provisioning (est_hourly_cost = estimate from list prices) → "
                   "provisioning_events."),
        "row_count": int(stats.n), "integration_required": None,
        "docs_url": "https://docs.databricks.com/en/admin/system-tables/audit-logs.html",
    }])
    totals["window_start"] = start.isoformat()
    totals["mode"] = mode
    totals["change_kinds"] = kinds
    return totals


def main() -> None:
    def extra(p):
        p.add_argument("--backfill-days", dest="backfill_days", type=int, default=14)
        p.add_argument("--parallel", type=int, default=4, help="concurrent day scans")
    args = parse_args(extra)
    run_task(None, "audit_events", collect, args, spark=get_spark())


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
