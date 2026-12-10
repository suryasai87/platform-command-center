"""collect_security — one security snapshot of the estate (READ-ONLY against the platform).

Sources (all reads): workspace SCIM (users, service principals, groups), the metastore summary, Unity Catalog
`system.information_schema.*_privileges` + object owners, the Permissions API (workspace object ACLs),
`system.access.audit` / `system.query.history` / `system.access.table_lineage` (activity), and
`system.data_classification.results` (PII). Never changes a grant, ACL or identity.

Writes (contracts/data_contract.md → Security domain), one snapshot_id per run:
principals, group_members, uc_grants, workspace_acls (+ hist_*), activity, unused_grants, sensitive_tables, coverage.
Derived principal columns (tier, counts, risk) are filled by analyze.py.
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

import datetime as _dt  # noqa: E402
import json  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from concurrent.futures import ThreadPoolExecutor  # noqa: E402

from collector.common import policy, spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.security import acls as acl_mod  # noqa: E402
from collector.security import model  # noqa: E402

TASK = "collect_security"
IS = "system.information_schema"
LOGIN_ACTIONS = ("login", "tokenLogin", "oidcTokenAuthorization", "samlLogin", "oidcBrowserLogin", "workspaceLogin",
                 "mfaLogin", "passwordLogin")
DOCS = {
    "scim": "https://docs.databricks.com/aws/en/admin/users-groups/",
    "uc": "https://docs.databricks.com/aws/en/sql/language-manual/sql-ref-information-schema",
    "acl": "https://docs.databricks.com/aws/en/security/auth/access-control/",
    "audit": "https://docs.databricks.com/aws/en/admin/system-tables/audit-logs",
    "classification": "https://docs.databricks.com/aws/en/data-governance/unity-catalog/data-classification",
    "account": "https://docs.databricks.com/aws/en/admin/users-groups/groups",
}


def _extra(p):
    p.add_argument("--broad-group-min", dest="broad_group_min", type=int, default=policy.BROAD_GROUP_MIN_MEMBERS)
    p.add_argument("--activity-window-days", dest="activity_window_days", type=int, default=90)
    p.add_argument("--dormant-days", dest="dormant_days", type=int, default=30)
    p.add_argument("--acl-workers", dest="acl_workers", type=int, default=8)
    p.add_argument("--uc-workers", dest="uc_workers", type=int, default=16)


def log(msg: str) -> None:
    print(f"[{TASK}] {_dt.datetime.now(tz=_dt.timezone.utc).strftime('%H:%M:%S')} {msg}", flush=True)


# ───────────────────────────────────────────────────────────────── SCIM (read-only) ──
def scim_list(w, resource: str, attributes: str, count: int = 1000) -> list[dict]:
    out: list[dict] = []
    start = 1
    while True:
        resp = acl_mod.call_with_retry(lambda: w.api_client.do(
            "GET", f"/api/2.0/preview/scim/v2/{resource}",
            query={"startIndex": start, "count": count, "attributes": attributes})) or {}
        page = resp.get("Resources") or []
        out.extend(page)
        total = int(resp.get("totalResults") or 0)
        if not page or len(out) >= total:
            break
        start += len(page)
    return out


def metastore_summary(w) -> dict:
    try:
        return acl_mod.call_with_retry(lambda: w.api_client.do("GET", "/api/2.1/unity-catalog/metastore_summary")) or {}
    except Exception as e:  # noqa: BLE001
        log(f"WARN metastore summary failed: {e}")
        return {}


# ───────────────────────────────────────────────────────────────── SQL builders ──
def _lit(v: str) -> str:
    return spark_io.sql_str(v)


def resolution_sql(col: str, lk: str) -> tuple[str, str]:
    """(principal_key expr, principal_type expr) for `col` LEFT JOINed to lookup alias `lk` on
    lk.match_key = lower(trim(col)). Mirrors model.resolve_grantee."""
    t = f"trim({col})"
    internal = ", ".join(_lit(x) for x in sorted(model.INTERNAL_PRINCIPALS))
    key = (f"coalesce({lk}.principal_key, CASE WHEN {col} IS NULL OR {t} = '' THEN concat('UNKNOWN:', coalesce({col}, '')) "
           f"WHEN {t} IN ({internal}) THEN concat('UNKNOWN:', {t}) "
           f"WHEN {t} RLIKE {_lit(model.EMAIL_SQL_RE)} THEN concat('USER:', lower({t})) "
           f"WHEN {t} RLIKE {_lit(model.UUID_SQL_RE)} THEN concat('SP:', lower({t})) "
           f"ELSE concat('GROUP:', {t}) END)")
    ptype = (f"coalesce({lk}.principal_type, CASE WHEN {col} IS NULL OR {t} = '' THEN 'UNKNOWN' "
             f"WHEN {t} IN ({internal}) THEN 'UNKNOWN' "
             f"WHEN {t} RLIKE {_lit(model.EMAIL_SQL_RE)} THEN 'USER' "
             f"WHEN {t} RLIKE {_lit(model.UUID_SQL_RE)} THEN 'SERVICE_PRINCIPAL' ELSE 'GROUP' END)")
    return key, ptype


def sensitive_sql(priv: str, stype: str) -> str:
    sens = ", ".join(_lit(p) for p in sorted(policy.SENSITIVE_PRIVILEGES - policy.NOT_SENSITIVE))
    mod_on = ", ".join(_lit(t) for t in sorted(policy.MODIFY_SENSITIVE_ON))
    return f"({priv} IN ({sens}) OR ({priv} = 'MODIFY' AND {stype} IN ({mod_on})))"


RAW_DDL = ("securable_type STRING, securable_full_name STRING, catalog_name STRING, schema_name STRING, "
           "object_name STRING, grantee STRING, privilege STRING, inherited_from STRING, grantor STRING, "
           "is_ownership BOOLEAN, table_type STRING")


def raw_source_queries(catalogs: list[str]) -> list[tuple[str, str]]:
    """(label, SQL) — one simple query per information_schema view (privilege rows + owner rows).

    A UNION ALL of these views in ONE query is pathologically slow on serverless (> 25 min measured); each view
    on its own is seconds, and table_privileges split per catalog runs in ~2 min on 16 threads (vs ~5 min whole).
    """
    n = "CAST(NULL AS STRING)"

    def p(stype, full, cat, sch, obj, view, extra=""):
        return (f"SELECT '{stype}' AS securable_type, {full} AS securable_full_name, {cat} AS catalog_name, "
                f"{sch} AS schema_name, {obj} AS object_name, grantee, privilege_type AS privilege, inherited_from, "
                f"grantor, false AS is_ownership, {n} AS table_type FROM {IS}.{view} {extra}")

    def o(stype, full, cat, sch, obj, owner, view, extra="", table_type=n):
        return (f"SELECT '{stype}' AS securable_type, {full} AS securable_full_name, {cat} AS catalog_name, "
                f"{sch} AS schema_name, {obj} AS object_name, {owner} AS grantee, 'OWNER' AS privilege, "
                f"'NONE' AS inherited_from, {n} AS grantor, true AS is_ownership, {table_type} AS table_type "
                f"FROM {IS}.{view} {extra}")

    q = [
        ("metastore_privileges", p("METASTORE", "metastore_id", n, n, n, "metastore_privileges")),
        ("catalog_privileges", p("CATALOG", "catalog_name", "catalog_name", n, n, "catalog_privileges")),
        ("schema_privileges", p("SCHEMA", "concat(catalog_name, '.', schema_name)", "catalog_name", "schema_name", n,
                                "schema_privileges")),
        ("volume_privileges", p("VOLUME", "concat_ws('.', volume_catalog, volume_schema, volume_name)",
                                "volume_catalog", "volume_schema", "volume_name", "volume_privileges")),
        ("external_location_privileges", p("EXTERNAL_LOCATION", "external_location_name", n, n,
                                           "external_location_name", "external_location_privileges")),
        ("storage_credential_privileges", p("STORAGE_CREDENTIAL", "storage_credential_name", n, n,
                                            "storage_credential_name", "storage_credential_privileges")),
        ("connection_privileges", p("CONNECTION", "connection_name", n, n, "connection_name",
                                    "connection_privileges")),
        ("routine_privileges", p("FUNCTION", "concat_ws('.', routine_catalog, routine_schema, routine_name)",
                                 "routine_catalog", "routine_schema", "routine_name", "routine_privileges")),
        ("credential_privileges",
         f"SELECT 'CREDENTIAL' AS securable_type, cp.credential_name AS securable_full_name, {n} AS catalog_name, "
         f"{n} AS schema_name, cp.credential_name AS object_name, cp.grantee, cp.privilege_type AS privilege, "
         f"cp.inherited_from, cp.grantor, false AS is_ownership, {n} AS table_type "
         f"FROM {IS}.credential_privileges cp JOIN {IS}.credentials c ON c.credential_name = cp.credential_name "
         f"WHERE c.credential_purpose = 'SERVICE'"),
        ("metastores", o("METASTORE", "metastore_id", n, n, n, "metastore_owner", "metastores")),
        ("catalogs", o("CATALOG", "catalog_name", "catalog_name", n, n, "catalog_owner", "catalogs")),
        ("schemata", o("SCHEMA", "concat(catalog_name, '.', schema_name)", "catalog_name", "schema_name", n,
                       "schema_owner", "schemata")),
        ("tables", o("TABLE", "concat_ws('.', table_catalog, table_schema, table_name)", "table_catalog",
                     "table_schema", "table_name", "table_owner", "tables", table_type="table_type")),
        ("volumes", o("VOLUME", "concat_ws('.', volume_catalog, volume_schema, volume_name)", "volume_catalog",
                      "volume_schema", "volume_name", "volume_owner", "volumes")),
        ("external_locations", o("EXTERNAL_LOCATION", "external_location_name", n, n, "external_location_name",
                                 "external_location_owner", "external_locations")),
        ("storage_credentials", o("STORAGE_CREDENTIAL", "storage_credential_name", n, n, "storage_credential_name",
                                  "storage_credential_owner", "storage_credentials")),
        ("connections", o("CONNECTION", "connection_name", n, n, "connection_name", "connection_owner",
                          "connections")),
        ("routines", o("FUNCTION", "concat_ws('.', routine_catalog, routine_schema, routine_name)",
                       "routine_catalog", "routine_schema", "routine_name", "routine_owner", "routines")),
        ("credentials", o("CREDENTIAL", "credential_name", n, n, "credential_name", "credential_owner",
                          "credentials", "WHERE credential_purpose = 'SERVICE'")),
    ]
    for c in catalogs:
        q.append((f"table_privileges:{c}",
                  p("TABLE", "concat_ws('.', table_catalog, table_schema, table_name)", "table_catalog",
                    "table_schema", "table_name", "table_privileges", f"WHERE table_catalog = {_lit(c)}")))
    return q


RAW_SOURCE_LABELS = frozenset({
    "metastore_privileges", "catalog_privileges", "schema_privileges", "volume_privileges",
    "external_location_privileges", "storage_credential_privileges", "connection_privileges", "routine_privileges",
    "credential_privileges", "metastores", "catalogs", "schemata", "tables", "volumes", "external_locations",
    "storage_credentials", "connections", "routines", "credentials", "table_privileges"})


def fetch_raw_privileges(spark, catalogs: list[str], workers: int = 16):
    """Run every raw source query (bounded thread pool, 3 attempts each) → (pandas frame, stats, failures)."""
    import pandas as pd

    stats: dict[str, dict] = {}
    failures: list[str] = []
    lock = threading.Lock()

    def one(item):
        label, q = item
        t = time.time()
        last = None
        for attempt in range(3):
            try:
                pdf = spark.sql(q).toPandas()
                with lock:
                    key = label.split(":", 1)[0]
                    s = stats.setdefault(key, {"queries": 0, "rows": 0, "seconds": 0.0})
                    s["queries"] += 1
                    s["rows"] += len(pdf)
                    s["seconds"] = round(s["seconds"] + time.time() - t, 1)
                return pdf
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(2 * (attempt + 1))
        with lock:
            failures.append(f"{label}: {type(last).__name__}: {str(last)[:200]}")
        return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        frames = [f for f in pool.map(one, raw_source_queries(catalogs)) if f is not None and len(f)]
    cols = [c.split(" ")[0] for c in RAW_DDL.split(", ")]
    pdf = pd.concat(frames, ignore_index=True)[cols] if frames else pd.DataFrame(columns=cols)
    pdf["is_ownership"] = pdf["is_ownership"].astype(bool)
    return pdf, stats, failures


def uc_grants_sql(args, metastore_id: str, broad_keys: set, lookup_view: str, pii_view: str, raw_view: str) -> str:
    key_expr, type_expr = resolution_sql("r.grantee", "lk")
    broad = ", ".join(_lit(k) for k in sorted(broad_keys)) or "''"
    broad_names = ", ".join(_lit(x) for x in sorted(policy.BROAD_GRANTEES))
    sb_cat, sb_sch = _lit(args.catalog.lower()), _lit(args.sandbox_schema.lower())
    ms = _lit(metastore_id or "")
    return f"""
WITH raw AS (SELECT * FROM {raw_view}),
norm AS (
  SELECT r.*,
    CASE WHEN r.inherited_from IS NULL OR upper(r.inherited_from) = 'NONE' THEN NULL
         WHEN upper(r.inherited_from) = 'CATALOG' THEN r.catalog_name
         WHEN upper(r.inherited_from) = 'SCHEMA' THEN concat(r.catalog_name, '.', r.schema_name)
         WHEN upper(r.inherited_from) = 'METASTORE' THEN {ms}
         ELSE r.inherited_from END AS inh
  FROM raw r
),
tt AS (SELECT lower(securable_full_name) AS k, first(table_type) AS table_type
       FROM raw WHERE securable_type = 'TABLE' AND is_ownership GROUP BY 1),
pc AS (SELECT DISTINCT lower(catalog_name) AS k FROM {pii_view}),
ps AS (SELECT DISTINCT lower(concat(catalog_name, '.', schema_name)) AS k FROM {pii_view}),
resolved AS (
  SELECT r.*, {key_expr} AS principal_key, {type_expr} AS grantee_type
  FROM norm r LEFT JOIN {lookup_view} lk ON lk.match_key = lower(trim(r.grantee))
)
SELECT
  sha1(concat_ws('|', g.securable_type, g.securable_full_name, coalesce(g.grantee, ''), g.privilege,
                 coalesce(g.inh, ''))) AS grant_key,
  g.securable_type, g.securable_full_name, g.catalog_name, g.schema_name, g.object_name,
  CASE WHEN g.securable_type = 'TABLE' THEN tt.table_type END AS table_type,
  g.grantee, g.principal_key, g.grantee_type, g.privilege, g.is_ownership, g.inh AS inherited_from, g.grantor,
  {sensitive_sql('g.privilege', 'g.securable_type')} AS is_sensitive,
  (lower(trim(g.grantee)) IN ({broad_names}) OR g.principal_key IN ({broad})) AS is_broad_grantee,
  CASE WHEN g.securable_type = 'TABLE' AND pt.full_name IS NOT NULL THEN 'pii'
       WHEN g.securable_type = 'SCHEMA' AND ps.k IS NOT NULL THEN 'pii'
       WHEN g.securable_type = 'CATALOG' AND pc.k IS NOT NULL THEN 'pii' END AS data_sensitivity,
  coalesce(lower(g.catalog_name) = {sb_cat} AND lower(g.schema_name) = {sb_sch}, false) AS is_sandbox
FROM resolved g
LEFT JOIN tt ON g.securable_type = 'TABLE' AND tt.k = lower(g.securable_full_name)
LEFT JOIN {pii_view} pt ON g.securable_type = 'TABLE' AND pt.full_name = lower(g.securable_full_name)
LEFT JOIN ps ON g.securable_type = 'SCHEMA' AND ps.k = lower(g.securable_full_name)
LEFT JOIN pc ON g.securable_type = 'CATALOG' AND pc.k = lower(g.securable_full_name)
WHERE g.grantee IS NOT NULL AND g.privilege IS NOT NULL
"""


PII_DDL = ("catalog_name STRING, schema_name STRING, table_name STRING, full_name STRING, table_full_name STRING, "
           "classes STRING, pii_columns BIGINT, latest_detected_time TIMESTAMP")
PII_SQL = """
SELECT catalog_name, schema_name, table_name,
       lower(concat_ws('.', catalog_name, schema_name, table_name)) AS full_name,
       concat_ws('.', catalog_name, schema_name, table_name) AS table_full_name,
       to_json(array_sort(collect_set(class_tag))) AS classes,
       count(DISTINCT column_name) AS pii_columns,
       max(latest_detected_time) AS latest_detected_time
FROM system.data_classification.results
WHERE coalesce(class_tag, '') <> '' AND coalesce(exclusion_state, '') <> 'EXCLUDED'
GROUP BY catalog_name, schema_name, table_name
"""


def activity_sql(ws_ids: list[str], window: int, lookup_view: str) -> str:
    ws = ", ".join(_lit(w) for w in ws_ids)
    logins = ", ".join(_lit(a) for a in LOGIN_ACTIONS)
    key_expr, _ = resolution_sql("x.actor", "lk")
    return f"""
WITH a AS (
  SELECT lower(trim(user_identity.email)) AS actor, event_time, event_date, service_name, action_name
  FROM system.access.audit
  WHERE event_date >= date_sub(current_date(), {window}) AND workspace_id IN ({ws})
    AND user_identity.email IS NOT NULL AND (response.status_code IS NULL OR response.status_code < 400)
),
aa AS (
  SELECT actor, max(event_time) AS last_audit_at,
         max_by(concat(service_name, '.', action_name), event_time) AS last_action,
         count_if(event_time >= current_timestamp() - INTERVAL 30 DAYS) AS events_30d,
         count(DISTINCT CASE WHEN event_date >= date_sub(current_date(), 30) THEN event_date END) AS active_days_30d,
         max(CASE WHEN service_name = 'accounts' AND action_name IN ({logins}) THEN event_time END) AS last_login_at
  FROM a GROUP BY actor
),
q AS (
  SELECT lower(trim(executed_by)) AS actor, max(start_time) AS last_query_at
  FROM system.query.history
  WHERE start_time >= current_timestamp() - INTERVAL {window} DAYS AND workspace_id IN ({ws})
    AND executed_by IS NOT NULL
  GROUP BY 1
),
u AS (
  SELECT lower(trim(created_by)) AS actor, max(event_time) AS last_uc_activity_at
  FROM system.access.table_lineage
  WHERE event_date >= date_sub(current_date(), {window}) AND created_by IS NOT NULL
  GROUP BY 1
),
x AS (
  SELECT coalesce(aa.actor, q.actor, u.actor) AS actor, aa.last_audit_at, aa.last_action, aa.events_30d,
         aa.active_days_30d, aa.last_login_at, q.last_query_at, u.last_uc_activity_at
  FROM aa FULL OUTER JOIN q ON q.actor = aa.actor
  FULL OUTER JOIN u ON u.actor = coalesce(aa.actor, q.actor)
),
k AS (
  SELECT {key_expr} AS principal_key, x.*
  FROM x LEFT JOIN {lookup_view} lk ON lk.match_key = x.actor
  WHERE x.actor IS NOT NULL AND x.actor <> ''
)
SELECT principal_key,
       greatest(max(last_audit_at), max(last_query_at)) AS last_activity_at,
       max_by(last_action, last_audit_at) AS last_action,
       cast(coalesce(sum(events_30d), 0) AS BIGINT) AS events_30d,
       cast(coalesce(max(active_days_30d), 0) AS INT) AS active_days_30d,
       max(last_login_at) AS last_login_at,
       max(last_query_at) AS last_query_at,
       max(last_uc_activity_at) AS last_uc_activity_at
FROM k
WHERE principal_key NOT LIKE 'GROUP:%'
GROUP BY principal_key
"""


def unused_grants_sql(uc_grants: str, ws_ids: list[str], window: int, report_min_days: int) -> str:
    ws = ", ".join(_lit(w) for w in ws_ids)
    return f"""
WITH cand AS (
  SELECT grant_key, grantee, lower(trim(grantee)) AS who, principal_key, securable_full_name,
         lower(securable_full_name) AS tbl, lower(object_name) AS short_name, privilege
  FROM {uc_grants}
  WHERE securable_type = 'TABLE' AND inherited_from IS NULL AND NOT is_ownership
    AND privilege IN ('SELECT', 'MODIFY', 'ALL_PRIVILEGES') AND grantee_type IN ('USER', 'SERVICE_PRINCIPAL')
),
pairs AS (SELECT DISTINCT who, tbl FROM cand),
lin AS (
  SELECT lower(trim(created_by)) AS who, lower(t) AS tbl, max(event_time) AS used_at
  FROM (
    SELECT created_by, source_table_full_name AS t, event_time FROM system.access.table_lineage
    WHERE event_date >= date_sub(current_date(), {window}) AND source_table_full_name IS NOT NULL
    UNION ALL
    SELECT created_by, target_table_full_name AS t, event_time FROM system.access.table_lineage
    WHERE event_date >= date_sub(current_date(), {window}) AND target_table_full_name IS NOT NULL
  ) l
  LEFT SEMI JOIN pairs p ON p.who = lower(trim(l.created_by)) AND p.tbl = lower(l.t)
  GROUP BY 1, 2
),
qh AS (
  SELECT c.grant_key, max(h.start_time) AS used_at
  FROM cand c
  JOIN system.query.history h ON lower(trim(h.executed_by)) = c.who
  WHERE h.start_time >= current_timestamp() - INTERVAL {window} DAYS AND h.workspace_id IN ({ws})
    AND h.statement_text IS NOT NULL AND c.short_name IS NOT NULL
    AND instr(lower(h.statement_text), c.short_name) > 0
  GROUP BY c.grant_key
),
j AS (
  SELECT c.grant_key, c.grantee, c.principal_key, c.securable_full_name, c.privilege,
         greatest(lin.used_at, qh.used_at) AS last_used_at
  FROM cand c
  LEFT JOIN lin ON lin.who = c.who AND lin.tbl = c.tbl
  LEFT JOIN qh ON qh.grant_key = c.grant_key
)
SELECT grant_key, grantee, principal_key, securable_full_name, privilege, last_used_at,
       CAST(CASE WHEN last_used_at IS NULL THEN {window}
                 ELSE datediff(current_date(), to_date(last_used_at)) END AS INT) AS days_unused
FROM j
WHERE last_used_at IS NULL OR datediff(current_date(), to_date(last_used_at)) >= {report_min_days}
"""


# ───────────────────────────────────────────────────────────────── main ──
def collect(spark, args, snap: str) -> dict:
    from databricks.sdk import WorkspaceClient
    from pyspark.sql import functions as F

    t0 = time.time()
    w = WorkspaceClient()
    self_ws = spark_io.current_workspace_id()
    ws_ids = spark_io.workspace_ids(args)
    window = int(args.activity_window_days)
    log(f"snapshot {snap}; collector workspace {self_ws}; monitored {ws_ids}")
    timings: dict[str, float] = {}

    # 1 — SCIM (read-only)
    t = time.time()
    users = scim_list(w, "Users", "id,userName,displayName,active,entitlements")
    sps = scim_list(w, "ServicePrincipals", "id,applicationId,displayName,active,entitlements")
    groups = scim_list(w, "Groups", "id,displayName,members,entitlements,meta", count=100)
    ms = metastore_summary(w)
    metastore_id, metastore_owner = ms.get("metastore_id") or "", ms.get("owner")
    d = model.build_directory(users, sps, groups)
    if metastore_owner:
        model.add_discovered(d, metastore_owner)
    edges = model.direct_edges(groups, d)
    closure = model.group_closure(edges)
    broad_keys = model.broad_group_keys(closure, int(args.broad_group_min))
    timings["scim_s"] = round(time.time() - t, 1)
    log(f"SCIM: {len(users)} users, {len(sps)} SPs, {len(groups)} groups, {len(closure)} closure rows; "
        f"metastore owner {metastore_owner!r}; broad groups {sorted(broad_keys)}")

    # sandbox ledger (written by setup_uc) — READ only
    ledger: list[dict] = []
    ledger_table = spark_io.fq(args, "sandbox_resources")
    if spark_io.table_exists(spark, ledger_table):
        ledger = [r.asDict() for r in spark.table(ledger_table).collect()]
    sandbox_objects = acl_mod.sandbox_object_set(ledger)

    # 2 — workspace ACLs on a background thread (Permissions API GETs, ≤ 8 in flight)
    acl_result: dict = {}

    def run_acls() -> None:
        ta = time.time()
        try:
            rows, stats = acl_mod.collect_workspace_acls(
                lambda method, path, query=None: w.api_client.do(method, path, query=query), d,
                max_workers=int(args.acl_workers))
            acl_result.update(rows=rows, stats=stats)
        except Exception as e:  # noqa: BLE001
            acl_result.update(rows=[], stats={}, error=f"{type(e).__name__}: {e}")
        acl_result["seconds"] = round(time.time() - ta, 1)

    acl_thread = threading.Thread(target=run_acls, name="pcc-acls", daemon=True)
    acl_thread.start()

    # 3 — Spark: lookup + PII views, then the heavy UC / activity reads in parallel
    lookup_view, pii_view = f"pcc_lookup_{snap}", f"pcc_pii_{snap}"
    spark_io.rows_to_df(spark, model.lookup_rows(d),
                        "match_key STRING, principal_key STRING, principal_type STRING, source STRING"
                        ).createOrReplaceTempView(lookup_view)
    # classification hits materialised once (small: one row per classified table) and reused 4×
    spark.createDataFrame(spark.sql(PII_SQL).toPandas(), PII_DDL).createOrReplaceTempView(pii_view)
    rows_written: dict[str, int] = {}
    uc_table = spark_io.fq(args, "uc_grants")
    raw_stats: dict = {}
    raw_failures: list[str] = []
    raw_view = f"pcc_uc_raw_{snap}"

    def job_uc() -> None:
        tj = time.time()
        catalogs = [r[0] for r in spark.sql(f"SELECT catalog_name FROM {IS}.catalogs").collect()]
        pdf, st, fails = fetch_raw_privileges(spark, catalogs, workers=int(args.uc_workers))
        raw_stats.update(st)
        raw_failures.extend(fails)
        timings["uc_raw_fetch_s"] = round(time.time() - tj, 1)
        log(f"uc_grants: fetched {len(pdf)} raw rows from {len(catalogs)} catalogs in {timings['uc_raw_fetch_s']}s "
            f"({len(fails)} failed queries)")
        spark.createDataFrame(pdf, RAW_DDL).createOrReplaceTempView(raw_view)
        df = spark.sql(uc_grants_sql(args, metastore_id, broad_keys, lookup_view, pii_view, raw_view)
                       ).dropDuplicates(["grant_key"])
        log("uc_grants: writing (enrichment + history)")
        rows_written["uc_grants"] = spark_io.write_gold(spark, df, args, "uc_grants", snapshot_id=snap, history=True,
                                                        cluster_by=["securable_type", "principal_key"],
                                                        history_where="inherited_from IS NULL OR is_ownership")
        timings["uc_grants_s"] = round(time.time() - tj, 1)
        log(f"uc_grants: {rows_written['uc_grants']} rows (+history) in {timings['uc_grants_s']}s")
        tu = time.time()
        udf = spark.sql(unused_grants_sql(uc_table, ws_ids, window, int(args.dormant_days)))
        rows_written["unused_grants"] = spark_io.write_gold(spark, udf, args, "unused_grants", snapshot_id=snap)
        timings["unused_grants_s"] = round(time.time() - tu, 1)
        log(f"unused_grants: {rows_written['unused_grants']} rows in {timings['unused_grants_s']}s")

    def job_activity() -> None:
        tj = time.time()
        df = spark.sql(activity_sql(ws_ids, window, lookup_view))
        rows_written["activity"] = spark_io.write_gold(spark, df, args, "activity", snapshot_id=snap)
        timings["activity_s"] = round(time.time() - tj, 1)
        log(f"activity: {rows_written['activity']} rows in {timings['activity_s']}s")

    def job_sensitive() -> None:
        tj = time.time()
        df = spark.table(pii_view).select("table_full_name", "catalog_name", "schema_name", "table_name", "classes",
                                          F.col("pii_columns").cast("int").alias("pii_columns"),
                                          "latest_detected_time")
        rows_written["sensitive_tables"] = spark_io.write_gold(spark, df, args, "sensitive_tables", snapshot_id=snap)
        timings["sensitive_tables_s"] = round(time.time() - tj, 1)

    errors: list[str] = []
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(fn): name for fn, name in ((job_uc, "uc_grants"), (job_activity, "activity"),
                                                      (job_sensitive, "sensitive_tables"))}
        for f, name in futs.items():
            try:
                f.result()
            except Exception as e:  # noqa: BLE001
                errors.append(f"{name}: {type(e).__name__}: {str(e)[:2000]}")
    if any(e.startswith("uc_grants") for e in errors):
        raise RuntimeError("; ".join(errors))
    log(f"Spark reads done: {rows_written} {timings}")

    # 4 — principals discovered as UC grantees (not in workspace SCIM)
    for r in spark.table(uc_table).select("grantee").distinct().collect():
        model.add_discovered(d, r["grantee"])

    # 5 — ACL results
    acl_thread.join(timeout=1800)
    if acl_thread.is_alive():
        raise RuntimeError("workspace ACL collection did not finish in 30 min")
    acl_rows = acl_mod.flag_rows(acl_result.get("rows", []), broad_keys, sandbox_objects)
    for r in acl_rows:
        if r["principal_key"] not in d.principals:
            model.add_discovered(d, r["principal_name"])
    timings["workspace_acls_s"] = acl_result.get("seconds")
    acl_ddl = ("acl_key STRING, object_type STRING, object_id STRING, object_name STRING, object_owner STRING, "
               "principal_key STRING, principal_type STRING, principal_name STRING, permission_level STRING, "
               "inherited BOOLEAN, inherited_from_object STRING, is_sensitive BOOLEAN, is_broad_grantee BOOLEAN, "
               "is_sandbox BOOLEAN")
    rows_written["workspace_acls"] = spark_io.write_gold(
        spark, spark_io.rows_to_df(spark, acl_rows, acl_ddl), args, "workspace_acls", snapshot_id=snap, history=True)

    # 6 — principals + group_members (+ history)
    prows, ms_note = model.principal_rows(d, closure, metastore_owner)
    p_ddl = ("principal_key STRING, principal_type STRING, scim_id STRING, name STRING, display_name STRING, "
             "application_id STRING, active BOOLEAN, source STRING, entitlements STRING, is_workspace_admin BOOLEAN, "
             "is_metastore_admin BOOLEAN, is_account_admin BOOLEAN, group_count INT, direct_grant_count INT, "
             "owned_object_count INT, privilege_tier STRING, last_activity_at TIMESTAMP, dormant_days INT, "
             "risk_score INT")
    rows_written["principals"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, prows, p_ddl), args,
                                                     "principals", snapshot_id=snap, history=True)
    gm_ddl = ("group_key STRING, group_name STRING, member_key STRING, member_type STRING, member_name STRING, "
              "depth INT, path STRING")
    rows_written["group_members"] = spark_io.write_gold(
        spark, spark_io.rows_to_df(spark, model.group_member_rows(closure, d), gm_ddl), args, "group_members",
        snapshot_id=snap, history=True)

    # 7 — coverage
    uc_counts = {r["securable_type"]: r["n"] for r in spark.table(uc_table).groupBy("securable_type")
                 .agg(F.count("*").alias("n")).collect()}
    own_n = spark.table(uc_table).where("is_ownership").count()
    coverage = coverage_rows(args, users, sps, groups, closure, edges, d, ms_note, uc_counts, own_n,
                             rows_written, acl_result, errors + raw_failures, ws_ids, self_ws, window, timings)
    spark_io.upsert_coverage(spark, args, coverage)
    timings["total_s"] = round(time.time() - t0, 1)
    log(f"timings {json.dumps(timings)}")
    if errors:
        # uc_grants succeeded; a secondary source failed → its previous table stays, coverage says partial + error
        log("WARN secondary sources failed (coverage marked partial): " + "; ".join(errors))
    return {**rows_written, "timings": timings, "errors": errors}


def coverage_rows(args, users, sps, groups, closure, edges, d, ms_note, uc_counts, own_n, rows_written, acl_result,
                  errors, ws_ids, self_ws, window, timings) -> list[dict]:
    now = spark_io.utcnow()
    other_ws = [w for w in ws_ids if w != self_ws]
    account_groups = sorted(p["name"] for p in d.principals.values()
                            if p["principal_type"] == model.GROUP and p["source"] == model.SRC_UC_ONLY)
    unexpanded_nested = sorted({mk for g, ms in edges.items() for mk, mt in ms
                                if mt == model.GROUP and mk not in edges})
    stats = acl_result.get("stats") or {}
    failed = {t: s["failed"] for t, s in stats.items() if s.get("failed")}
    list_failed = sorted(t for t, s in stats.items() if s.get("list_failed"))
    by_type = {t: {"objects": s["objects"], "rows": s["rows"], "failed": s["failed"],
                   **({"not_applicable": s["not_applicable"]} if s.get("not_applicable") else {})}
               for t, s in sorted(stats.items())}
    pw_err = (stats.get("passwords") or {}).get("errors") or []
    act_err = [e for e in errors if e.startswith("activity")]
    uc_err = [e for e in errors if e.split(":", 1)[0] in RAW_SOURCE_LABELS or e.startswith("table_privileges")]
    pii_n = rows_written.get("sensitive_tables")
    rows = [
        {"source_key": "scim_workspace", "domain": "security", "label": "Workspace identities (SCIM)",
         "status": "live" if not other_ws else "partial",
         "detail": f"{len(users)} users, {len(sps)} service principals, {len(groups)} workspace groups from the "
                   f"collector workspace {self_ws}" + (f"; workspaces {', '.join(other_ws)} need their own collector"
                                                        if other_ws else ""),
         "row_count": len(users) + len(sps) + len(groups),
         "integration_required": "per-workspace collector or account-level SCIM" if other_ws else None,
         "docs_url": DOCS["scim"]},
        {"source_key": "group_membership_account", "domain": "security", "label": "Account group membership",
         "status": "partial",
         "detail": f"{len(edges)} workspace groups expanded transitively ({len(closure)} membership rows). "
                   f"{len(account_groups)} account groups appear only as UC grantees/owners and cannot be expanded "
                   f"from this workspace (e.g. {', '.join(account_groups[:5]) or '—'}); metastore owner "
                   f"{ms_note.get('owner')!r} expandable: {ms_note.get('expandable')}. Nested groups not assigned to "
                   f"the workspace: {len(unexpanded_nested)}.",
         "row_count": len(closure),
         "integration_required": "account-level SCIM via an account-admin service principal",
         "docs_url": DOCS["account"]},
        {"source_key": "account_admins", "domain": "security", "label": "Account admins", "status": "not_available",
         "detail": "Account admin role assignments are only visible to the account API; is_account_admin is NULL "
                   "(unknown) for every principal.", "row_count": None,
         "integration_required": "account-level API (account-admin service principal: account SCIM roles)",
         "docs_url": DOCS["account"]},
        {"source_key": "uc_grants", "domain": "security", "label": "Unity Catalog privileges + ownership",
         "status": "partial" if uc_err else "live",
         "detail": "system.information_schema *_privileges (direct + inherited rows) and object owners, whole "
                   "metastore as visible to the collector identity: "
                   f"{json.dumps(uc_counts, sort_keys=True)}; ownership rows {own_n}. Service "
                   "credentials appear as securable_type CREDENTIAL. Share/recipient privileges not included."
                   + (f" {len(uc_err)} information_schema queries failed after 3 attempts: {'; '.join(uc_err[:3])}"
                      if uc_err else ""),
         "row_count": rows_written.get("uc_grants"), "integration_required": None, "docs_url": DOCS["uc"]},
        {"source_key": "workspace_acls", "domain": "security", "label": "Workspace object ACLs (Permissions API)",
         "status": "partial" if (failed or list_failed or acl_result.get("error")) else "live",
         "detail": f"collector workspace {self_ws} only. Per type: {json.dumps(by_type)}. "
                   "Caps: clusters = currently listed clusters (clusters/list), directories = /Shared + its first "
                   "level and /Repos + its first level (user home folders and notebooks are not enumerated)."
                   + (f" passwords ACL: {pw_err[0][:120]}" if pw_err else "")
                   + (f" Failed object types: {failed}." if failed else "")
                   + (f" List failed: {list_failed}." if list_failed else "")
                   + (f" Error: {acl_result['error']}" if acl_result.get("error") else ""),
         "row_count": rows_written.get("workspace_acls"),
         "integration_required": "per-workspace collector for other monitored workspaces" if other_ws else None,
         "docs_url": DOCS["acl"]},
        {"source_key": "activity", "domain": "security", "label": "Identity activity (dormancy input)",
         "status": "partial" if act_err else "live",
         "detail": f"{window}-day window, monitored workspaces {', '.join(ws_ids)}: workspace-level "
                   "system.access.audit (user_identity.email; SPs = application id) + system.query.history "
                   "(executed_by); last login = accounts login/tokenLogin/oidcTokenAuthorization/samlLogin. "
                   "last_uc_activity_at = metastore-wide system.access.table_lineage (created_by). Account-level UC "
                   "audit rows (workspace_id '0') are not scanned for activity (too slow for a 90-day window)."
                   + (f" Error: {act_err[0][:300]}" if act_err else ""),
         "row_count": rows_written.get("activity"), "integration_required": None, "docs_url": DOCS["audit"]},
        {"source_key": "data_classification", "domain": "security", "label": "Data classification (PII)",
         "status": "live" if pii_n else "not_available",
         "detail": f"{pii_n or 0} tables with system.data_classification.results hits (non-excluded class tags). "
                   "Catalogs without data classification enabled contribute nothing — absence of hits is not "
                   "evidence of no PII.",
         "row_count": pii_n,
         "integration_required": None if pii_n else "enable Unity Catalog data classification on the catalogs",
         "docs_url": DOCS["classification"]},
        {"source_key": "unused_grants", "domain": "security", "label": "Unused direct table grants",
         "status": "live",
         "detail": f"direct TABLE SELECT/MODIFY/ALL_PRIVILEGES grants to users and service principals with no "
                   f"recorded use for ≥ {args.dormant_days} days in the {window}-day window "
                   "(system.access.table_lineage by created_by + query history statements naming the table). "
                   "Grants to groups cannot be judged per member and are excluded.",
         "row_count": rows_written.get("unused_grants"), "integration_required": None, "docs_url": DOCS["audit"]},
        {"source_key": "idp_federation", "domain": "security", "label": "IdP sign-in + MFA (Okta / Entra ID)",
         "status": "not_available",
         "detail": "Sign-in risk, MFA and device posture live in the identity provider; Databricks audit shows only "
                   "the resulting Databricks logins.", "row_count": None,
         "integration_required": "Okta System Log / Entra ID sign-in logs export (SIEM or IdP API)",
         "docs_url": None},
        {"source_key": "cloud_iam", "domain": "security", "label": "Cloud IAM (AWS)", "status": "not_available",
         "detail": "IAM roles behind instance profiles and storage credentials (and what they can reach in S3) are "
                   "outside Databricks telemetry.", "row_count": None,
         "integration_required": "AWS IAM / IAM Access Analyzer / CloudTrail export for the account's roles",
         "docs_url": None},
    ]
    for r in rows:
        r["last_collected_at"] = now
    return rows


def main() -> None:
    args = parse_args(_extra)
    spark_io.run_task(None, TASK, collect, args)


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
