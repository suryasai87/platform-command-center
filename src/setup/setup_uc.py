"""setup_uc — schemas, the gold row filter, and the live-remediation sandbox (contracts/actions.md). Idempotent.

    --mode install   create what is missing (find-by-name first), plant the sandbox grants/ACLs, write the ledger
    --mode dry-run   print the plan only (read-only lookups; no change, no ledger write)

Creates (only `platform_cc*` / `pcc-*` / `<app_name>-*` names):
  UC      ${catalog}.${schema} (gold) + ${catalog}.${sandbox_schema}; function ${schema}.pcc_reader()
          = is_member('admins') OR lower(current_user()) IN (deployer, --readers, app SP if the app exists)
          bookkeeping tables collector_runs / coverage / sandbox_resources (row-filtered)
          sandbox tables patients_pii_demo / finance_ledger_demo / ops_metrics_demo (synthetic rows)
  SCIM    service principals pcc-sandbox-etl-bot / -contractor-bot / -reporting-bot (inert: no secrets, no tokens)
          workspace group pcc-sandbox-ops (contains etl-bot)
  SQL     warehouse ${app_name}-sandbox-wh (serverless 2X-Small, auto-stop 30 min, tag pcc_sandbox=true; stopped
          right after creation)
  Jobs    pcc-sandbox-nightly (serverless, runs src/setup/sandbox_noop.py daily)
Planted state: etl-bot SELECT+MODIFY on finance_ledger_demo, reporting-bot SELECT on ops_metrics_demo,
contractor-bot SELECT on patients_pii_demo, contractor-bot CAN_MANAGE on the sandbox warehouse.
Ledger: ${schema}.sandbox_resources (created_at of known rows is preserved across re-runs).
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
import decimal  # noqa: E402
import random  # noqa: E402
from typing import Callable, Optional  # noqa: E402
from urllib.parse import quote  # noqa: E402

from collector.common.args import parse_args  # noqa: E402
from collector.common.spark_io import (  # noqa: E402
    COLLECTOR_RUNS_DDL, COVERAGE_DDL, UTC, ensure_table, fq, get_spark, q, rows_to_df, run_task, sql_str,
    table_exists, utcnow, write_gold)
from collector.common.uc import gold_readers, reader_function_sql  # noqa: E402

SANDBOX_SPS = {
    "etl": "pcc-sandbox-etl-bot",
    "contractor": "pcc-sandbox-contractor-bot",
    "reporting": "pcc-sandbox-reporting-bot",
}
SANDBOX_GROUP = "pcc-sandbox-ops"
SANDBOX_JOB = "pcc-sandbox-nightly"
LEDGER_DDL = ("resource_key STRING, resource_type STRING, resource_id STRING, resource_name STRING, "
              "created_by STRING, created_at TIMESTAMP, purpose STRING")
SCIM = "/api/2.0/preview/scim/v2"


class Log:
    """Prints every change (install) or planned change (dry-run)."""

    def __init__(self, install: bool):
        self.install = install
        self.changes = 0

    def exists(self, what: str) -> None:
        print(f"[setup_uc] ok      {what} (exists)")

    def change(self, what: str, fn: Optional[Callable] = None):
        self.changes += 1
        if not self.install:
            print(f"[setup_uc] PLAN    {what}")
            return None
        out = fn() if fn else None
        print(f"[setup_uc] CHANGE  {what}")
        return out


# ───────────────────────────────────────────────────────────── synthetic data ──
FIRST = ["Avery", "Jordan", "Taylor", "Morgan", "Riley", "Casey", "Jamie", "Quinn", "Reese", "Skyler", "Rowan",
         "Emerson", "Finley", "Harper", "Kendall", "Logan", "Parker", "Sawyer", "Dakota", "Elliot", "Amara", "Mateo",
         "Priya", "Kenji", "Lucia", "Omar", "Ingrid", "Tomas", "Zara", "Nikhil"]
LAST = ["Nguyen", "Patel", "Garcia", "Kim", "Okafor", "Schmidt", "Rossi", "Haddad", "Silva", "Kowalski",
        "Andersson", "Murphy", "Tanaka", "Moreau", "Ivanova", "Mensah", "Lopez", "Chen", "Novak", "Dubois"]
CITIES = [("Boston", "MA"), ("Austin", "TX"), ("Denver", "CO"), ("Raleigh", "NC"), ("Columbus", "OH"),
          ("Phoenix", "AZ"), ("Portland", "OR"), ("Madison", "WI"), ("Tampa", "FL"), ("Omaha", "NE")]
ICD10 = ["E11.9", "I10", "J45.909", "M54.5", "F41.1", "K21.9", "E78.5", "N39.0", "J06.9", "R51.9"]
DEMO_DOMAIN = ".".join(["example", "org"])  # RFC 2606 documentation domain — synthetic addresses only


def synthetic_patients(n: int = 300) -> list[dict]:
    rnd = random.Random(20261209)
    rows = []
    for i in range(1, n + 1):
        first, last = rnd.choice(FIRST), rnd.choice(LAST)
        city, state = rnd.choice(CITIES)
        dob = dt.date(1940, 1, 1) + dt.timedelta(days=rnd.randint(0, 365 * 65))
        rows.append({
            "patient_id": f"P-{i:06d}", "full_name": f"{first} {last}", "date_of_birth": dob,
            "ssn_last4": f"{rnd.randint(0, 9999):04d}", "email": f"{first}.{last}{i}@{DEMO_DOMAIN}".lower(),
            "phone": f"555-01{rnd.randint(0, 99):02d}", "city": city, "state": state,
            "primary_diagnosis_icd10": rnd.choice(ICD10),
            "last_visit_date": dt.date(2026, 12, 1) - dt.timedelta(days=rnd.randint(0, 540)),
        })
    return rows


def synthetic_ledger(n: int = 400) -> list[dict]:
    rnd = random.Random(4242)
    accounts = [("6100", "Cloud services"), ("6200", "Software licences"), ("6300", "Contractors"),
                ("6400", "Travel"), ("6500", "Training"), ("7100", "Data acquisition")]
    vendors = ["Northwind Analytics", "Contoso Cloud", "Fabrikam Labs", "Tailspin Data", "Litware Inc",
               "Adventure Works", "Proseware", "Wide World Importers"]
    rows = []
    for i in range(1, n + 1):
        acct, label = rnd.choice(accounts)
        rows.append({
            "entry_id": f"JE-{i:06d}", "posting_date": dt.date(2026, 6, 1) + dt.timedelta(days=rnd.randint(0, 190)),
            "gl_account": acct, "gl_account_name": label, "cost_center": f"CC-{rnd.randint(100, 140)}",
            "vendor": rnd.choice(vendors), "description": f"{label} — invoice {rnd.randint(10000, 99999)}",
            "amount_usd": decimal.Decimal(rnd.randint(5000, 2500000)) / 100, "currency": "USD",
            "entered_by": f"{rnd.choice(FIRST)} {rnd.choice(LAST)}",
        })
    return rows


def synthetic_ops(days: int = 30) -> list[dict]:
    rnd = random.Random(777)
    metrics = [("throughput", "units/h", 900, 1400), ("yield_pct", "%", 92, 99.5), ("downtime_min", "min", 0, 95),
               ("energy_kwh", "kWh", 3000, 5200)]
    rows = []
    for d in range(days):
        day = dt.date(2026, 11, 9) + dt.timedelta(days=d)
        for site, line in (("Site A", "Line 1"), ("Site B", "Line 2")):
            for name, unit, lo, hi in metrics:
                rows.append({"metric_date": day, "site": site, "line": line, "metric_name": name,
                             "metric_value": round(rnd.uniform(lo, hi), 2), "unit": unit})
    return rows


SANDBOX_TABLES = {
    "patients_pii_demo": (
        "patient_id STRING, full_name STRING, date_of_birth DATE, ssn_last4 STRING, email STRING, phone STRING, "
        "city STRING, state STRING, primary_diagnosis_icd10 STRING, last_visit_date DATE",
        synthetic_patients, "SYNTHETIC demo patients (fake PII: name, dob, ssn_last4, email) — platform-command-center sandbox"),
    "finance_ledger_demo": (
        "entry_id STRING, posting_date DATE, gl_account STRING, gl_account_name STRING, cost_center STRING, "
        "vendor STRING, description STRING, amount_usd DECIMAL(12,2), currency STRING, entered_by STRING",
        synthetic_ledger, "SYNTHETIC demo general-ledger entries — platform-command-center sandbox"),
    "ops_metrics_demo": (
        "metric_date DATE, site STRING, line STRING, metric_name STRING, metric_value DOUBLE, unit STRING",
        synthetic_ops, "SYNTHETIC demo operations metrics — platform-command-center sandbox"),
}


# ───────────────────────────────────────────────────────────── lookups ──
def schema_exists(spark, catalog: str, schema: str) -> bool:
    return bool(spark.sql(f"SHOW SCHEMAS IN {q(catalog)} LIKE {sql_str(schema)}").collect())


def scim_find(w, kind: str, display_name: str) -> Optional[dict]:
    flt = quote(f'displayName eq "{display_name}"')
    r = w.api_client.do("GET", f"{SCIM}/{kind}?filter={flt}")
    found = sorted(r.get("Resources") or [], key=lambda x: x.get("id", ""))
    if len(found) > 1:
        print(f"[setup_uc] WARN {len(found)} {kind} named {display_name!r}; using id {found[0]['id']}")
    return found[0] if found else None


def find_warehouse(w, name: str) -> Optional[dict]:
    r = w.api_client.do("GET", "/api/2.0/sql/warehouses")
    return next((x for x in r.get("warehouses") or [] if x.get("name") == name), None)


def find_job(w, name: str) -> Optional[dict]:
    r = w.api_client.do("GET", "/api/2.2/jobs/list", query={"name": name, "limit": 25})
    jobs = sorted(r.get("jobs") or [], key=lambda j: j.get("job_id", 0))
    return jobs[0] if jobs else None


# ───────────────────────────────────────────────────────────── setup ──
def setup(spark, args, snapshot_id: str) -> dict:
    from databricks.sdk import WorkspaceClient

    install = (args.mode or "install") == "install"
    if (args.mode or "install") not in ("install", "dry-run"):
        raise ValueError(f"--mode must be install|dry-run, got {args.mode!r}")
    log = Log(install)
    w = WorkspaceClient()
    me = w.current_user.me().user_name
    cat, gold, sbx = args.catalog, args.schema, args.sandbox_schema
    print(f"[setup_uc] mode={'install' if install else 'dry-run'} deployer={me} catalog={cat} gold={gold} sandbox={sbx}")
    ledger: list[dict] = []

    def led(rtype: str, rid: str, name: str, purpose: str) -> None:
        ledger.append({"resource_key": f"{rtype}:{rid}", "resource_type": rtype, "resource_id": rid,
                       "resource_name": name, "created_by": me, "created_at": utcnow(), "purpose": purpose})

    # 1 · schemas
    for schema, comment in ((gold, "platform-command-center gold + history (row-filtered: admins, deployer, app SP)"),
                            (sbx, "platform-command-center live-remediation sandbox (synthetic data only)")):
        if schema_exists(spark, cat, schema):
            log.exists(f"schema {cat}.{schema}")
        else:
            log.change(f"create schema {cat}.{schema}", lambda s=schema, c=comment: spark.sql(
                f"CREATE SCHEMA IF NOT EXISTS {q(cat)}.{q(s)} COMMENT {sql_str(c)}"))
    led("UC_SCHEMA", f"{cat}.{sbx}", f"{cat}.{sbx}", "live-remediation sandbox schema (app SP: USE SCHEMA, SELECT, MANAGE)")

    # 2 · row filter
    readers = gold_readers(w, args)
    log.change(f"create or replace {cat}.{gold}.pcc_reader() = is_member('admins') OR current_user() IN {readers}",
               lambda: spark.sql(reader_function_sql(cat, gold, readers)))

    # 3 · bookkeeping tables (pre-created so parallel tasks never race on creation)
    for table, ddl in (("collector_runs", COLLECTOR_RUNS_DDL + ", collected_at TIMESTAMP"),
                       ("coverage", COVERAGE_DDL + ", collected_at TIMESTAMP"),
                       ("sandbox_resources", LEDGER_DDL + ", collected_at TIMESTAMP")):
        if table_exists(spark, fq(args, table)):
            log.exists(f"table {cat}.{gold}.{table}")
        else:
            log.change(f"create table {cat}.{gold}.{table} WITH ROW FILTER pcc_reader",
                       lambda t=table, d=ddl: ensure_table(spark, args, t, rows_to_df(spark, [], d).schema))

    # 4 · sandbox tables with synthetic rows
    for table, (ddl, gen, comment) in SANDBOX_TABLES.items():
        full = fq(args, table, schema=sbx)
        has_rows = table_exists(spark, full) and spark.table(full).limit(1).count() > 0
        if has_rows:
            log.exists(f"table {cat}.{sbx}.{table}")
        else:
            def create(t=table, d=ddl, g=gen, c=comment, f=full):
                spark.sql(f"CREATE TABLE IF NOT EXISTS {f} ({d}) USING DELTA COMMENT {sql_str(c)}")
                rows = g()
                view = f"pcc_sbx_{t}"
                rows_to_df(spark, rows, d).createOrReplaceTempView(view)
                spark.sql(f"INSERT INTO {f} SELECT * FROM {view}")
                return len(rows)
            log.change(f"create {cat}.{sbx}.{table} + synthetic rows", create)
        led("UC_TABLE", f"{cat}.{sbx}.{table}", f"{cat}.{sbx}.{table}", comment)

    # 5 · inert service principals
    sps: dict = {}
    for role, name in SANDBOX_SPS.items():
        sp = scim_find(w, "ServicePrincipals", name)
        if sp:
            log.exists(f"service principal {name} ({sp.get('applicationId')})")
        else:
            sp = log.change(f"create service principal {name} (workspace SCIM, no secrets/tokens)", lambda n=name: w.api_client.do(
                "POST", f"{SCIM}/ServicePrincipals",
                body={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServicePrincipal"], "displayName": n,
                      "active": True}))
        if sp:
            sps[role] = sp
            led("SERVICE_PRINCIPAL", sp["applicationId"], name,
                f"inert sandbox service principal (scim id {sp['id']}); live identity actions via pcc-executor")

    def app_id(role: str) -> str:
        return sps[role]["applicationId"] if role in sps else f"<{SANDBOX_SPS[role]}>"

    # 6 · planted UC grants
    for role, table, privs in (("etl", "finance_ledger_demo", "SELECT, MODIFY"),
                               ("reporting", "ops_metrics_demo", "SELECT"),
                               ("contractor", "patients_pii_demo", "SELECT")):
        stmt = f"GRANT {privs} ON TABLE {fq(args, table, schema=sbx)} TO `{app_id(role)}`"
        log.change(f"{stmt}  -- planted", lambda s=stmt: spark.sql(s))

    # 7 · workspace group with etl-bot
    grp = scim_find(w, "Groups", SANDBOX_GROUP)
    etl_scim = sps.get("etl", {}).get("id")
    if grp:
        log.exists(f"group {SANDBOX_GROUP} ({grp['id']})")
        members = {m.get("value") for m in grp.get("members") or []}
        if etl_scim and etl_scim not in members:
            log.change(f"add {SANDBOX_SPS['etl']} to group {SANDBOX_GROUP}", lambda: w.api_client.do(
                "PATCH", f"{SCIM}/Groups/{grp['id']}",
                body={"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                      "Operations": [{"op": "add", "path": "members", "value": [{"value": etl_scim}]}]}))
    else:
        grp = log.change(f"create workspace group {SANDBOX_GROUP} with {SANDBOX_SPS['etl']}", lambda: w.api_client.do(
            "POST", f"{SCIM}/Groups",
            body={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"], "displayName": SANDBOX_GROUP,
                  "members": [{"value": etl_scim}] if etl_scim else []}))
    if grp:
        led("WORKSPACE_GROUP", grp["id"], SANDBOX_GROUP, "workspace-local sandbox group (contains etl-bot)")

    # 8 · sandbox SQL warehouse (+ planted contractor-bot CAN_MANAGE)
    wh_name = f"{args.app_name}-sandbox-wh"
    wh = find_warehouse(w, wh_name)
    if wh:
        log.exists(f"warehouse {wh_name} ({wh['id']}, auto-stop {wh.get('auto_stop_mins')} min)")
    else:
        def create_wh():
            r = w.api_client.do("POST", "/api/2.0/sql/warehouses", body={
                "name": wh_name, "cluster_size": "2X-Small", "min_num_clusters": 1, "max_num_clusters": 1,
                "auto_stop_mins": 30, "enable_serverless_compute": True, "warehouse_type": "PRO", "enable_photon": True,
                "tags": {"custom_tags": [{"key": "pcc_sandbox", "value": "true"},
                                         {"key": "project", "value": args.app_name}]}})
            try:  # creation starts it; stop right away so the sandbox costs nothing while idle
                w.api_client.do("POST", f"/api/2.0/sql/warehouses/{r['id']}/stop")
            except Exception as e:  # noqa: BLE001
                print(f"[setup_uc] WARN could not stop the new warehouse yet: {e}")
            return {"id": r["id"], "name": wh_name}
        wh = log.change(f"create serverless warehouse {wh_name} (2X-Small, auto-stop 30 min, tag pcc_sandbox=true; "
                        "then stop)", create_wh)
    if wh:
        led("SQL_WAREHOUSE", wh["id"], wh_name, "sandbox warehouse (planted WAREHOUSE_AUTOSTOP_HIGH: auto-stop 30 min)")
        log.change(f"PATCH permissions sql/warehouses/{wh['id']}: {SANDBOX_SPS['contractor']} CAN_MANAGE  -- planted",
                   lambda: w.api_client.do("PATCH", f"/api/2.0/permissions/sql/warehouses/{wh['id']}", body={
                       "access_control_list": [{"service_principal_name": app_id("contractor"),
                                                "permission_level": "CAN_MANAGE"}]}) if "contractor" in sps else None)

    # 9 · sandbox job
    job = find_job(w, SANDBOX_JOB)
    noop = f"{args.root}/src/setup/sandbox_noop.py" if args.root else None
    if job:
        log.exists(f"job {SANDBOX_JOB} ({job['job_id']})")
    elif not noop:
        print("[setup_uc] WARN --root not given: cannot create the sandbox job (needs the bundle path of sandbox_noop.py)")
    else:
        job = log.change(f"create serverless job {SANDBOX_JOB} → {noop} (daily 02:00 UTC, {args.sandbox_schedule})",
                         lambda: w.api_client.do("POST", "/api/2.2/jobs/create", body={
                             "name": SANDBOX_JOB, "max_concurrent_runs": 1,
                             "description": "platform-command-center sandbox: no-op live-remediation target (pause/"
                                            "resume, ACL). Does nothing for 10 s.",
                             "tags": {"pcc_sandbox": "true", "project": args.app_name},
                             "schedule": {"quartz_cron_expression": "0 0 2 * * ?", "timezone_id": "UTC",
                                          "pause_status": args.sandbox_schedule},
                             "tasks": [{"task_key": "noop", "environment_key": "default",
                                        "spark_python_task": {"python_file": noop}}],
                             "environments": [{"environment_key": "default", "spec": {"environment_version": "5"}}],
                         }))
    if job:
        led("JOB", str(job["job_id"]), SANDBOX_JOB, "sandbox no-op job (live pause/resume + ACL target)")

    # 10 · ledger (preserve created_at of rows we already knew)
    n_ledger = 0
    if install:
        prev = {}
        lt = fq(args, "sandbox_resources")
        if table_exists(spark, lt):
            prev = {r.resource_key: r.created_at for r in spark.sql(
                f"SELECT resource_key, created_at FROM {lt}").collect()}
        for r in ledger:
            if prev.get(r["resource_key"]) is not None:
                c = prev[r["resource_key"]]
                r["created_at"] = c if c.tzinfo else c.replace(tzinfo=UTC)
        n_ledger = write_gold(spark, rows_to_df(spark, ledger, LEDGER_DDL), args, "sandbox_resources",
                              snapshot_id=snapshot_id, mode="overwrite")
        for r in ledger:
            print(f"[setup_uc] ledger  {r['resource_key']:<75} {r['resource_name']}")
    else:
        for r in ledger:
            print(f"[setup_uc] PLAN    ledger row {r['resource_key']} ({r['resource_name']})")
    print(f"[setup_uc] {'applied' if install else 'planned'} {log.changes} changes; ledger rows {len(ledger)}")
    return {"sandbox_resources": n_ledger, "changes": log.changes}


def main() -> None:
    args = parse_args(lambda p: p.add_argument("--sandbox-schedule", dest="sandbox_schedule", default="UNPAUSED",
                                               choices=["UNPAUSED", "PAUSED"]))
    if (args.mode or "install") == "dry-run":
        setup(get_spark(), args, "dry-run")   # no collector_runs row for a dry run
    else:
        run_task(None, "setup_uc", setup, args, spark=get_spark())


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
