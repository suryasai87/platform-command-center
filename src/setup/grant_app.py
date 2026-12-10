"""grant_app — give the app's service principal exactly what the contracts say. Idempotent.

    --mode install | dry-run          (dry-run prints the full plan; read-only lookups only)

When the app does not exist yet: WARN, skip the SP-specific steps, still refresh the row filter and the
pcc_collector_reader membership, and succeed (re-run after the app is deployed).

  UC        USE CATALOG ${catalog}; USE SCHEMA + SELECT on ${schema}; USE SCHEMA + SELECT + MANAGE on ${sandbox_schema}
            ${schema}.pcc_reader() re-created with the SP application id in the reader list
  Objects   CAN_MANAGE for the SP on the sandbox warehouse + sandbox job (from the ledger)
  Lakebase  ensure the SP's LAKEBASE_OAUTH_V1 role (normally created by the app's postgres resource), then as the
            owner: GRANT USAGE ON SCHEMA pcc_serving, SELECT ON ALL TABLES, ALTER DEFAULT PRIVILEGES … GRANT SELECT
            ON TABLES; GRANT pcc_collector_reader TO <deployer> when the app migration has created that role.
  (CAN_MANAGE_RUN on the executor job is an app resource — not granted here.)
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

from typing import Callable, Optional  # noqa: E402

from collector.common import lakebase  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.common.pg_types import qi  # noqa: E402
from collector.common.spark_io import fq, get_spark, q, run_task, table_exists  # noqa: E402
from collector.common.uc import app_sp_client_id, gold_readers, reader_function_sql  # noqa: E402

COLLECTOR_READER_ROLE = "pcc_collector_reader"
SANDBOX_JOB = "pcc-sandbox-nightly"


class Log:
    def __init__(self, install: bool):
        self.install = install
        self.changes = 0
        self.warnings: list[str] = []

    def change(self, what: str, fn: Optional[Callable] = None):
        self.changes += 1
        if not self.install:
            print(f"[grant_app] PLAN    {what}")
            return None
        out = fn() if fn else None
        print(f"[grant_app] CHANGE  {what}")
        return out

    def ok(self, what: str) -> None:
        print(f"[grant_app] ok      {what}")

    def warn(self, what: str) -> None:
        self.warnings.append(what)
        print(f"[grant_app] WARN    {what}")


def uc_statements(catalog: str, schema: str, sandbox_schema: str, sp: str) -> list[str]:
    who = f"`{sp}`"
    return [
        f"GRANT USE CATALOG ON CATALOG {q(catalog)} TO {who}",
        f"GRANT USE SCHEMA, SELECT ON SCHEMA {q(catalog)}.{q(schema)} TO {who}",
        f"GRANT USE SCHEMA, SELECT, MANAGE ON SCHEMA {q(catalog)}.{q(sandbox_schema)} TO {who}",
    ]


def lakebase_statements(serving_schema: str, sp: str) -> list[str]:
    s, r = qi(serving_schema), qi(sp)
    return [
        f"CREATE SCHEMA IF NOT EXISTS {s}",
        f"GRANT USAGE ON SCHEMA {s} TO {r}",
        f"GRANT SELECT ON ALL TABLES IN SCHEMA {s} TO {r}",
        f"ALTER DEFAULT PRIVILEGES IN SCHEMA {s} GRANT SELECT ON TABLES TO {r}",
    ]


def sandbox_objects(spark, args, w) -> list[tuple[str, str]]:
    """[(permissions object path, id)] for the sandbox warehouse + job, from the ledger (fallback: by name)."""
    out = []
    t = fq(args, "sandbox_resources")
    if table_exists(spark, t):
        for r in spark.sql(f"SELECT resource_type, resource_id FROM {t} "
                           "WHERE resource_type IN ('SQL_WAREHOUSE', 'JOB')").collect():
            out.append(("sql/warehouses" if r.resource_type == "SQL_WAREHOUSE" else "jobs", r.resource_id))
    if not out:
        wh_name = f"{args.app_name}-sandbox-wh"
        for x in w.api_client.do("GET", "/api/2.0/sql/warehouses").get("warehouses") or []:
            if x.get("name") == wh_name:
                out.append(("sql/warehouses", x["id"]))
        for j in w.api_client.do("GET", "/api/2.2/jobs/list", query={"name": SANDBOX_JOB}).get("jobs") or []:
            out.append(("jobs", str(j["job_id"])))
    return out


def grant(spark, args, snapshot_id: str) -> dict:
    from databricks.sdk import WorkspaceClient

    mode = args.mode or "install"
    if mode not in ("install", "dry-run"):
        raise ValueError(f"--mode must be install|dry-run, got {mode!r}")
    log = Log(mode == "install")
    w = WorkspaceClient()
    me = w.current_user.me().user_name
    sp = app_sp_client_id(w, args.app_name)
    print(f"[grant_app] mode={mode} app={args.app_name} deployer={me} app SP={sp or '—'}")
    if not sp:
        log.warn(f"app {args.app_name!r} does not exist yet → SP grants skipped (re-run grant_app after the first "
                 "app deploy); row filter + collector-reader steps still run")

    # UC
    if sp:
        for stmt in uc_statements(args.catalog, args.schema, args.sandbox_schema, sp):
            log.change(stmt, lambda s=stmt: spark.sql(s))
    else:
        for stmt in uc_statements(args.catalog, args.schema, args.sandbox_schema, "<app SP application id>"):
            print(f"[grant_app] SKIP    {stmt}  (no app yet)")
    readers = gold_readers(w, args, app_sp=sp or "")
    log.change(f"create or replace {args.catalog}.{args.schema}.pcc_reader() readers={readers} + admins",
               lambda: spark.sql(reader_function_sql(args.catalog, args.schema, readers)))

    # sandbox warehouse + job
    objs = sandbox_objects(spark, args, w)
    if not objs:
        log.warn("no sandbox warehouse/job found (run setup_uc first)")
    for path, oid in objs:
        what = f"PATCH /api/2.0/permissions/{path}/{oid}: {sp or '<app SP>'} CAN_MANAGE"
        if sp:
            log.change(what, lambda p=path, o=oid: w.api_client.do("PATCH", f"/api/2.0/permissions/{p}/{o}", body={
                "access_control_list": [{"service_principal_name": sp, "permission_level": "CAN_MANAGE"}]}))
        else:
            print(f"[grant_app] SKIP    {what}  (no app yet)")

    # Lakebase role
    if sp:
        role = lakebase.find_role(args.project, sp, w=w)
        if role:
            log.ok(f"Lakebase role {sp} ({(role.get('status') or {}).get('auth_method')})")
        else:
            log.change(f"create Lakebase role {sp} (SERVICE_PRINCIPAL, LAKEBASE_OAUTH_V1, no membership roles) on "
                       f"{lakebase.branch_name(args.project)}", lambda: lakebase.create_sp_role(args.project, sp, w=w))
    # Lakebase grants (as the owner = deployer)
    try:
        conn = lakebase.connect(args.project, w=w, autocommit=True, application_name="pcc-grant-app")
    except Exception as e:  # noqa: BLE001
        log.warn(f"Lakebase not reachable ({e}); Lakebase grants not applied")
        conn = None
    if conn is not None:
        try:
            with conn.cursor() as cur:
                pg_role_exists = False
                if sp:
                    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (sp,))
                    pg_role_exists = cur.fetchone() is not None
                    if not pg_role_exists and log.install:
                        log.warn(f"Postgres role {sp} not visible yet — re-run grant_app in a minute")
                for stmt in lakebase_statements(args.serving_schema, sp or "<app SP application id>"):
                    if stmt.startswith("CREATE SCHEMA"):
                        log.change(stmt, lambda s=stmt: cur.execute(s))
                    elif sp and (pg_role_exists or not log.install):
                        log.change(stmt, lambda s=stmt: cur.execute(s))
                    else:
                        print(f"[grant_app] SKIP    {stmt}  (no app SP role yet)")
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (COLLECTOR_READER_ROLE,))
                if cur.fetchone():
                    cur.execute("SELECT pg_has_role(current_user, %s, 'MEMBER')", (COLLECTOR_READER_ROLE,))
                    if cur.fetchone()[0]:
                        log.ok(f"{me} is a member of {COLLECTOR_READER_ROLE}")
                    else:
                        stmt = f"GRANT {qi(COLLECTOR_READER_ROLE)} TO {qi(me)}"
                        try:
                            log.change(stmt, lambda: cur.execute(stmt))
                        except Exception as e:  # noqa: BLE001 — role owned by the app SP without ADMIN for us
                            log.warn(f"{stmt} failed ({e}); the app migration (role owner) must run it")
                else:
                    print(f"[grant_app] SKIP    GRANT {COLLECTOR_READER_ROLE} TO {qi(me)}  (role not created by the "
                          "app migration yet)")
        finally:
            conn.close()
    print(f"[grant_app] {'applied' if log.install else 'planned'} {log.changes} changes, {len(log.warnings)} warnings")
    return {"changes": log.changes, "warnings": len(log.warnings), "app_sp": sp or None}


def main() -> None:
    args = parse_args(lambda p: p.add_argument("--executor-job-id", dest="executor_job_id", default=None,
                                               help="accepted for the job spec; CAN_MANAGE_RUN is an app resource"))
    if (args.mode or "install") == "dry-run":
        grant(get_spark(), args, "dry-run")
    else:
        run_task(None, "grant_app", grant, args, spark=get_spark())


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
