"""Spark + Delta helpers shared by every collector task (serverless `spark_python_task`).

Gold tables live in `${catalog}.${schema}`. Every table this module creates gets the row filter
`${schema}.pcc_reader()` (zero-argument) at creation time, deletion vectors + row tracking (row-level concurrency, so
parallel tasks can MERGE into the same table), and `collected_at` = the run start (UTC) derived from the snapshot id.
Writes go through SQL (`INSERT OVERWRITE` / `MERGE` from a temp view) — never `saveAsTable(mode=overwrite)`, which
replaces table metadata and could drop the row filter.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import random
import re
import sys
import time
import traceback
import uuid
from typing import Any, Callable, Iterable, Optional

from .args import split_list

UTC = _dt.timezone.utc
HIST_RETENTION_DAYS = 90
_RETRYABLE = re.compile(
    r"Concurrent(Append|DeleteRead|DeleteDelete|Transaction|Write)Exception|DELTA_CONCURRENT|"
    r"MetadataChangedException|ProtocolChangedException|TABLE_OR_VIEW_ALREADY_EXISTS|"
    r"ROUTINE_ALREADY_EXISTS|SCHEMA_ALREADY_EXISTS|concurrent update|conflicting commit|"
    r"TEMPORARILY_UNAVAILABLE|503 Service Unavailable",
    re.IGNORECASE,
)

_WS_ID_CACHE: dict[str, str] = {}


# ───────────────────────────────────────────────────────────── session / naming ──
def get_spark():
    """The serverless SparkSession (Spark Connect) of the running task; Databricks Connect when run locally."""
    try:
        from pyspark.sql import SparkSession

        active = SparkSession.getActiveSession()
        if active is not None:
            return active
        return SparkSession.builder.getOrCreate()
    except Exception:  # local run with databricks-connect installed
        from databricks.connect import DatabricksSession  # type: ignore

        return DatabricksSession.builder.serverless(True).getOrCreate()


def q(ident: str) -> str:
    """Backtick-quote one identifier part."""
    return "`" + str(ident).replace("`", "``") + "`"


def fq(args, table: str, *, schema: Optional[str] = None) -> str:
    """`catalog`.`schema`.`table` (backticked). `schema` defaults to args.schema (gold)."""
    if not getattr(args, "catalog", None):
        raise ValueError("--catalog is required")
    return f"{q(args.catalog)}.{q(schema or args.schema)}.{q(table)}"


def reader_function(args) -> str:
    return f"{q(args.catalog)}.{q(args.schema)}.{q('pcc_reader')}"


def sql_str(value: Any) -> str:
    """SQL string literal (single quotes doubled, backslashes escaped)."""
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


# ───────────────────────────────────────────────────────────── snapshots / time ──
def utcnow() -> _dt.datetime:
    return _dt.datetime.now(tz=UTC)


def new_snapshot_id(now: Optional[_dt.datetime] = None) -> str:
    """yyyyMMddHHmmss (UTC) of the run start."""
    return (now or utcnow()).astimezone(UTC).strftime("%Y%m%d%H%M%S")


def snapshot_ts(snapshot_id: str) -> _dt.datetime:
    return _dt.datetime.strptime(snapshot_id, "%Y%m%d%H%M%S").replace(tzinfo=UTC)


# ───────────────────────────────────────────────────────────── workspace scope ──
def current_workspace_id() -> str:
    """Workspace id of the workspace this task runs in (cached)."""
    if "self" in _WS_ID_CACHE:
        return _WS_ID_CACHE["self"]
    ws_id = None
    try:
        from databricks.sdk import WorkspaceClient

        ws_id = str(WorkspaceClient().get_workspace_id())
    except Exception as e:  # noqa: BLE001
        print(f"[spark_io] WARN get_workspace_id failed ({e}); trying the notebook context", file=sys.stderr)
        ctx = job_context()
        ws_id = ctx.get("orgId")
    if not ws_id:
        raise RuntimeError("cannot resolve the current workspace id")
    _WS_ID_CACHE["self"] = ws_id
    return ws_id


def parse_workspace_list(value: Optional[str], self_id: Optional[str]) -> list[str]:
    """Pure parser: comma list → ids; 'self' → self_id; non-numeric junk is rejected."""
    out: list[str] = []
    for part in split_list(value or "self"):
        if part.lower() == "self":
            if not self_id:
                raise ValueError("'self' used but the current workspace id is unknown")
            part = str(self_id)
        if not re.fullmatch(r"\d{1,20}", part):
            raise ValueError(f"invalid workspace id {part!r} (expected digits or 'self')")
        if part not in out:
            out.append(part)
    return out


def workspace_ids(args) -> list[str]:
    """--workspaces parsed ('self' → this workspace id)."""
    value = getattr(args, "workspaces", None) or "self"
    needs_self = any(p.lower() == "self" for p in split_list(value))
    return parse_workspace_list(value, current_workspace_id() if needs_self else None)


def job_context() -> dict:
    """Job/run attributes of the running task (jobId, jobRunId, runId, jobName, user, orgId…); {} when unavailable."""
    try:
        from databricks.sdk.runtime import dbutils  # type: ignore

        raw = dbutils.notebook.entry_point.getDbutils().notebook().getContext().safeToJson()
        return dict(json.loads(raw).get("attributes", {}))
    except Exception:  # noqa: BLE001
        return {}


# ───────────────────────────────────────────────────────────── SQL with retry ──
def sql(spark, statement: str, *, retries: int = 6, quiet: bool = False):
    """spark.sql with retry on Delta concurrency conflicts / creation races. Returns the DataFrame."""
    delay = 2.0
    for attempt in range(1, retries + 1):
        try:
            return spark.sql(statement)
        except Exception as e:  # noqa: BLE001
            msg = str(e)
            if attempt < retries and _RETRYABLE.search(msg):
                if not quiet:
                    print(f"[spark_io] retry {attempt}/{retries - 1} after conflict: {msg[:160]}", file=sys.stderr)
                time.sleep(delay + random.random() * delay)
                delay = min(delay * 2, 30)
                continue
            raise


def table_exists(spark, full_name: str) -> bool:
    try:
        return bool(spark.catalog.tableExists(full_name.replace("`", "")))
    except Exception:  # noqa: BLE001
        try:
            spark.sql(f"DESCRIBE TABLE {full_name}").limit(1).collect()
            return True
        except Exception:  # noqa: BLE001
            return False


def _ddl_columns(schema) -> str:
    return ", ".join(f"{q(f.name)} {f.dataType.simpleString()}" for f in schema.fields)


def ensure_table(spark, args, table: str, schema, *, cluster_by: Optional[list[str]] = None,
                 comment: Optional[str] = None, schema_name: Optional[str] = None,
                 row_filter: bool = True) -> str:
    """Create the Delta table if missing (row filter applied at creation); add new columns if the frame grew.

    Returns the fully-qualified name. Existing columns are never dropped or retyped here.
    """
    target = fq(args, table, schema=schema_name)
    if not table_exists(spark, target):
        parts = [f"CREATE TABLE IF NOT EXISTS {target} ({_ddl_columns(schema)}) USING DELTA"]
        if cluster_by:
            parts.append("CLUSTER BY (" + ", ".join(q(c) for c in cluster_by) + ")")
        parts.append(f"COMMENT {sql_str(comment or f'platform-command-center gold: {table} (contracts/data_contract.md)')}")
        parts.append("TBLPROPERTIES ('delta.enableDeletionVectors'='true', 'delta.enableRowTracking'='true')")
        if row_filter:
            parts.append(f"WITH ROW FILTER {reader_function(args)} ON ()")
        sql(spark, " ".join(parts))
        print(f"[spark_io] created {target}" + (" (row filter pcc_reader)" if row_filter else ""))
        return target
    existing = {f.name.lower() for f in spark.table(target).schema.fields}
    new_cols = [f for f in schema.fields if f.name.lower() not in existing]
    if new_cols:
        sql(spark, f"ALTER TABLE {target} ADD COLUMNS ({_ddl_columns(type(schema)(new_cols))})")
        print(f"[spark_io] {target}: added columns {[f.name for f in new_cols]}")
    return target


def _align(spark, df, target: str):
    """Select the frame's columns in the table's order, casting to the table types; missing columns → NULL."""
    from pyspark.sql import functions as F

    have = {f.name.lower(): f.name for f in df.schema.fields}
    cols = []
    for f in spark.table(target).schema.fields:
        src = have.get(f.name.lower())
        cols.append((F.col(src) if src else F.lit(None)).cast(f.dataType).alias(f.name))
    return df.select(*cols)


def _affected(result_df) -> Optional[int]:
    try:
        row = result_df.collect()[0].asDict()
        return int(row.get("num_affected_rows", row.get("num_inserted_rows", 0)) or 0)
    except Exception:  # noqa: BLE001
        return None


def _view_name(table: str) -> str:
    return f"pcc_src_{re.sub(r'[^A-Za-z0-9_]', '_', table)}_{uuid.uuid4().hex[:8]}"


def write_gold(spark, df, args, table: str, *, snapshot_id: str, history: bool = False, mode: str = "overwrite",
               merge_keys: Optional[list[str]] = None, cluster_by: Optional[list[str]] = None,
               retain: Optional[tuple[str, int]] = None, schema_name: Optional[str] = None,
               history_where: Optional[str] = None) -> int:
    """Write a gold table and (optionally) its `hist_<table>` snapshot. Returns the number of rows written.

    mode: "overwrite" (atomic INSERT OVERWRITE) · "merge" (MERGE on merge_keys, source de-duplicated on the keys,
          UPDATE SET * / INSERT *) · "append".
    history=True also appends the rows written in this run to hist_<table> (+ snapshot_id) and prunes hist rows
    older than 90 days; history_where (SQL predicate) keeps only matching rows in the snapshot (e.g. direct grants —
    inherited rows are derivable and would multiply the history ~10×). retain=(timestamp_column, days) deletes target
    rows older than that after the write.
    """
    from pyspark.sql import functions as F

    if mode not in ("overwrite", "merge", "append"):
        raise ValueError(f"mode must be overwrite|merge|append, got {mode!r}")
    if mode == "merge" and not merge_keys:
        raise ValueError("mode='merge' needs merge_keys")
    ts = snapshot_ts(snapshot_id)
    df = df.withColumn("collected_at", F.lit(ts).cast("timestamp"))
    if mode == "merge":
        df = df.dropDuplicates(list(merge_keys))
    target = ensure_table(spark, args, table, df.schema, cluster_by=cluster_by, schema_name=schema_name)
    df = _align(spark, df, target)
    view = _view_name(table)
    df.createOrReplaceTempView(view)
    try:
        if mode == "overwrite":
            n = _affected(sql(spark, f"INSERT OVERWRITE TABLE {target} SELECT * FROM {view}"))
        elif mode == "append":
            n = _affected(sql(spark, f"INSERT INTO {target} SELECT * FROM {view}"))
        else:
            on = " AND ".join(f"t.{q(k)} <=> s.{q(k)}" for k in merge_keys)
            n = _affected(sql(spark, f"MERGE INTO {target} t USING {view} s ON {on} "
                                     f"WHEN MATCHED THEN UPDATE SET * WHEN NOT MATCHED THEN INSERT *"))
        if n is None:
            n = spark.table(view).count()
        if retain:
            col, days = retain
            sql(spark, f"DELETE FROM {target} WHERE {q(col)} < current_timestamp() - INTERVAL {int(days)} DAYS")
        if history:
            hist_src = spark.table(target) if mode == "overwrite" else spark.table(view)
            if history_where:
                hist_src = hist_src.where(history_where)
            hist_df = hist_src.withColumn("snapshot_id", F.lit(snapshot_id))
            hist = ensure_table(spark, args, f"hist_{table}", hist_df.schema, cluster_by=["snapshot_id"],
                                comment=f"platform-command-center history of {table} (one snapshot per run, 90 days)",
                                schema_name=schema_name)
            hview = _view_name(f"hist_{table}")
            _align(spark, hist_df, hist).createOrReplaceTempView(hview)
            sql(spark, f"INSERT INTO {hist} SELECT * FROM {hview}")
            sql(spark, f"DELETE FROM {hist} WHERE collected_at < current_timestamp() - INTERVAL {HIST_RETENTION_DAYS} DAYS")
            spark.catalog.dropTempView(hview)
    finally:
        try:
            spark.catalog.dropTempView(view)
        except Exception:  # noqa: BLE001
            pass
    print(f"[spark_io] {mode} {target}: {n} rows" + (" (+history)" if history else ""))
    return int(n)


def ddl_column_names(ddl_schema: str) -> list[str]:
    """Top-level column names of a DDL schema string ("a STRING, `b c` ARRAY<STRING>, d DECIMAL(10,2)")."""
    names, depth, cur = [], 0, ""
    for ch in ddl_schema + ",":
        if ch in "<(":
            depth += 1
        elif ch in ">)":
            depth -= 1
        if ch == "," and depth == 0:
            part = cur.strip()
            if part:
                m = re.match(r"`((?:[^`]|``)+)`|(\S+)", part)
                names.append((m.group(1) or "").replace("``", "`") if m.group(1) else m.group(2))
            cur = ""
        else:
            cur += ch
    return names


def rows_to_df(spark, rows: list[dict], ddl_schema: str):
    """Build a DataFrame from python dicts with an explicit DDL schema ("a STRING, b BIGINT, …").

    The DDL string is parsed server-side (works on Spark Connect / serverless)."""
    names = ddl_column_names(ddl_schema)
    return spark.createDataFrame([tuple(r.get(n) for n in names) for r in rows], ddl_schema)


# ───────────────────────────────────────────────────────────── run bookkeeping ──
COLLECTOR_RUNS_DDL = ("run_id STRING, job_name STRING, task STRING, started_at TIMESTAMP, finished_at TIMESTAMP, "
                      "status STRING, rows_written STRING, error STRING, snapshot_id STRING")
COVERAGE_DDL = ("source_key STRING, domain STRING, label STRING, status STRING, detail STRING, row_count BIGINT, "
                "last_collected_at TIMESTAMP, integration_required STRING, docs_url STRING")
COVERAGE_STATUSES = ("live", "partial", "not_available")


def record_run(spark, args, job_name: Optional[str], task: str, started_at: _dt.datetime, status: str,
               rows_written: dict, error: Optional[str], snapshot_id: str) -> None:
    """Upsert one row into collector_runs. run_id = '<job run id>:<task>' when running in a job, else a uuid."""
    ctx = job_context()
    run_id = f"{ctx['jobRunId']}:{task}" if ctx.get("jobRunId") else uuid.uuid4().hex
    row = {
        "run_id": run_id,
        "job_name": job_name or ctx.get("jobName") or "adhoc",
        "task": task,
        "started_at": started_at.astimezone(UTC) if started_at.tzinfo else started_at.replace(tzinfo=UTC),
        "finished_at": utcnow(),
        "status": status,
        "rows_written": json.dumps(rows_written or {}, sort_keys=True, default=str),
        "error": (error or None) and str(error)[:8000],
        "snapshot_id": snapshot_id,
    }
    write_gold(spark, rows_to_df(spark, [row], COLLECTOR_RUNS_DDL), args, "collector_runs",
               snapshot_id=snapshot_id, mode="merge", merge_keys=["run_id"])


def upsert_coverage(spark, args, rows: list[dict]) -> None:
    """MERGE coverage rows on source_key. Missing fields → NULL; last_collected_at defaults to now."""
    if not rows:
        return
    clean = []
    for r in rows:
        if not r.get("source_key"):
            raise ValueError(f"coverage row without source_key: {r}")
        if r.get("status") not in COVERAGE_STATUSES:
            raise ValueError(f"coverage {r['source_key']}: status must be one of {COVERAGE_STATUSES}")
        c = dict(r)
        c.setdefault("last_collected_at", utcnow())
        if c.get("row_count") is not None:
            c["row_count"] = int(c["row_count"])
        clean.append(c)
    snap = new_snapshot_id()
    write_gold(spark, rows_to_df(spark, clean, COVERAGE_DDL), args, "coverage", snapshot_id=snap,
               mode="merge", merge_keys=["source_key"])


def run_task(job_name: Optional[str], task: str, fn: Callable[[Any, Any, str], dict], args, *,
             spark=None) -> dict:
    """Run `fn(spark, args, snapshot_id) -> rows_written dict` with collector_runs bookkeeping.

    Records status ok/failed (with the traceback) and re-raises on failure; never calls sys.exit on success
    (serverless reports sys.exit(0) as FAILED).
    """
    spark = spark or get_spark()
    started = utcnow()
    snap = getattr(args, "snapshot_id", None) or new_snapshot_id(started)
    try:
        rows = fn(spark, args, snap) or {}
    except Exception as e:  # noqa: BLE001
        err = f"{type(e).__name__}: {e}\n{traceback.format_exc()[-4000:]}"
        try:
            record_run(spark, args, job_name, task, started, "failed", {}, err, snap)
        except Exception as e2:  # noqa: BLE001
            print(f"[spark_io] WARN could not record the failed run: {e2}", file=sys.stderr)
        raise
    record_run(spark, args, job_name, task, started, "ok", rows, None, snap)
    print(f"[{task}] done in {(utcnow() - started).total_seconds():.0f}s: {json.dumps(rows, default=str)}")
    return rows
