"""load_serving — publish gold tables into Lakebase `pcc_serving` (the app's primary read tier).

    --tables all | a,b,c        (names from registry.SERVE_TABLES; "all" skips tables not in gold yet)

Per table, in ONE transaction: DELETE all rows + COPY the fresh snapshot (readers keep seeing the previous rows
until COMMIT — never an empty table). The table is created from the gold schema (pg_types) with the registry PK and
indexes. An existing table is never dropped unless its columns / PK changed; then it is dropped + re-created and
its previous table privileges (e.g. SELECT for the app SP) are re-applied. Default privileges for new tables are
set by grant_app (ALTER DEFAULT PRIVILEGES).

Read path: Spark (`spark.table(gold).toArrow()`, Arrow batches → psycopg COPY). This works because the task
environment keeps the preinstalled databricks-sdk (no protobuf-7 upgrade), so Spark and psycopg coexist; the gold
read is row-filtered and the job identity (deployer) is a reader.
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

import time  # noqa: E402

from collector.common import lakebase  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.common.pg_types import (  # noqa: E402
    canonical_pg_type, create_table_sql, index_sql, is_complex, pg_type, qi, qualified, usable_indexes)
from collector.common.registry import SERVE_TABLES, resolve_tables  # noqa: E402
from collector.common.spark_io import fq, get_spark, run_task, table_exists  # noqa: E402

LOAD_ATTEMPTS = 3


def existing_signature(cur, schema: str, table: str):
    """([(column, canonical type)], [pk columns]) of an existing Postgres table, or (None, None)."""
    cur.execute("SELECT to_regclass(%s)", (qualified(schema, table),))
    if cur.fetchone()[0] is None:
        return None, None
    cur.execute(
        "SELECT a.attname, format_type(a.atttypid, a.atttypmod) FROM pg_attribute a "
        "WHERE a.attrelid = %s::regclass AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
        (qualified(schema, table),))
    cols = [(n, canonical_pg_type(t)) for n, t in cur.fetchall()]
    cur.execute(
        "SELECT a.attname FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey) "
        "WHERE i.indrelid = %s::regclass AND i.indisprimary ORDER BY array_position(i.indkey, a.attnum)",
        (qualified(schema, table),))
    return cols, [r[0] for r in cur.fetchall()]


def table_grants(cur, schema: str, table: str) -> list[tuple[str, str]]:
    cur.execute(
        "SELECT grantee, privilege_type FROM information_schema.role_table_grants "
        "WHERE table_schema = %s AND table_name = %s AND grantee <> current_user", (schema, table))
    return [(g, p) for g, p in cur.fetchall()]


def _rows(arrow_table):
    """Arrow batches → python tuples (column-wise conversion; complex types are already JSON text)."""
    for batch in arrow_table.to_batches(max_chunksize=50_000):
        cols = [c.to_pylist() for c in batch.columns]
        yield from zip(*cols)


def load_table(conn, spark, args, table: str) -> dict:
    from pyspark.sql import functions as F

    spec = SERVE_TABLES[table]
    gold = fq(args, table)
    if not table_exists(spark, gold):
        return {"status": "skipped", "reason": "not in gold yet"}
    t0 = time.time()
    df = spark.table(gold)
    columns = [(f.name, f.dataType.simpleString()) for f in df.schema.fields]
    names = [c for c, _ in columns]
    pk = [k for k in spec.get("pk", [])]
    missing_pk = [k for k in pk if k not in names]
    if missing_pk:
        print(f"[load_serving] WARN {table}: PK columns {missing_pk} not in gold — loading without a PK")
        pk = []
    gold_rows = None
    if pk:
        gold_rows = df.count()
        df = df.where(" AND ".join(f"`{k}` IS NOT NULL" for k in pk)).dropDuplicates(pk)
    proj = [F.to_json(F.col(f"`{n}`")).alias(n) if is_complex(t) else F.col(f"`{n}`") for n, t in columns]
    arrow = df.select(*proj).toArrow()
    n_rows = arrow.num_rows
    if gold_rows is not None and gold_rows != n_rows:
        print(f"[load_serving] WARN {table}: {gold_rows - n_rows} gold rows dropped (null or duplicate PK {pk})")
    t_read = time.time() - t0

    schema = args.serving_schema
    want = [(n, canonical_pg_type(pg_type(t))) for n, t in columns]
    qual = qualified(schema, table)
    col_list = ", ".join(qi(n) for n in names)
    recreated, regrants = False, []
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SET LOCAL lock_timeout = '60s'")
            have, have_pk = existing_signature(cur, schema, table)
            if have is None or have != want or have_pk != pk:
                if have is not None:
                    regrants = table_grants(cur, schema, table)
                    print(f"[load_serving] {table}: schema changed → drop + create "
                          f"(re-granting {len(regrants)} privileges)")
                    cur.execute(f"DROP TABLE {qual}")
                cur.execute(create_table_sql(schema, table, columns, pk))
                for grantee, priv in regrants:
                    cur.execute(f"GRANT {priv} ON {qual} TO {'PUBLIC' if grantee == 'PUBLIC' else qi(grantee)}")
                recreated = True
            else:
                cur.execute(f"DELETE FROM {qual}")
            with cur.copy(f"COPY {qual} ({col_list}) FROM STDIN") as cp:
                for row in _rows(arrow):
                    cp.write_row(row)
            # indexes after the bulk load (new tables) / IF NOT EXISTS picks up registry additions (existing ones)
            for idx in usable_indexes(spec.get("indexes", []), names, pk):
                cur.execute(index_sql(schema, table, idx))
            if _TRGM["ok"]:
                for col, *where in spec.get("trgm_indexes", []):
                    if col in names:
                        iname = qi(f"{table}_{col}_trgm")
                        pred = f" WHERE {where[0]}" if where else ""
                        cur.execute(f"CREATE INDEX IF NOT EXISTS {iname} ON {qual} USING gin ({qi(col)} gin_trgm_ops){pred}")
    t_load = time.time() - t0 - t_read
    with conn.cursor() as cur:
        cur.execute(f"SELECT count(*) FROM {qual}")
        pg_rows = cur.fetchone()[0]
        cur.execute(f"ANALYZE {qual}")
    if pg_rows != n_rows:
        raise RuntimeError(f"{table}: Postgres has {pg_rows} rows after load, expected {n_rows}")
    out = {"status": "loaded", "rows": n_rows, "read_s": round(t_read, 1), "load_s": round(t_load, 1)}
    if recreated:
        out["created"] = True
    print(f"[load_serving] {table}: {n_rows} rows (read {t_read:.1f}s, load {t_load:.1f}s)"
          + (" [created]" if recreated else ""))
    return out


_TRGM = {"ok": False}


def _connect(args):
    conn = lakebase.connect(args.project, application_name="pcc-load-serving", autocommit=True)
    conn.execute("SET TIME ZONE 'UTC'")
    try:  # trigram indexes for the app's search; the extension is optional (load still succeeds without it)
        conn.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
        _TRGM["ok"] = True
    except Exception as exc:  # noqa: BLE001
        print(f"[load_serving] pg_trgm unavailable ({type(exc).__name__}: {exc}) — trigram indexes skipped")
    return conn


def _connection_lost(e: Exception, conn) -> bool:
    import psycopg

    return isinstance(e, psycopg.OperationalError) or conn is None or conn.closed or conn.broken


def load(spark, args, snapshot_id: str) -> dict:
    """Load each table in its own transaction; a dropped connection (endpoint restart / scale event /
    network flap) rolls that transaction back, so the table is retried on a fresh connection."""
    tables = resolve_tables(args.tables)
    # autocommit session; each table is one explicit transaction (conn.transaction() → BEGIN … COMMIT)
    conn = _connect(args)
    results: dict = {}
    failures = []
    try:
        conn.execute(f"CREATE SCHEMA IF NOT EXISTS {qi(args.serving_schema)}")
        for t in tables:
            for attempt in range(1, LOAD_ATTEMPTS + 1):
                try:
                    if conn is None or conn.closed or conn.broken:
                        conn = _connect(args)
                    results[t] = load_table(conn, spark, args, t)
                    break
                except Exception as e:  # noqa: BLE001 — keep loading the others, fail the task at the end
                    lost = _connection_lost(e, conn)
                    print(f"[load_serving] ERROR {t} (attempt {attempt}/{LOAD_ATTEMPTS}"
                          f"{', connection lost' if lost else ''}): {e}", file=sys.stderr)
                    if lost and attempt < LOAD_ATTEMPTS:
                        try:
                            conn.close()
                        except Exception:  # noqa: BLE001
                            pass
                        conn = None
                        time.sleep(5 * attempt)
                        continue
                    failures.append(t)
                    results[t] = {"status": "failed", "error": f"{type(e).__name__}: {e}"[:500]}
                    break
    finally:
        if conn is not None:
            conn.close()
    loaded = {t: r["rows"] for t, r in results.items() if r.get("status") == "loaded"}
    skipped = [t for t, r in results.items() if r.get("status") == "skipped"]
    print(f"[load_serving] loaded {len(loaded)} tables, skipped {skipped}, failed {failures}")
    if failures:
        raise RuntimeError(f"load_serving failed for {failures}: " +
                           "; ".join(f"{t}: {results[t]['error']}" for t in failures))
    return loaded


def main() -> None:
    args = parse_args(lambda p: p.add_argument("--tables", default="all"))
    run_task(None, "load_serving", load, args, spark=get_spark())


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
