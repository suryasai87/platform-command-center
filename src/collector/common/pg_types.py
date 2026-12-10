"""Spark/Delta → Postgres type mapping and DDL for the Lakebase serving tables (pure functions, unit-tested).

Types are given as Spark `simpleString()`s ("string", "bigint", "decimal(38,6)", "array<string>", "timestamp" …).
Complex types (array / map / struct) are serialised to JSON text by load_serving (`to_json` in Spark) and stored as
`text`, matching the contract ("JSON strings stay text; arrays → text JSON").
"""
from __future__ import annotations

import hashlib
import re
from typing import Iterable, Sequence

_SIMPLE = {
    "string": "text", "varchar": "text", "char": "text", "boolean": "boolean",
    "tinyint": "smallint", "byte": "smallint", "smallint": "smallint", "short": "smallint",
    "int": "integer", "integer": "integer", "bigint": "bigint", "long": "bigint",
    "float": "real", "double": "double precision", "date": "date",
    "timestamp": "timestamptz", "timestamp_ltz": "timestamptz", "timestamp_ntz": "timestamp",
    "binary": "bytea", "void": "text", "null": "text", "variant": "text",
    "interval": "interval",
}


def is_complex(spark_type: str) -> bool:
    t = spark_type.strip().lower()
    return t.startswith(("array<", "map<", "struct<")) or t in ("variant",)


def pg_type(spark_type: str) -> str:
    """Postgres column type for a Spark simpleString."""
    t = spark_type.strip().lower()
    if is_complex(t):
        return "text"
    m = re.fullmatch(r"decimal\((\d+),\s*(\d+)\)", t)
    if m:
        return f"numeric({int(m.group(1))},{int(m.group(2))})"
    if t == "decimal":
        return "numeric"
    m = re.fullmatch(r"(?:varchar|char)\(\d+\)", t)
    if m:
        return "text"
    if t.startswith("interval"):
        return "interval"
    return _SIMPLE.get(t, "text")


def qi(name: str) -> str:
    """Postgres identifier quoting."""
    return '"' + str(name).replace('"', '""') + '"'


def qualified(schema: str, table: str) -> str:
    return f"{qi(schema)}.{qi(table)}"


def column_signature(columns: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
    """[(name, pg_type)] — what load_serving compares to decide whether a table must be re-created."""
    return [(n, pg_type(t)) for n, t in columns]


def create_table_sql(schema: str, table: str, columns: Sequence[tuple[str, str]], pk: Sequence[str] = ()) -> str:
    names = [c for c, _ in columns]
    missing = [k for k in pk if k not in names]
    if missing:
        raise ValueError(f"{table}: primary key columns {missing} not in the gold schema")
    defs = []
    for name, st in columns:
        d = f"{qi(name)} {pg_type(st)}"
        if name in pk:
            d += " NOT NULL"
        defs.append(d)
    if pk:
        defs.append(f"CONSTRAINT {qi(_ident(f'{table}_pkey'))} PRIMARY KEY ({', '.join(qi(k) for k in pk)})")
    return f"CREATE TABLE {qualified(schema, table)} (\n  " + ",\n  ".join(defs) + "\n)"


def _ident(name: str, limit: int = 63) -> str:
    if len(name) <= limit:
        return name
    h = hashlib.sha1(name.encode()).hexdigest()[:8]
    return f"{name[: limit - 9]}_{h}"


def index_name(table: str, cols: Sequence[str]) -> str:
    return _ident(f"{table}_{'_'.join(cols)}_idx")


def index_sql(schema: str, table: str, cols: Sequence[str]) -> str:
    return (f"CREATE INDEX IF NOT EXISTS {qi(index_name(table, cols))} ON {qualified(schema, table)} "
            f"({', '.join(qi(c) for c in cols)})")


def usable_indexes(indexes: Iterable[Sequence[str]], columns: Sequence[str], pk: Sequence[str] = ()) -> list[list[str]]:
    """Registry indexes whose columns all exist (and that are not just the PK)."""
    have = set(columns)
    out = []
    for idx in indexes:
        idx = list(idx)
        if idx and all(c in have for c in idx) and idx != list(pk) and idx not in out:
            out.append(idx)
    return out


_CANON = {
    "timestamptz": "timestamp with time zone", "timestamp with time zone": "timestamp with time zone",
    "timestamp": "timestamp without time zone", "timestamp without time zone": "timestamp without time zone",
    "int": "integer", "int4": "integer", "integer": "integer", "int8": "bigint", "bigint": "bigint",
    "int2": "smallint", "smallint": "smallint", "float4": "real", "real": "real",
    "float8": "double precision", "double precision": "double precision", "bool": "boolean", "boolean": "boolean",
    "text": "text", "bytea": "bytea", "date": "date", "interval": "interval", "numeric": "numeric",
    "character varying": "text", "varchar": "text",
}


def canonical_pg_type(t: str) -> str:
    """Normalise a pg_type() result or a Postgres format_type() string so the two compare equal."""
    s = re.sub(r"\s+", " ", t.strip().lower())
    m = re.fullmatch(r"numeric\((\d+),\s*(\d+)\)", s)
    if m:
        return f"numeric({int(m.group(1))},{int(m.group(2))})"
    return _CANON.get(s, s)
