"""Helpers shared by the cost / genie tests (offline): load fixture rows into a local Postgres serving schema, seed
app-store rows, and small assertions."""
from __future__ import annotations

from typing import Any, Iterable

import psycopg
from psycopg import sql

PG_TYPES = {"STRING": "text", "DOUBLE": "double precision", "DATE": "date", "TIMESTAMP": "timestamptz",
            "BOOLEAN": "boolean", "INT": "integer", "BIGINT": "bigint"}
FIN_USER = "fin.user@example.com"
VIEWER = "viewer.user@example.com"


def load_serving(handle: Any, table: str, rows: Iterable[dict] | None = None) -> int:
    """Create ``<serving>.<table>`` in the local cluster from the catalog and insert ``rows`` (default: fixture)."""
    from backend.core import catalog, reader

    spec = catalog.spec(table)
    rows = list(reader.fixture_rows(table) if rows is None else rows)
    cols = list(spec.columns)
    with psycopg.connect(handle.conninfo, autocommit=True) as c:
        c.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(handle.serving_schema)))
        c.execute(sql.SQL("DROP TABLE IF EXISTS {}.{}").format(sql.Identifier(handle.serving_schema), sql.Identifier(table)))
        c.execute(sql.SQL("CREATE TABLE {}.{} ({})").format(
            sql.Identifier(handle.serving_schema), sql.Identifier(table),
            sql.SQL(", ").join(sql.SQL("{} " + PG_TYPES[spec.columns[col]]).format(sql.Identifier(col)) for col in cols)))
        if rows:
            stmt = sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                sql.Identifier(handle.serving_schema), sql.Identifier(table),
                sql.SQL(", ").join(sql.Identifier(col) for col in cols), sql.SQL(", ").join(sql.Placeholder() * len(cols)))
            with c.cursor() as cur:
                cur.executemany(stmt, [tuple(r.get(col) for col in cols) for r in rows])
    return len(rows)


def grant_finops(handle: Any, email: str = FIN_USER) -> None:
    from backend.core import roles

    handle.query(sql.SQL("INSERT INTO {}.app_role_grant (email, role, granted_by, reason) VALUES (%s, 'finops_admin', "
                         "'test', 'test grant')").format(sql.Identifier(handle.app_schema)), (email,))
    roles.invalidate()


def audit_rows(handle: Any, action: str | None = None) -> list[tuple]:
    q = sql.SQL("SELECT action, subject_type, subject_id, actor, detail FROM {}.audit_log").format(
        sql.Identifier(handle.app_schema))
    rows = handle.query(q + sql.SQL(" ORDER BY seq"))
    return [r for r in rows if action is None or r[0] == action]


def approx(a: float | None, b: float | None, tol: float = 0.011) -> bool:
    if a is None or b is None:
        return a is b
    return abs(float(a) - float(b)) <= tol
