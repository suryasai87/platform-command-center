"""A small filter / order / page DSL compiled three ways so ONE view definition answers identically on every tier of
``core.reader``:

* Postgres (Lakebase ``pcc_serving``; unqualified table names resolve through the read-only ``search_path``),
* Databricks SQL (gold ``{uc}.`table```; ``read_sql`` substitutes ``{uc}``),
* Python over the synthetic fixture (``reader.fixture_rows``).

Both SQL dialects bind the SAME parameter names (``p0``, ``p1`` …) with the SAME values, because ``read_sql`` passes one
``params`` dict to both tiers: list membership is bound as ONE string joined by the ASCII unit separator (``\\x1f``)
and split server-side (``string_to_array(…, chr(31))`` / ``split(…, char(31))``), so no tier ever receives a list.
Values are always parameters; identifiers are validated against ``core.catalog`` (or the caller's whitelist) before
they are quoted. No literal ``%`` ever appears in the Postgres text (psycopg rule).

Text ordering uses ``COLLATE "C"`` on Postgres (byte order — the same as Databricks SQL and Python), NULLS LAST in
both directions, so paging is stable and identical across tiers.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from backend.core import catalog, reader
from backend.core.jsonutil import coerce, parse_date, parse_ts

SEP = "\x1f"
_IDENT = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
TIER_RANK = {"admin": 0, "owner": 1, "manage": 2, "elevated": 3, "standard": 4}


def _check(name: str) -> str:
    if not _IDENT.match(name or ""):
        raise ValueError(f"invalid identifier {name!r}")
    return name


def like_pattern(q: str) -> str:
    """``%q%`` with ``\\``, ``%`` and ``_`` escaped (default ESCAPE ``\\`` on both SQL dialects)."""
    esc = str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{esc}%"


def prefix_pattern(q: str) -> str:
    esc = str(q).lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"{esc}%"


class Dialect:
    """SQL text builder for ``pg`` or ``wh``; ``bind`` appends to ``params`` (same names on both dialects)."""

    def __init__(self, name: str) -> None:
        if name not in ("pg", "wh"):
            raise ValueError(name)
        self.name = name
        self.params: dict[str, Any] = {}

    @property
    def pg(self) -> bool:
        return self.name == "pg"

    def ident(self, col: str) -> str:
        _check(col)
        return f'"{col}"' if self.pg else f"`{col}`"

    def table(self, name: str) -> str:
        _check(name)
        return f'"{name}"' if self.pg else f"{{uc}}.`{name}`"

    def bind(self, value: Any) -> str:
        name = f"p{len(self.params)}"
        self.params[name] = value
        return f"%({name})s" if self.pg else f":{name}"

    def any_of(self, expr: str, values: Iterable[Any]) -> str:
        vals = [str(v) for v in values]
        if not vals:
            return "FALSE"
        ph = self.bind(SEP.join(vals))
        if self.pg:
            return f"{expr} = ANY(string_to_array({ph}, chr(31)))"
        return f"array_contains(split({ph}, char(31)), {expr})"

    def text(self, expr: str) -> str:
        return f"CAST({expr} AS text)" if self.pg else f"CAST({expr} AS STRING)"

    def sort_text(self, expr: str) -> str:
        return f'{expr} COLLATE "C"' if self.pg else expr

    def lower(self, expr: str) -> str:
        return f"lower({expr})"


# ---------------------------------------------------------------------------------------------- typed values

def typed(value: Any, spark_type: str) -> Any:
    """A Python value both SQL dialects bind with the right type (timestamps are aware UTC)."""
    if value is None:
        return None
    t = (spark_type or "STRING").upper()
    if t == "BOOLEAN":
        return bool(coerce(value, "BOOLEAN"))
    if t in ("INT", "BIGINT"):
        v = coerce(value, t)
        if v is None:
            raise ValueError(f"not an integer: {value!r}")
        return int(v)
    if t == "DOUBLE":
        v = coerce(value, t)
        if v is None:
            raise ValueError(f"not a number: {value!r}")
        return float(v)
    if t.startswith("TIMESTAMP"):
        ts = parse_ts(value)
        if ts is None:
            raise ValueError(f"not a timestamp: {value!r}")
        return ts.replace(tzinfo=dt.timezone.utc)
    if t == "DATE":
        d = parse_date(value)
        if d is None:
            raise ValueError(f"not a date: {value!r}")
        return d
    return str(value)


def row_value(value: Any, spark_type: str) -> Any:
    """The value as the fixture rows carry it (``coerce`` normal form) — for the Python matcher."""
    if isinstance(value, dt.datetime) and (spark_type or "").upper().startswith("TIMESTAMP"):
        return coerce(value.astimezone(dt.timezone.utc).replace(tzinfo=None), spark_type)
    return coerce(value, spark_type)


# ---------------------------------------------------------------------------------------------- conditions

class Cond:
    def sql(self, d: Dialect, types: dict[str, str]) -> str:  # pragma: no cover — interface
        raise NotImplementedError

    def match(self, row: dict, types: dict[str, str]) -> bool:  # pragma: no cover — interface
        raise NotImplementedError

    def columns(self) -> list[str]:
        return []


@dataclass
class Eq(Cond):
    col: str
    value: Any

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        if self.value is None:
            return f"{d.ident(self.col)} IS NULL"
        return f"{d.ident(self.col)} = {d.bind(typed(self.value, types.get(self.col, 'STRING')))}"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        got = row.get(self.col)
        if self.value is None:
            return got is None
        return got is not None and got == row_value(typed(self.value, types.get(self.col, "STRING")),
                                                    types.get(self.col, "STRING"))

    def columns(self) -> list[str]:
        return [self.col]


@dataclass
class In(Cond):
    """String membership (case-sensitive), e.g. ``principal_key IN holders``."""
    col: str
    values: Sequence[Any]

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        return d.any_of(d.ident(self.col), self.values)

    def match(self, row: dict, types: dict[str, str]) -> bool:
        got = row.get(self.col)
        return got is not None and str(got) in {str(v) for v in self.values}

    def columns(self) -> list[str]:
        return [self.col]


@dataclass
class InLower(Cond):
    """Case-insensitive membership: ``lower(col) IN lower(values)``."""
    col: str
    values: Sequence[Any]

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        return d.any_of(d.lower(d.ident(self.col)), [str(v).lower() for v in self.values])

    def match(self, row: dict, types: dict[str, str]) -> bool:
        got = row.get(self.col)
        return got is not None and str(got).lower() in {str(v).lower() for v in self.values}

    def columns(self) -> list[str]:
        return [self.col]


@dataclass
class Null(Cond):
    col: str
    is_null: bool = True

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        return f"{d.ident(self.col)} IS {'' if self.is_null else 'NOT '}NULL"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        return (row.get(self.col) is None) == self.is_null

    def columns(self) -> list[str]:
        return [self.col]


_OPS = {">=": lambda a, b: a >= b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b, "<": lambda a, b: a < b}


@dataclass
class Cmp(Cond):
    col: str
    op: str
    value: Any

    def __post_init__(self) -> None:
        if self.op not in _OPS:
            raise ValueError(f"bad operator {self.op!r}")

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        return f"{d.ident(self.col)} {self.op} {d.bind(typed(self.value, types.get(self.col, 'STRING')))}"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        got = row.get(self.col)
        if got is None:
            return False
        t = types.get(self.col, "STRING")
        return _OPS[self.op](got, row_value(typed(self.value, t), t))

    def columns(self) -> list[str]:
        return [self.col]


@dataclass
class Search(Cond):
    """Case-insensitive substring over several text columns (``ILIKE '%q%'``)."""
    cols: Sequence[str]
    q: str

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        ph = d.bind(like_pattern(self.q))
        return "(" + " OR ".join(f"{d.ident(c)} ILIKE {ph}" for c in self.cols) + ")"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        needle = str(self.q).lower()
        return any(needle in str(row.get(c) or "").lower() for c in self.cols if row.get(c) is not None)

    def columns(self) -> list[str]:
        return list(self.cols)


@dataclass
class And(Cond):
    parts: list[Cond] = field(default_factory=list)

    def __init__(self, *parts: Cond | None) -> None:
        self.parts = [p for p in parts if p is not None]

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        if not self.parts:
            return "TRUE"
        return "(" + " AND ".join(p.sql(d, types) for p in self.parts) + ")"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        return all(p.match(row, types) for p in self.parts)

    def columns(self) -> list[str]:
        return [c for p in self.parts for c in p.columns()]


@dataclass
class Or(Cond):
    parts: list[Cond] = field(default_factory=list)

    def __init__(self, *parts: Cond | None) -> None:
        self.parts = [p for p in parts if p is not None]

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        if not self.parts:
            return "FALSE"
        return "(" + " OR ".join(p.sql(d, types) for p in self.parts) + ")"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        return any(p.match(row, types) for p in self.parts)

    def columns(self) -> list[str]:
        return [c for p in self.parts for c in p.columns()]


@dataclass
class Not(Cond):
    part: Cond

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        return f"(NOT coalesce({self.part.sql(d, types)}, FALSE))"

    def match(self, row: dict, types: dict[str, str]) -> bool:
        return not self.part.match(row, types)

    def columns(self) -> list[str]:
        return self.part.columns()


# ---------------------------------------------------------------------------------------------- ordering

@dataclass
class Order:
    col: str
    desc: bool = False
    rank: dict[str, int] | None = None      # map a text value onto a rank (severity, tier …); unknown → 99

    def sql(self, d: Dialect, types: dict[str, str]) -> str:
        ident = d.ident(self.col)
        if self.rank:
            whens = " ".join(f"WHEN {_lit(k)} THEN {int(v)}" for k, v in self.rank.items())
            expr = f"CASE {ident} {whens} ELSE 99 END"
        elif types.get(self.col, "STRING") == "STRING":
            expr = d.sort_text(ident)
        else:
            expr = ident
        return f"{expr} {'DESC' if self.desc else 'ASC'} NULLS LAST"

    def key(self, row: dict) -> Any:
        v = row.get(self.col)
        if self.rank is not None:
            return self.rank.get(v, 99) if v is not None else None
        return v


def _lit(text: str) -> str:
    return "'" + str(text).replace("'", "''") + "'"


def sort_rows(rows: list[dict], order: Sequence[Order]) -> list[dict]:
    """Stable multi-key sort, NULLS LAST in both directions (identical to the SQL tiers)."""
    out = list(rows)
    for o in reversed(list(order)):
        present = [r for r in out if o.key(r) is not None]
        nulls = [r for r in out if o.key(r) is None]
        present.sort(key=o.key, reverse=o.desc)
        out = present + nulls
    return out


def parse_sort(sort: str | None, allowed: dict[str, list[Order]], default: str) -> list[Order]:
    """``sort=col`` / ``-col`` → the allowed Order list (direction of the first key flipped for ``-``)."""
    s = (sort or default).strip()
    desc = s.startswith("-")
    name = s.lstrip("-+")
    if name not in allowed:
        name, desc = default.lstrip("-+"), default.startswith("-")
    orders = [Order(o.col, o.desc, o.rank) for o in allowed[name]]
    if orders and desc:
        orders[0] = Order(orders[0].col, not orders[0].desc, orders[0].rank)
    return orders


# ---------------------------------------------------------------------------------------------- statements

def _types(table: str) -> dict[str, str]:
    return dict(catalog.spec(table).columns)


def _validate(table: str, cols: Iterable[str]) -> None:
    spec = catalog.spec(table)
    bad = [c for c in cols if not spec.has(c)]
    if bad:
        raise ValueError(f"unknown column(s) {bad} for {table}")


def select_sql(d: Dialect, table: str, columns: Sequence[str], cond: Cond | None, order: Sequence[Order],
               limit: int | None, offset: int = 0) -> str:
    types = _types(table)
    sql = f"SELECT {', '.join(d.ident(c) for c in columns)} FROM {d.table(table)} WHERE {cond.sql(d, types) if cond else 'TRUE'}"
    if order:
        sql += " ORDER BY " + ", ".join(o.sql(d, types) for o in order)
    if limit is not None:
        sql += f" LIMIT {int(limit)}"
    if offset:
        sql += f" OFFSET {int(offset)}"
    return sql


def facet_sql(d: Dialect, table: str, cond: Cond | None, facets: Sequence[str]) -> str:
    types = _types(table)
    where = cond.sql(d, types) if cond else "TRUE"
    if not facets:
        return f"SELECT count(*) AS n FROM {d.table(table)} WHERE {where}"
    sel = [f"{d.text(d.ident(f))} AS v{i}" for i, f in enumerate(facets)]
    sel += [f"GROUPING({d.ident(f)}) AS g{i}" for i, f in enumerate(facets)]
    sets = ", ".join(["()"] + [f"({d.ident(f)})" for f in facets])
    return (f"SELECT {', '.join(sel)}, count(*) AS n FROM {d.table(table)} WHERE {where} "
            f"GROUP BY GROUPING SETS ({sets})")


def _key(name: str, *texts: str) -> str:
    return f"sec.{name}.{hashlib.sha1('|'.join(texts).encode()).hexdigest()[:12]}"


def _both(build: Callable[[Dialect], str]) -> tuple[str, str, dict[str, Any]]:
    pg, wh = Dialect("pg"), Dialect("wh")
    pg_sql, wh_sql = build(pg), build(wh)
    if pg.params != wh.params:          # by construction; a mismatch would bind the wrong values on one tier
        raise AssertionError("dialect parameter drift")
    return pg_sql, wh_sql, pg.params


def fixture_select(table: str, cond: Cond | None, order: Sequence[Order], columns: Sequence[str],
                   limit: int | None = None, offset: int = 0) -> list[dict]:
    types = _types(table)
    rows = [r for r in reader.fixture_rows(table) if cond is None or cond.match(r, types)]
    rows = sort_rows(rows, order)
    end = None if limit is None else offset + limit
    return [{c: r.get(c) for c in columns} for r in rows[offset:end]]


def fixture_facets(table: str, cond: Cond | None, facets: Sequence[str]) -> tuple[int, dict[str, dict[str, int]]]:
    types = _types(table)
    rows = [r for r in reader.fixture_rows(table) if cond is None or cond.match(r, types)]
    out: dict[str, dict[str, int]] = {f: {} for f in facets}
    for r in rows:
        for f in facets:
            v = _facet_text(r.get(f))
            out[f][v] = out[f].get(v, 0) + 1
    return len(rows), out


def _facet_text(v: Any) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def select(name: str, table: str, *, cond: Cond | None = None, order: Sequence[Order] = (), limit: int | None = 100,
           offset: int = 0, columns: Sequence[str] | None = None) -> reader.ReadResult:
    """Rows of one contract table through the tiers (paged in SQL)."""
    cols = list(columns or catalog.spec(table).columns)
    _validate(table, cols + (cond.columns() if cond else []) + [o.col for o in order])
    pg_sql, wh_sql, params = _both(lambda d: select_sql(d, table, cols, cond, order, limit, offset))
    types = {c: t for c, t in _types(table).items() if c in cols}
    res = reader.read_sql(_key(name, pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql, params=params,
                          fixture=lambda: fixture_select(table, cond, order, cols, limit, offset), types=types)
    res.table = table
    return res


def counts(name: str, table: str, *, cond: Cond | None = None, facets: Sequence[str] = ()) -> tuple[int, dict[str, dict[str, int]], reader.ReadResult]:
    """(total, {facet: {value: n}}, ReadResult) in one statement (GROUPING SETS — one scan)."""
    _validate(table, list(facets) + (cond.columns() if cond else []))
    pg_sql, wh_sql, params = _both(lambda d: facet_sql(d, table, cond, facets))

    def fixture() -> list[dict]:
        total, fac = fixture_facets(table, cond, facets)
        rows = [{"_total": total}]
        for f, vals in fac.items():
            rows += [{"_facet": f, "_value": v, "n": n} for v, n in vals.items()]
        return rows

    res = reader.read_sql(_key(name + ".facets", pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql, params=params,
                          fixture=fixture)
    res.table = table
    total, fac = decode_facets(res.rows, facets)
    return total, fac, res


def decode_facets(rows: list[dict], facets: Sequence[str]) -> tuple[int, dict[str, dict[str, int]]]:
    """Rows of ``facet_sql`` (or the fixture's pre-decoded rows) → (total, facets)."""
    out: dict[str, dict[str, int]] = {f: {} for f in facets}
    total = 0
    for r in rows:
        if "_total" in r:
            total = int(r["_total"] or 0)
            continue
        if "_facet" in r:
            out[r["_facet"]][str(r["_value"])] = int(r["n"] or 0)
            continue
        if not facets:
            total = int(r.get("n") or 0)
            continue
        flags = [int(r.get(f"g{i}") or 0) for i in range(len(facets))]
        n = int(r.get("n") or 0)
        if all(flags):
            total = n
            continue
        for i, f in enumerate(facets):
            if flags[i] == 0:
                v = r.get(f"v{i}")
                out[f]["null" if v is None else str(v).lower() if str(v) in ("True", "False") else str(v)] = n
    return total, out


def page(name: str, table: str, *, cond: Cond | None, order: Sequence[Order], limit: int, offset: int,
         facets: Sequence[str] = (), columns: Sequence[str] | None = None) -> tuple[list[dict], int, dict, reader.ReadResult]:
    """One page + total + facets (two statements, run concurrently)."""
    out = reader.parallel({
        "rows": lambda: select(name, table, cond=cond, order=order, limit=limit, offset=offset, columns=columns),
        "counts": lambda: counts(name, table, cond=cond, facets=facets),
    })
    rows_res: reader.ReadResult = out["rows"]
    total, fac, count_res = out["counts"]
    res = reader.combine(rows_res, count_res)
    res.table = table
    return rows_res.rows, total, fac, res


def clamp_limit(limit: Any, default: int = 100, maximum: int = 1000) -> int:
    try:
        n = int(limit) if limit is not None else default
    except (TypeError, ValueError):
        n = default
    return max(1, min(n, maximum))


def clamp_offset(offset: Any) -> int:
    try:
        return max(0, int(offset or 0))
    except (TypeError, ValueError):
        return 0
