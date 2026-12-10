"""THE read choke point: Lakebase ``pcc_serving`` → warehouse gold ``${catalog}.${schema}`` → synthetic fixture.

Reads never raise for data problems — the worst case is the synthetic tier (possibly empty) with
``degraded_reason`` saying why. Every GET endpoint returns ``envelope(result, data)``::

    {"source": "lakebase" | "warehouse" | "synthetic", "as_of": "...Z" | null, "degraded_reason": str | null, "data": …}

Tiers per table (``core.catalog``):

* ``serve: yes`` tables : ``"pcc_serving"."<table>"`` → ``catalog.schema.table`` → ``backend.data.fixtures``
* ``hist_*`` tables     : ``catalog.schema.table`` → fixture (the warehouse is their home tier: not "degraded")

Failure handling:

* a transient failure (connection, timeout, warehouse error) counts towards that tier's circuit breaker —
  2 failures open it for 30 s, so a dead store costs at most two slow requests per half minute;
* a non-transient one (table missing ``42P01``, permission ``42501``, missing column, warehouse
  ``TABLE_OR_VIEW_NOT_FOUND`` / ``PERMISSION_DENIED``) falls through for that call only — a provisioning gap,
  not an outage, so it must not take the other tables down with it.

``as_of`` is the data's freshness: the newest ``collected_at`` of the rows when they carry one (the collector's
snapshot time), else the read time; the synthetic tier reports the fixture's anchor. Results are TTL-cached
(``PCC_CACHE_TTL_S``, default 30 s). ``PCC_FORCE_TIER`` / ``force_tier()`` / ``tier_override()`` pin the tier.

Every tier is projected onto the contract columns and coerced to the same primitive types (dates ``YYYY-MM-DD``,
timestamps ``YYYY-MM-DDTHH:MM:SSZ``, JSON columns stay JSON *text*), so callers never care where a row came from.
"""
from __future__ import annotations

import contextvars
import datetime as dt
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator, Literal, Sequence

from backend.core import catalog
from backend.core.breakers import BREAKERS
from backend.core.config import TIER_NAMES, get_settings
from backend.core.errors import NOT_PROVISIONED_SQLSTATES, AppError, sqlstate_of
from backend.core.jsonutil import clean, coerce, iso_ts

log = logging.getLogger("pcc.reader")

Source = Literal["lakebase", "warehouse", "synthetic"]
RANK: dict[str, int] = {"lakebase": 0, "warehouse": 1, "synthetic": 2}


@dataclass
class ReadResult:
    rows: list[dict]
    source: Source
    as_of: str | None
    degraded_reason: str | None
    table: str | None = None
    home: Source = "lakebase"           # best tier this read could have come from

    @property
    def degraded(self) -> bool:
        return RANK[self.source] > RANK[self.home]


class _Skip(Exception):
    """A tier cannot answer this read (non-transient, or not applicable) — fall through, no breaker."""


# --------------------------------------------------------------------------------------------- tier pinning

_forced: str | None = None
_override: contextvars.ContextVar[str | None] = contextvars.ContextVar("pcc_tier_override", default=None)


def force_tier(tier: str | None) -> None:
    """Pin the tier process-wide (tests). ``None`` restores the configured behaviour."""
    global _forced
    if tier is not None and tier not in TIER_NAMES:
        raise ValueError(f"unknown tier {tier!r}")
    _forced = tier
    invalidate()


@contextmanager
def tier_override(tier: str | None) -> Iterator[None]:
    """Pin the tier for the current context only (used to recompute a failed live view from the fixture)."""
    token = _override.set(tier)
    try:
        yield
    finally:
        _override.reset(token)


def pinned_tier() -> str | None:
    return _override.get() or _forced or get_settings().force_tier


def _plan(lakebase_possible: bool, warehouse_possible: bool) -> tuple[list[str], list[str]]:
    """→ (tiers to try in order, reasons for tiers skipped up front)."""
    pin = pinned_tier()
    s = get_settings()
    notes: list[str] = []
    if pin == "synthetic":
        return ["synthetic"], ["tier pinned to synthetic (PCC_FORCE_TIER)"]
    order: list[str] = []
    if lakebase_possible:
        if pin == "warehouse":
            notes.append("lakebase: tier pinned to warehouse")
        else:
            order.append("lakebase")
    if warehouse_possible:
        if pin == "lakebase":
            notes.append("warehouse: tier pinned to lakebase")
        elif not s.warehouse_id:
            notes.append("warehouse: PCC_WAREHOUSE_ID not configured")
        elif not s.catalog:
            notes.append("warehouse: PCC_CATALOG not configured")
        else:
            order.append("warehouse")
    order.append("synthetic")
    return order, notes


# --------------------------------------------------------------------------------------------- cache

_cache: dict[tuple, tuple[float, ReadResult]] = {}
_cache_lock = threading.Lock()


def invalidate(prefix: str | None = None) -> None:
    """Drop cached results (all, or those whose table / read key starts with ``prefix``)."""
    with _cache_lock:
        for key in [k for k in _cache if prefix is None or str(k[1]).startswith(prefix)]:
            _cache.pop(key, None)


def _cached(key: tuple, build: Callable[[], ReadResult]) -> ReadResult:
    ttl = get_settings().cache_ttl_s
    now = time.time()
    with _cache_lock:
        hit = _cache.get(key)
    if hit and now - hit[0] < ttl:
        return _copy(hit[1])
    result = build()
    if ttl > 0:
        with _cache_lock:
            _cache[key] = (now, result)
            if len(_cache) > 2000:   # bounded: drop the oldest quarter
                for k in sorted(_cache, key=lambda k: _cache[k][0])[:500]:
                    _cache.pop(k, None)
    return _copy(result)


def _copy(r: ReadResult) -> ReadResult:
    return ReadResult([dict(x) for x in r.rows], r.source, r.as_of, r.degraded_reason, r.table, r.home)


# --------------------------------------------------------------------------------------------- query model

_ORDER_RE = re.compile(r"^\s*([a-z_][a-z0-9_]*)\s*(asc|desc)?\s*$", re.IGNORECASE)
_IDENT_RE = re.compile(r"^[a-z_][a-z0-9_]*$")


def _parse_order(spec: catalog.TableSpec, order_by: str | Sequence[str] | None) -> list[tuple[str, bool]]:
    if not order_by:
        return []
    parts = order_by.split(",") if isinstance(order_by, str) else list(order_by)
    out = []
    for part in parts:
        m = _ORDER_RE.match(part)
        if not m or not spec.has(m.group(1).lower()):
            raise ValueError(f"invalid order_by {order_by!r} for {spec.name}")
        out.append((m.group(1).lower(), (m.group(2) or "asc").lower() == "desc"))
    return out


def _check_columns(spec: catalog.TableSpec, cols: Sequence[str]) -> None:
    bad = [c for c in cols if not spec.has(c)]
    if bad:
        raise ValueError(f"unknown column(s) {bad} for {spec.name}")


def _date_value(v: Any) -> str:
    if isinstance(v, dt.datetime):
        return iso_ts(v)
    if isinstance(v, dt.date):
        return v.isoformat()
    return str(v)


@dataclass
class _Query:
    spec: catalog.TableSpec
    columns: list[str]
    where: dict[str, Any] = field(default_factory=dict)
    since: tuple[str, Any] | None = None
    until: tuple[str, Any] | None = None
    order: list[tuple[str, bool]] = field(default_factory=list)
    limit: int | None = None

    def types(self) -> dict[str, str]:
        return {c: self.spec.columns[c] for c in self.columns}

    def key(self) -> tuple:
        w = tuple(sorted((k, tuple(v) if isinstance(v, (list, tuple, set)) else v) for k, v in self.where.items()))
        return (tuple(self.columns), w, self.since and (self.since[0], _date_value(self.since[1])),
                self.until and (self.until[0], _date_value(self.until[1])), tuple(self.order), self.limit)

    # ---- Postgres (psycopg composable)
    def pg_where(self, params: dict[str, Any]):
        from psycopg import sql

        parts = []
        for i, (col, val) in enumerate(self.where.items()):
            ident = sql.Identifier(col)
            if val is None:
                parts.append(sql.SQL("{} IS NULL").format(ident))
            elif isinstance(val, (list, tuple, set)):
                params[f"w{i}"] = [self._param(col, v) for v in val]
                parts.append(sql.SQL("{} = ANY({})").format(ident, sql.Placeholder(f"w{i}")))
            else:
                params[f"w{i}"] = self._param(col, val)
                parts.append(sql.SQL("{} = {}").format(ident, sql.Placeholder(f"w{i}")))
        for name, bound, op in (("since", self.since, ">="), ("until", self.until, "<=")):
            if bound:
                params[name] = self._bound(bound[0], bound[1], upper=op == "<=")
                parts.append(sql.SQL("{} " + op + " {}").format(sql.Identifier(bound[0]), sql.Placeholder(name)))
        return sql.SQL(" AND ").join(parts) if parts else None

    # ---- Databricks SQL (named parameters)
    def uc_where(self, params: dict[str, Any]) -> str:
        parts: list[str] = []
        for i, (col, val) in enumerate(self.where.items()):
            if val is None:
                parts.append(f"`{col}` IS NULL")
            elif isinstance(val, (list, tuple, set)):
                vals = list(val)
                if not vals:
                    parts.append("FALSE")
                    continue
                names = []
                for j, v in enumerate(vals):
                    params[f"w{i}_{j}"] = self._param(col, v)
                    names.append(f":w{i}_{j}")
                parts.append(f"`{col}` IN ({', '.join(names)})")
            else:
                params[f"w{i}"] = self._param(col, val)
                parts.append(f"`{col}` = :w{i}")
        for name, bound, op in (("since", self.since, ">="), ("until", self.until, "<=")):
            if bound:
                params[name] = self._bound(bound[0], bound[1], upper=op == "<=")
                parts.append(f"`{bound[0]}` {op} :{name}")
        return " AND ".join(parts)

    def _param(self, col: str, value: Any) -> Any:
        t = self.spec.columns[col]
        if t == "BOOLEAN":
            return bool(coerce(value, "BOOLEAN"))
        if t in ("INT", "BIGINT", "DOUBLE"):
            v = coerce(value, t)
            return v if v is not None else str(value)
        if t == "DATE" or t.startswith("TIMESTAMP"):
            return self._bound(col, value, upper=False)
        return str(value)

    def _bound(self, col: str, value: Any, upper: bool) -> Any:
        t = self.spec.columns[col]
        if t == "DATE":
            if isinstance(value, dt.date) and not isinstance(value, dt.datetime):
                return value
            return dt.date.fromisoformat(_date_value(value)[:10])
        if t.startswith("TIMESTAMP"):
            if isinstance(value, dt.datetime):
                return value
            text = _date_value(value)
            if len(text) > 10:
                from backend.core.jsonutil import parse_ts

                ts = parse_ts(text)
                if ts is not None:
                    return ts
            d = dt.date.fromisoformat(text[:10])
            return dt.datetime(d.year, d.month, d.day, 23, 59, 59) if upper else dt.datetime(d.year, d.month, d.day)
        return value

    # ---- fixture (python)
    def matches(self, row: dict) -> bool:
        for col, val in self.where.items():
            got = row.get(col)
            t = self.spec.columns[col]
            if val is None:
                if got is not None:
                    return False
            elif isinstance(val, (list, tuple, set)):
                if got not in {coerce(v, t) for v in val}:
                    return False
            elif got != coerce(val, t):
                return False
        for bound, upper in ((self.since, False), (self.until, True)):
            if bound:
                got = row.get(bound[0])
                if got is None:
                    return False
                t = self.spec.columns[bound[0]]
                b = _date_value(bound[1])
                if t == "DATE":
                    b = b[:10]
                elif t.startswith("TIMESTAMP") and len(b) == 10:
                    b = b + ("T23:59:59Z" if upper else "T00:00:00Z")
                got_s = str(got)
                if (got_s > b) if upper else (got_s < b):
                    return False
        return True


def _sort(rows: list[dict], order: list[tuple[str, bool]]) -> list[dict]:
    """Stable multi-key sort with NULLS LAST in both directions (the SQL tiers use the same rule)."""
    for col, desc in reversed(order):
        present = [r for r in rows if r.get(col) is not None]
        nulls = [r for r in rows if r.get(col) is None]
        present.sort(key=lambda r: r[col], reverse=desc)
        rows = present + nulls
    return rows


def _project(rows: list[dict], types: dict[str, str]) -> list[dict]:
    return [{c: coerce(r.get(c), t) for c, t in types.items()} for r in rows]


def _as_of(rows: list[dict]) -> str:
    stamps = [str(r["collected_at"]) for r in rows if r.get("collected_at")]
    return max(stamps) if stamps else iso_ts(dt.datetime.now(dt.timezone.utc))


# --------------------------------------------------------------------------------------------- tier executors

def _lakebase_rows(q: _Query) -> list[dict]:
    from psycopg import sql

    from backend.core import lakebase

    s = get_settings()
    params: dict[str, Any] = {}
    stmt = sql.SQL("SELECT {} FROM {}.{}").format(
        sql.SQL(", ").join(sql.Identifier(c) for c in q.columns), sql.Identifier(s.serving_schema),
        sql.Identifier(q.spec.name))
    where = q.pg_where(params)
    if where is not None:
        stmt = stmt + sql.SQL(" WHERE ") + where
    if q.order:
        stmt = stmt + sql.SQL(" ORDER BY ") + sql.SQL(", ").join(
            sql.SQL("{} " + ("DESC" if d else "ASC") + " NULLS LAST").format(sql.Identifier(c)) for c, d in q.order)
    if q.limit:
        stmt = stmt + sql.SQL(f" LIMIT {int(q.limit)}")
    return lakebase.serving_query(stmt, params or None)


def _warehouse_rows(q: _Query) -> list[dict]:
    from backend.core import warehouse

    s = get_settings()
    params: dict[str, Any] = {}
    stmt = f"SELECT {', '.join(f'`{c}`' for c in q.columns)} FROM {s.uc_table(q.spec.name)}"
    where = q.uc_where(params)
    if where:
        stmt += f" WHERE {where}"
    if q.order:
        stmt += " ORDER BY " + ", ".join(f"`{c}` {'DESC' if d else 'ASC'} NULLS LAST" for c, d in q.order)
    if q.limit:
        stmt += f" LIMIT {int(q.limit)}"
    return warehouse.query(stmt, params or None)


_fix_norm: dict[str, tuple[int, list[dict]]] = {}
_fix_lock = threading.Lock()


def fixture_rows(table: str) -> list[dict]:
    """All synthetic-tier rows of a table, projected + coerced to the contract (cached)."""
    from backend.data import fixtures

    raw = fixtures.rows(table)
    with _fix_lock:
        hit = _fix_norm.get(table)
        if hit and hit[0] == id(raw):
            return hit[1]
    try:
        rows = _project(raw, catalog.spec(table).columns)
    except ValueError:
        rows = [clean(r) for r in raw]
    with _fix_lock:
        _fix_norm[table] = (id(raw), rows)
    return rows


def _fixture_select(q: _Query) -> list[dict]:
    rows = [r for r in fixture_rows(q.spec.name) if q.matches(r)]
    rows = _sort(rows, q.order) if q.order else rows
    rows = rows[: q.limit] if q.limit else rows
    return [{c: r.get(c) for c in q.columns} for r in rows]


def _fixture_as_of() -> str | None:
    try:
        from backend.data import fixtures

        return fixtures.as_of()
    except Exception:  # noqa: BLE001
        return None


def _is_missing(exc: BaseException) -> bool:
    if sqlstate_of(exc) in NOT_PROVISIONED_SQLSTATES:
        return True
    if isinstance(exc, AppError) and exc.code in ("not_configured", "not_provisioned"):
        return True
    return getattr(exc, "kind", None) in ("not_found", "permission", "not_configured")


def _describe(exc: BaseException) -> str:
    state = sqlstate_of(exc)
    kind = getattr(exc, "kind", None) or (exc.code if isinstance(exc, AppError) else None)
    tag = f" [{state}]" if state else (f" [{kind}]" if kind else "")
    text = getattr(exc, "detail", None) or str(exc)
    return f"{type(exc).__name__}{tag}: {' '.join(str(text).split())[:180]}"


def _run_tiers(name: str, plan: list[str], notes: list[str], home: Source,
               run: dict[str, Callable[[], list[dict]]], fallback_note: Callable[[list[dict]], str | None]) -> ReadResult:
    reasons = list(notes)
    for tier in plan:
        if tier == "synthetic":
            try:
                rows = run["synthetic"]()
            except Exception as exc:  # noqa: BLE001 — the last tier must still answer
                log.exception("synthetic read failed for %s", name)
                reasons.append(f"synthetic: {_describe(exc)}")
                rows = []
            note = fallback_note(rows)
            if note:
                reasons.append(note)
            return ReadResult(rows, "synthetic", _fixture_as_of(), "; ".join(reasons) or None, name, home)
        breaker = BREAKERS[tier]
        if breaker.is_open():
            reasons.append(f"{tier}: circuit open after repeated failures ({breaker.last_error or 'unavailable'})")
            continue
        try:
            rows = run[tier]()
        except Exception as exc:  # noqa: BLE001 — a failing tier means the next one answers
            why = _describe(exc)
            if _is_missing(exc) or isinstance(exc, _Skip):
                log.info("tier %s cannot serve %s: %s", tier, name, why)
            else:
                if not getattr(exc, "breaker_counted", False):
                    breaker.fail(why)
                log.warning("tier %s failed for %s: %s", tier, name, why)
            reasons.append(f"{tier}: {why}")
            continue
        breaker.ok()
        source: Source = tier  # type: ignore[assignment]
        degraded = RANK[source] > RANK[home]
        return ReadResult(rows, source, _as_of(rows), ("; ".join(reasons) or None) if degraded else None, name, home)
    return ReadResult([], "synthetic", _fixture_as_of(), "; ".join(reasons) or "no tier available", name, home)


# --------------------------------------------------------------------------------------------- public API

def read_table(table: str, *, columns: Sequence[str] | None = None, where: dict[str, Any] | None = None,
               order_by: str | Sequence[str] | None = None, limit: int | None = None,
               since: tuple[str, Any] | None = None, until: tuple[str, Any] | None = None) -> ReadResult:
    """Read one contract table through the tiers. Never raises for data problems.

    * ``columns``: subset to return (default: every contract column, in contract order)
    * ``where``: ``{column: value | [values] | None}`` → equality / IN / IS NULL
    * ``since`` / ``until``: ``(column, date | datetime | "YYYY-MM-DD[THH:MM:SSZ]")`` inclusive bounds
    * ``order_by``: ``"col [asc|desc], …"`` (NULLS LAST on every tier) · ``limit``: int

    Unknown tables / columns are programming errors (``ValueError``)."""
    spec = catalog.spec(table)
    cols = list(columns) if columns else list(spec.columns)
    where = dict(where or {})
    _check_columns(spec, cols + list(where) + [b[0] for b in (since, until) if b])
    q = _Query(spec, cols, where, since, until, _parse_order(spec, order_by), int(limit) if limit else None)
    plan, notes = _plan(spec.serve, True)
    home: Source = "lakebase" if spec.serve else "warehouse"
    key = ("table", table, q.key(), tuple(plan))
    types = q.types()

    def build() -> ReadResult:
        def no_fixture(rows: list[dict]) -> str | None:
            from backend.data import fixtures

            return None if rows or fixtures.has(table) else f"no synthetic fixture for {table}"

        return _run_tiers(table, plan, notes, home, {
            "lakebase": lambda: _project(_lakebase_rows(q), types),
            "warehouse": lambda: _project(_warehouse_rows(q), types),
            "synthetic": lambda: _fixture_select(q),
        }, no_fixture)

    return _cached(key, build)


_AGG = {"sum", "min", "max", "count", "avg"}


def aggregate(table: str, *, group_by: Sequence[str], measures: dict[str, tuple[str, str]],
              where: dict[str, Any] | None = None, since: tuple[str, Any] | None = None,
              until: tuple[str, Any] | None = None) -> ReadResult:
    """``GROUP BY`` over a contract table with identical semantics on every tier.

    ``measures``: ``{alias: (func, column)}`` with func in sum|min|max|count|avg (``count`` of ``"*"`` counts rows;
    SQL NULL semantics: aggregates ignore NULLs, a sum/avg of only NULLs is NULL)."""
    spec = catalog.spec(table)
    where = dict(where or {})
    group_by = list(group_by)
    _check_columns(spec, list(where) + group_by + [b[0] for b in (since, until) if b])
    for alias, (func, col) in measures.items():
        if func not in _AGG or not _IDENT_RE.match(alias):
            raise ValueError(f"invalid measure {alias}={func}({col})")
        if col != "*":
            _check_columns(spec, [col])
        elif func != "count":
            raise ValueError("only count may use '*'")
    q = _Query(spec, group_by, where, since, until)
    s = get_settings()
    plan, notes = _plan(spec.serve, True)
    home: Source = "lakebase" if spec.serve else "warehouse"
    key = ("agg", table, q.key(), tuple(group_by), tuple(sorted(measures.items())), tuple(plan))

    def out_type(func: str, col: str) -> str:
        if func == "count":
            return "BIGINT"
        if func == "avg":
            return "DOUBLE"
        t = spec.columns[col]
        return ("BIGINT" if t in ("INT", "BIGINT") else "DOUBLE") if func == "sum" else t

    types = {**{g: spec.columns[g] for g in group_by}, **{a: out_type(f, c) for a, (f, c) in measures.items()}}

    def finish(rows: list[dict]) -> list[dict]:
        return [{k: coerce(r.get(k), t) for k, t in types.items()} for r in rows]

    def pg() -> list[dict]:
        from psycopg import sql

        from backend.core import lakebase

        params: dict[str, Any] = {}
        sel = [sql.Identifier(g) for g in group_by]
        for alias, (func, col) in measures.items():
            arg = sql.SQL("*") if col == "*" else sql.Identifier(col)
            sel.append(sql.SQL(func.upper() + "({}) AS {}").format(arg, sql.Identifier(alias)))
        stmt = sql.SQL("SELECT {} FROM {}.{}").format(sql.SQL(", ").join(sel), sql.Identifier(s.serving_schema),
                                                      sql.Identifier(table))
        w = q.pg_where(params)
        if w is not None:
            stmt = stmt + sql.SQL(" WHERE ") + w
        if group_by:
            stmt = stmt + sql.SQL(" GROUP BY ") + sql.SQL(", ").join(sql.Identifier(g) for g in group_by)
        return finish(lakebase.serving_query(stmt, params or None))

    def uc() -> list[dict]:
        from backend.core import warehouse

        params: dict[str, Any] = {}
        sel = [f"`{g}`" for g in group_by] + [
            f"{func.upper()}({'*' if col == '*' else f'`{col}`'}) AS `{alias}`" for alias, (func, col) in measures.items()]
        stmt = f"SELECT {', '.join(sel)} FROM {s.uc_table(table)}"
        w = q.uc_where(params)
        if w:
            stmt += f" WHERE {w}"
        if group_by:
            stmt += " GROUP BY " + ", ".join(f"`{g}`" for g in group_by)
        return finish(warehouse.query(stmt, params or None))

    def py() -> list[dict]:
        groups: dict[tuple, list[dict]] = {}
        for r in fixture_rows(table):
            if q.matches(r):
                groups.setdefault(tuple(r.get(g) for g in group_by), []).append(r)
        if not group_by and not groups:
            groups[()] = []
        out = []
        for gkey, rows in groups.items():
            row = dict(zip(group_by, gkey))
            for alias, (func, col) in measures.items():
                if func == "count":
                    row[alias] = len(rows) if col == "*" else sum(1 for r in rows if r.get(col) is not None)
                    continue
                vals = [r[col] for r in rows if r.get(col) is not None]
                if not vals:
                    row[alias] = None
                elif func == "sum":
                    row[alias] = sum(vals)
                elif func == "avg":
                    row[alias] = sum(vals) / len(vals)
                elif func == "min":
                    row[alias] = min(vals)
                else:
                    row[alias] = max(vals)
            out.append(row)
        return finish(out)

    def build() -> ReadResult:
        from backend.data import fixtures

        return _run_tiers(f"{table}[agg]", plan, notes, home, {"lakebase": pg, "warehouse": uc, "synthetic": py},
                          lambda rows: None if fixtures.has(table) else f"no synthetic fixture for {table}")

    result = _cached(key, build)
    result.table = table
    return result


_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?(Z|[+-]00:?00)?$")


def _clean_sql_row(row: dict, types: dict[str, str] | None) -> dict:
    out = {}
    for k, v in row.items():
        if types and k in types:
            out[k] = coerce(v, types[k])
            continue
        v = clean(v)
        if isinstance(v, str):
            m = _TS_RE.match(v)
            if m:
                v = f"{m.group(1)}T{m.group(2)}Z"
        out[k] = v
    return out


def read_sql(key: str, *, pg_sql: Any | None, wh_sql: str | None, params: dict[str, Any] | None = None,
             fixture: Callable[[], list[dict]] | list[dict] | None = None,
             types: dict[str, str] | None = None) -> ReadResult:
    """Arbitrary read through the tiers (joins / aggregates ``read_table`` can't express). Never raises.

    * ``key``: a stable name for logs, the cache and ``degraded_reason`` (e.g. ``"security.access_paths"``).
    * ``pg_sql``: Postgres statement (``%(name)s`` params — then every literal ``%`` must be ``%%``). Runs READ ONLY
      with ``search_path = pcc_serving, pcc, public`` so unqualified serving tables resolve; ``{serving}`` / ``{app}``
      are replaced by the quoted schema names. ``None`` skips the Lakebase tier.
    * ``wh_sql``: Databricks SQL (``:name`` params, scalars only); ``{uc}`` → `` `catalog`.`schema` ``. ``None``
      skips the warehouse tier.
    * ``fixture``: rows (or a callable computing them, e.g. from ``reader.fixture_rows(table)``) for the synthetic
      tier — ``None`` → empty synthetic result.
    * ``types``: optional ``{column: SPARK_TYPE}`` coercion so every tier returns identical values.
    """
    s = get_settings()
    params = dict(params or {})
    plan, notes = _plan(pg_sql is not None, wh_sql is not None)
    home: Source = "lakebase" if pg_sql is not None else ("warehouse" if wh_sql is not None else "synthetic")
    pkey = tuple(sorted((k, tuple(v) if isinstance(v, (list, tuple, set)) else (
        v.isoformat() if isinstance(v, (dt.date, dt.datetime)) else v)) for k, v in params.items()))
    cache_key = ("sql", key, pkey, tuple(plan))

    def pg() -> list[dict]:
        from psycopg import sql as psql

        from backend.core import lakebase

        stmt = pg_sql
        if isinstance(stmt, str):
            stmt = stmt.replace("{serving}", psql.Identifier(s.serving_schema).as_string(None)).replace(
                "{app}", psql.Identifier(s.app_schema).as_string(None))
        return [_clean_sql_row(r, types) for r in lakebase.serving_query(stmt, params or None, also_app=True)]

    def uc() -> list[dict]:
        from backend.core import warehouse

        stmt = (wh_sql or "").replace("{uc}", s.uc_schema)
        return [_clean_sql_row(r, types) for r in warehouse.query(stmt, params or None)]

    def py() -> list[dict]:
        rows = fixture() if callable(fixture) else list(fixture or [])
        return [_clean_sql_row(r, types) for r in rows]

    return _cached(cache_key, lambda: _run_tiers(key, plan, notes, home, {"lakebase": pg, "warehouse": uc, "synthetic": py},
                                                 lambda rows: None))


def envelope(result: ReadResult, data: Any = None) -> dict:
    """``{"source", "as_of", "degraded_reason", "data"}`` — the read envelope every GET returns.
    ``data`` defaults to ``result.rows``."""
    return {"source": result.source, "as_of": result.as_of, "degraded_reason": result.degraded_reason,
            "data": clean(result.rows if data is None else data)}


def combine(*results: ReadResult) -> ReadResult:
    """One envelope source for a view built from several reads: as good as its worst degraded read (a read served
    by its home tier is live). Reasons are merged and tagged with the table; the oldest ``as_of`` wins."""
    rs = [r for r in results if r is not None]
    if not rs:
        return ReadResult([], "synthetic", _fixture_as_of(), "no data read", None, "lakebase")
    degraded = [r for r in rs if r.degraded]
    if degraded:
        source = max((r.source for r in degraded), key=lambda t: RANK[t])
    else:
        source = min((r.source for r in rs), key=lambda t: RANK[t])
    reasons: list[str] = []
    for r in rs:
        for part in (r.degraded_reason or "").split("; "):
            tagged = f"{r.table}: {part}" if r.table and part and not part.startswith(r.table) else part
            if part and r.degraded and tagged not in reasons:
                reasons.append(tagged)
    as_ofs = [r.as_of for r in rs if r.as_of]
    return ReadResult([], source, min(as_ofs) if as_ofs else None, "; ".join(reasons) or None, None,  # type: ignore[arg-type]
                      min((r.home for r in rs), key=lambda t: RANK[t]))


def safe_read(build: Callable[[], tuple[Any, ReadResult]], empty: Callable[[], Any]) -> dict:
    """Run a read view and wrap it in the envelope — the recommended body of every GET endpoint::

        @router.get("/security/overview")
        def overview() -> dict:
            return reader.safe_read(views.overview, lambda: {"kpis": {}, "top": []})

    ``build()`` returns ``(data, ReadResult)`` (use ``combine`` for several reads). If computing the view on live
    data fails (an unexpected row shape, a bug), it is recomputed from the synthetic tier; if that fails too, the
    contract-shaped ``empty()`` payload is returned. 4xx ``AppError`` propagate. A read endpoint never answers 5xx."""
    try:
        data, res = build()
        return envelope(res, data)
    except AppError as exc:
        if exc.status < 500:
            raise
        reason = exc.detail
    except Exception as exc:  # noqa: BLE001
        log.exception("read view failed on live data")
        reason = f"{type(exc).__name__}: {str(exc)[:200]}"
    try:
        with tier_override("synthetic"):
            data, res = build()
        res = ReadResult(res.rows, "synthetic", res.as_of,
                         f"the live view failed ({reason}); showing the synthetic estate"
                         + (f"; {res.degraded_reason}" if res.degraded_reason else ""), res.table, res.home)
        return envelope(res, data)
    except Exception as exc:  # noqa: BLE001
        log.exception("read view failed on the synthetic tier too")
        return {"source": "synthetic", "as_of": None,
                "degraded_reason": f"view unavailable ({reason}; synthetic: {type(exc).__name__})", "data": clean(empty())}


def parallel(fns: dict[str, Callable[[], Any]], max_workers: int = 8) -> dict[str, Any]:
    """Run independent reads concurrently (context — incl. a tier override — is propagated)."""
    if len(fns) <= 1:
        return {k: f() for k, f in fns.items()}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(fns)), thread_name_prefix="pcc-read") as pool:
        futures = {k: pool.submit(contextvars.copy_context().run, f) for k, f in fns.items()}
        return {k: fut.result() for k, fut in futures.items()}


def tier_status() -> dict:
    from backend.data import fixtures

    return {"breakers": {k: b.state() for k, b in BREAKERS.items()}, "pinned": pinned_tier(),
            "synthetic": {"tables": len(fixtures.tables()), "as_of": _fixture_as_of()}}


def reset() -> None:
    """Tests: clear caches and breakers."""
    invalidate()
    for b in BREAKERS.values():
        b.reset()
    with _fix_lock:
        _fix_norm.clear()


__all__ = ["ReadResult", "read_table", "read_sql", "aggregate", "envelope", "combine", "safe_read", "parallel",
           "force_tier", "tier_override", "pinned_tier", "invalidate", "tier_status", "fixture_rows", "reset"]
