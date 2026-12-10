"""Tiered aggregates over ``cost_daily`` (Lakebase ``pcc_serving`` → warehouse gold → synthetic fixture).

The SQL tiers GROUP BY in the database — cost rows are never pulled into Python; only the (small) aggregated result
comes back. The synthetic tier computes the same aggregates in Python over the fixture. Each statement is built
once per dialect (``dims.Dialect``) in the same order, so one parameter dict serves both SQL tiers.

Every aggregate also returns ``max(collected_at)`` so the envelope's ``as_of`` is the collector snapshot time.
"""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Any, Callable, Mapping, Sequence

from backend.core import reader
from backend.core.reader import ReadResult
from backend.cost import dims as D
from backend.cost.dims import DIMENSIONS, Dialect, Mappings

TABLE = "cost_daily"
MEASURES = ("billed_cost", "list_cost", "usage_quantity")


def _types(extra: Mapping[str, str] | None = None) -> dict[str, str]:
    t = {"billed_cost": "DOUBLE", "list_cost": "DOUBLE", "usage_quantity": "DOUBLE", "collected_at": "TIMESTAMP",
         "bucket": "DATE", "prev_billed": "DOUBLE", "prev_list": "DOUBLE", "tot_billed": "DOUBLE", "tot_list": "DOUBLE",
         "tot_prev_billed": "DOUBLE", "tot_prev_list": "DOUBLE", "n_keys": "BIGINT"}
    t.update(extra or {})
    return t


def _where(d: Dialect, m: Mappings, filters: Mapping[str, Sequence[str]], since: dt.date, until: dt.date) -> str:
    parts = [f"{d.col('usage_date')} >= {d.p(since)}", f"{d.col('usage_date')} <= {d.p(until)}"]
    parts += D.filters_sql(filters, d, m)
    return " AND ".join(parts)


def _fixture(filters: Mapping[str, Sequence[str]], since: dt.date, until: dt.date, m: Mappings) -> list[dict]:
    lo, hi = since.isoformat(), until.isoformat()
    return [r for r in reader.fixture_rows(TABLE)
            if r.get("usage_date") and lo <= r["usage_date"] <= hi and D.row_matches(filters, r, m)]


def _sum(rows: Sequence[Mapping[str, Any]], col: str) -> float | None:
    vals = [r[col] for r in rows if r.get(col) is not None]
    return sum(vals) if vals else None


def _strip(res: ReadResult) -> ReadResult:
    for r in res.rows:
        r.pop("collected_at", None)
    return res


def _run(key: str, build: Callable[[Dialect], str], fixture: Callable[[], list[dict]], types: dict[str, str]) -> ReadResult:
    pg, uc = Dialect("pg"), Dialect("uc")
    pg_sql, uc_sql = build(pg), build(uc)
    assert pg.params == uc.params, "dialects bound different parameters"
    return _strip(reader.read_sql(key, pg_sql=pg_sql, wh_sql=uc_sql, params=pg.params, fixture=fixture, types=types))


# ---------------------------------------------------------------------------------------------- generic aggregate

def aggregate(dimensions: Sequence[str], *, since: dt.date, until: dt.date, filters: Mapping[str, Sequence[str]] | None = None,
              mappings: Mappings | None = None, by_date: bool = False, grain: str = "day") -> ReadResult:
    """``SUM(billed_cost, list_cost, usage_quantity)`` grouped by ``[bucket] × dimensions`` over a date window.

    Row keys: ``bucket`` (when ``by_date``), one column per dimension name (the key, NULL = unattributed), plus
    ``<dim>__label`` / ``<dim>__extra`` where the dimension has a label / extra column."""
    filters = dict(filters or {})
    m = mappings or Mappings()
    dlist = [DIMENSIONS[n] for n in dimensions]

    def build(d: Dialect) -> str:
        sel: list[str] = []
        if by_date:
            sel.append(f"{d.bucket(grain)} AS {d.col('bucket')}")
        for dm in dlist:
            sel.append(f"{D.key_sql(dm, d, m)} AS {d.col(dm.name)}")
        n_group = len(sel)
        for dm in dlist:
            if dm.label_column:
                sel.append(f"max({d.col(dm.label_column)}) AS {d.col(dm.name + '__label')}")
            if dm.extra_column:
                sel.append(f"max({d.col(dm.extra_column)}) AS {d.col(dm.name + '__extra')}")
        sel += [f"sum({d.col(c)}) AS {d.col(c)}" for c in MEASURES]
        sel.append(f"max({d.col('collected_at')}) AS {d.col('collected_at')}")
        stmt = f"SELECT {', '.join(sel)} FROM {d.table(TABLE)} WHERE {_where(d, m, filters, since, until)}"
        if n_group:
            stmt += " GROUP BY " + ", ".join(str(i) for i in range(1, n_group + 1))
        return stmt

    def fixture() -> list[dict]:
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for r in _fixture(filters, since, until, m):
            k = ((D.bucket_py(grain, r["usage_date"]),) if by_date else ()) + tuple(D.key_py(dm, r, m) for dm in dlist)
            groups[k].append(r)
        if not dlist and not by_date and not groups:
            groups[()] = []
        out = []
        for k, rows in groups.items():
            row: dict[str, Any] = {}
            parts = list(k)
            if by_date:
                row["bucket"] = parts.pop(0)
            for dm, key in zip(dlist, parts):
                row[dm.name] = key
                if dm.label_column:
                    row[dm.name + "__label"] = max((r[dm.label_column] for r in rows if r.get(dm.label_column)), default=None)
                if dm.extra_column:
                    row[dm.name + "__extra"] = max((r[dm.extra_column] for r in rows if r.get(dm.extra_column)), default=None)
            for c in MEASURES:
                row[c] = _sum(rows, c)
            row["collected_at"] = max((r["collected_at"] for r in rows if r.get("collected_at")), default=None)
            out.append(row)
        return out

    key = f"cost.agg.{'d' if by_date else ''}{grain if by_date else ''}.{'-'.join(dimensions) or 'total'}"
    return _run(key, build, fixture, _types({dm.name: "STRING" for dm in dlist}))


# ---------------------------------------------------------------------------------------------- explorer

def explore_rows(group_by: str, *, cur_from: dt.date, to: dt.date, prev_from: dt.date,
                 filters: Mapping[str, Sequence[str]], mappings: Mappings, basis: str, limit: int) -> ReadResult:
    """Per-key totals for ``[cur_from, to]`` plus the previous equal-length period ``[prev_from, cur_from)``.

    Returns at most ``limit`` keyed rows (largest ``basis`` measure first) and the unattributed (NULL key) row first
    when there is one; window columns ``tot_*`` / ``n_keys`` carry the grand totals over ALL keys."""
    dm = D.dim(group_by)
    measure = "cur_billed" if basis == "billed" else "cur_list"

    def build(d: Dialect) -> str:
        null_text = "CAST(NULL AS STRING)" if d.kind == "uc" else "CAST(NULL AS TEXT)"
        inner = [f"{D.key_sql(dm, d, mappings)} AS k",
                 f"{d.col(dm.label_column) if dm.label_column else null_text} AS lbl",
                 f"{d.col(dm.extra_column) if dm.extra_column else null_text} AS xtr",
                 d.col("usage_date"), d.col("billed_cost"), d.col("list_cost"), d.col("usage_quantity"),
                 d.col("collected_at")]
        where = _where(d, mappings, filters, prev_from, to)
        cur = d.p(cur_from)                      # a named placeholder may repeat on both engines
        ud, bc, lc, qty = d.col("usage_date"), d.col("billed_cost"), d.col("list_cost"), d.col("usage_quantity")
        is_cur, is_prev = f"{ud} >= {cur}", f"{ud} < {cur}"
        return (
            f"SELECT k AS {d.col('key')}, max(lbl) AS {d.col('label')}, max(xtr) AS {d.col('extra')}, "
            f"sum(CASE WHEN {is_cur} THEN {bc} END) AS cur_billed, "
            f"sum(CASE WHEN {is_cur} THEN {lc} END) AS cur_list, "
            f"sum(CASE WHEN {is_cur} THEN {qty} END) AS cur_qty, "
            f"sum(CASE WHEN {is_prev} THEN {bc} END) AS prev_billed, "
            f"sum(CASE WHEN {is_prev} THEN {lc} END) AS prev_list, "
            f"sum(sum(CASE WHEN {is_cur} THEN {bc} END)) OVER () AS tot_billed, "
            f"sum(sum(CASE WHEN {is_cur} THEN {lc} END)) OVER () AS tot_list, "
            f"sum(sum(CASE WHEN {is_prev} THEN {bc} END)) OVER () AS tot_prev_billed, "
            f"sum(sum(CASE WHEN {is_prev} THEN {lc} END)) OVER () AS tot_prev_list, "
            "count(*) OVER () AS n_keys, "
            f"max({d.col('collected_at')}) AS {d.col('collected_at')} "
            f"FROM (SELECT {', '.join(inner)} FROM {d.table(TABLE)} WHERE {where}) b "
            "GROUP BY k "
            f"ORDER BY CASE WHEN k IS NULL THEN 0 ELSE 1 END, {measure} DESC NULLS LAST, k "
            f"LIMIT {int(limit) + 1}")

    def fixture() -> list[dict]:
        groups: dict[Any, list[dict]] = defaultdict(list)
        for r in _fixture(filters, prev_from, to, mappings):
            groups[D.key_py(dm, r, mappings)].append(r)
        cur_s = cur_from.isoformat()
        out = []
        for k, rows in groups.items():
            cur_rows = [r for r in rows if r["usage_date"] >= cur_s]
            prev_rows = [r for r in rows if r["usage_date"] < cur_s]
            out.append({
                "key": k,
                "label": max((r[dm.label_column] for r in rows if dm.label_column and r.get(dm.label_column)), default=None),
                "extra": max((r[dm.extra_column] for r in rows if dm.extra_column and r.get(dm.extra_column)), default=None),
                "cur_billed": _sum(cur_rows, "billed_cost"), "cur_list": _sum(cur_rows, "list_cost"),
                "cur_qty": _sum(cur_rows, "usage_quantity"), "prev_billed": _sum(prev_rows, "billed_cost"),
                "prev_list": _sum(prev_rows, "list_cost"),
                "collected_at": max((r["collected_at"] for r in rows if r.get("collected_at")), default=None)})
        totals = {"tot_billed": _sum([{"v": r["cur_billed"]} for r in out], "v"),
                  "tot_list": _sum([{"v": r["cur_list"]} for r in out], "v"),
                  "tot_prev_billed": _sum([{"v": r["prev_billed"]} for r in out], "v"),
                  "tot_prev_list": _sum([{"v": r["prev_list"]} for r in out], "v"), "n_keys": len(out)}
        for r in out:
            r.update(totals)
        def order(r: dict) -> tuple:
            v = r[measure]
            return (r["key"] is not None, v is None, -(v or 0.0), r["key"] or "")

        out.sort(key=order)
        return out[: int(limit) + 1]

    types = _types({"key": "STRING", "label": "STRING", "extra": "STRING", "cur_billed": "DOUBLE", "cur_list": "DOUBLE",
                    "cur_qty": "DOUBLE"})
    return _run(f"cost.explore.rows.{group_by}", build, fixture, types)


def explore_series(group_by: str, *, cur_from: dt.date, to: dt.date, grain: str, filters: Mapping[str, Sequence[str]],
                   mappings: Mappings, basis: str, top: int) -> ReadResult:
    """``[{bucket, skey, billed_cost, list_cost}]`` — the top ``top`` keys by the basis measure, every other key
    folded into ``__other__`` and NULL keys into ``__unattributed__``."""
    dm = D.dim(group_by)
    measure = "billed_cost" if basis == "billed" else "list_cost"

    def build(d: Dialect) -> str:
        where = _where(d, mappings, filters, cur_from, to)
        base = (f"SELECT {D.key_sql(dm, d, mappings)} AS k, {d.bucket(grain)} AS bkt, {d.col('billed_cost')} AS bc, "
                f"{d.col('list_cost')} AS lc, {d.col('collected_at')} AS ca FROM {d.table(TABLE)} WHERE {where}")
        mcol = "bc" if measure == "billed_cost" else "lc"
        other, unattr = d.p(D.OTHER_KEY), d.p(D.UNATTRIBUTED_KEY)
        return (f"WITH b AS ({base}), "
                f"topk AS (SELECT k FROM b WHERE k IS NOT NULL GROUP BY k ORDER BY sum({mcol}) DESC NULLS LAST, k "
                f"LIMIT {int(top)}) "
                f"SELECT b.bkt AS {d.col('bucket')}, CASE WHEN b.k IS NULL THEN {unattr} WHEN t.k IS NOT NULL THEN b.k "
                f"ELSE {other} END AS {d.col('skey')}, sum(b.bc) AS {d.col('billed_cost')}, "
                f"sum(b.lc) AS {d.col('list_cost')}, max(b.ca) AS {d.col('collected_at')} "
                "FROM b LEFT JOIN topk t ON b.k = t.k GROUP BY 1, 2 ORDER BY 1, 2")

    def fixture() -> list[dict]:
        rows = _fixture(filters, cur_from, to, mappings)
        totals: dict[str, float] = defaultdict(float)
        for r in rows:
            k = D.key_py(dm, r, mappings)
            if k is not None and r.get(measure) is not None:
                totals[k] += r[measure]
        keys_seen = {D.key_py(dm, r, mappings) for r in rows} - {None}
        ranked = sorted(keys_seen, key=lambda k: (k not in totals, -totals.get(k, 0.0), k))
        top_keys = set(ranked[: int(top)])
        groups: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for r in rows:
            k = D.key_py(dm, r, mappings)
            sk = D.UNATTRIBUTED_KEY if k is None else (k if k in top_keys else D.OTHER_KEY)
            groups[(D.bucket_py(grain, r["usage_date"]), sk)].append(r)
        return [{"bucket": b, "skey": sk, "billed_cost": _sum(g, "billed_cost"), "list_cost": _sum(g, "list_cost"),
                 "collected_at": max((r["collected_at"] for r in g if r.get("collected_at")), default=None)}
                for (b, sk), g in sorted(groups.items())]

    return _run(f"cost.explore.series.{group_by}.{grain}", build, fixture, _types({"skey": "STRING"}))


# ---------------------------------------------------------------------------------------------- anomaly context

def anomaly_trends(*, since: dt.date, until: dt.date, where: Mapping[str, str], days: int = 20) -> ReadResult:
    """Daily billed cost of every anomaly's scope ±``days`` around its usage_date — ONE join of cost_anomalies ×
    cost_daily (rows: ``anomaly_id, bucket, billed_cost``), so a list of anomaly cards needs no extra calls.

    Scope keys: workspace id · product · sku · identity · resource (``TYPE:id`` from the collector, a bare id, or
    ``OTHER:<product>`` for usage without a resource id)."""
    def build(d: Dialect) -> str:
        a, c = (lambda col: f"a.{d.col(col)}"), (lambda col: f"c.{d.col(col)}")
        lo_d = f"{a('usage_date')} - {int(days)}" if d.kind == "pg" else f"date_sub({a('usage_date')}, {int(days)})"
        hi_d = f"{a('usage_date')} + {int(days)}" if d.kind == "pg" else f"date_add({a('usage_date')}, {int(days)})"
        rkey = f"COALESCE({c('resource_type')}, 'OTHER') || ':' || {c('resource_id')}"
        other = f"'OTHER:' || {c('billing_origin_product')}"
        match = (f"(({a('scope_type')} = 'workspace' AND {c('workspace_id')} = {a('scope_key')}) "
                 f"OR ({a('scope_type')} = 'product' AND {c('billing_origin_product')} = {a('scope_key')}) "
                 f"OR ({a('scope_type')} = 'sku' AND {c('sku_name')} = {a('scope_key')}) "
                 f"OR ({a('scope_type')} = 'identity' AND {c('identity')} = {a('scope_key')}) "
                 f"OR ({a('scope_type')} = 'resource' AND ({rkey} = {a('scope_key')} OR {c('resource_id')} = {a('scope_key')} "
                 f"OR ({c('resource_id')} IS NULL AND {other} = {a('scope_key')}))))")
        conds = [f"{a('usage_date')} >= {d.p(since)}"] + [f"{a(k)} = {d.p(v)}" for k, v in sorted(where.items())]
        return (f"SELECT {a('anomaly_id')} AS {d.col('anomaly_id')}, {c('usage_date')} AS {d.col('bucket')}, "
                f"sum({c('billed_cost')}) AS {d.col('billed_cost')}, max({c('collected_at')}) AS {d.col('collected_at')} "
                f"FROM {d.table('cost_anomalies')} a JOIN {d.table(TABLE)} c "
                f"ON {c('usage_date')} >= {lo_d} AND {c('usage_date')} <= {hi_d} AND {c('usage_date')} <= {d.p(until)} "
                f"AND {match} WHERE {' AND '.join(conds)} GROUP BY 1, 2")

    def fixture() -> list[dict]:
        anomalies = [r for r in reader.fixture_rows("cost_anomalies") if r.get("usage_date") and
                     r["usage_date"] >= since.isoformat() and all(r.get(k) == v for k, v in where.items())]
        out: dict[tuple[str, str], dict] = {}
        rows = reader.fixture_rows(TABLE)
        for an in anomalies:
            day = dt.date.fromisoformat(an["usage_date"])
            lo, hi = (day - dt.timedelta(days=days)).isoformat(), min(day + dt.timedelta(days=days), until).isoformat()
            st, key = an["scope_type"], an["scope_key"]
            for r in rows:
                if not (lo <= r["usage_date"] <= hi):
                    continue
                rid = r.get("resource_id")
                hit = {"workspace": r.get("workspace_id") == key, "product": r.get("billing_origin_product") == key,
                       "sku": r.get("sku_name") == key, "identity": r.get("identity") == key,
                       "resource": (rid is not None and (f"{r.get('resource_type') or 'OTHER'}:{rid}" == key or rid == key))
                       or (rid is None and f"OTHER:{r.get('billing_origin_product')}" == key)}.get(st, False)
                if hit:
                    acc = out.setdefault((an["anomaly_id"], r["usage_date"]), {
                        "anomaly_id": an["anomaly_id"], "bucket": r["usage_date"], "billed_cost": 0.0, "collected_at": None})
                    acc["billed_cost"] += r.get("billed_cost") or 0.0
                    acc["collected_at"] = max(filter(None, [acc["collected_at"], r.get("collected_at")]), default=None)
        return list(out.values())

    key = "cost.anomaly_trends." + ".".join(f"{k}={v}" for k, v in sorted(where.items()))
    return _run(key, build, fixture, _types({"anomaly_id": "STRING"}))
