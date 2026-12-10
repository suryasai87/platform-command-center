"""Shared helpers for the cost views: the clock, request parsing, list paging and envelope notes."""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable, Iterable, Sequence

from backend.core import reader
from backend.core.errors import BadRequest
from backend.core.jsonutil import loads
from backend.core.reader import ReadResult

MAX_LIMIT = 1000
MAX_WINDOW_DAYS = 400
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


# ---------------------------------------------------------------------------------------------- clock

def utc_today() -> dt.date:
    return dt.datetime.now(dt.UTC).date()


def synthetic_today() -> dt.date:
    """The synthetic estate's own 'today' (its anchor), so the fixture answers month-to-date questions sensibly."""
    try:
        from backend.data import fixtures

        return dt.date.fromisoformat(fixtures.as_of()[:10])
    except Exception:
        return utc_today()


def today() -> dt.date:
    return synthetic_today() if reader.pinned_tier() == "synthetic" else utc_today()


def month_start(day: dt.date) -> dt.date:
    return day.replace(day=1)


def next_month(day: dt.date) -> dt.date:
    return (day.replace(day=1) + dt.timedelta(days=32)).replace(day=1)


def month_end(day: dt.date) -> dt.date:
    return next_month(day) - dt.timedelta(days=1)


def prev_month_start(day: dt.date) -> dt.date:
    return (day.replace(day=1) - dt.timedelta(days=1)).replace(day=1)


def days(lo: dt.date, hi: dt.date) -> list[dt.date]:
    out, d = [], lo
    while d <= hi:
        out.append(d)
        d += dt.timedelta(days=1)
    return out


def anchored(build: Callable[[dt.date], tuple[Any, ReadResult, ReadResult]]) -> tuple[Any, ReadResult]:
    """Run a view against 'today'. ``build(today) → (data, combined_result, primary_cost_result)``.

    When the primary cost read could only be answered by the synthetic tier, the view is recomputed with every read
    pinned to the synthetic estate and that estate's own clock (its 'today' is its anchor date) — so a degraded
    page shows a coherent synthetic month instead of an empty one, labelled synthetic with the live failure reason."""
    if reader.pinned_tier() == "synthetic":
        data, res, _ = build(synthetic_today())
        return data, res
    data, res, primary = build(utc_today())
    if primary.source != "synthetic":
        return data, res
    live_reason = primary.degraded_reason
    with reader.tier_override("synthetic"):
        data, res2, _ = build(synthetic_today())
    reason = "; ".join(x for x in (live_reason, res2.degraded_reason) if x) or None
    return data, ReadResult(res2.rows, "synthetic", res2.as_of, reason, res2.table, res2.home)


def with_notes(res: ReadResult, notes: Iterable[str | None]) -> ReadResult:
    """Append app-store notes to ``degraded_reason`` without changing the data source."""
    extra = [n for n in notes if n]
    if not extra:
        return res
    parts = ([res.degraded_reason] if res.degraded_reason else []) + extra
    return ReadResult(res.rows, res.source, res.as_of, "; ".join(parts), res.table, res.home)


# ---------------------------------------------------------------------------------------------- parsing

def parse_day(value: str | None, name: str) -> dt.date | None:
    if value in (None, ""):
        return None
    try:
        return dt.date.fromisoformat(str(value)[:10])
    except ValueError:
        raise BadRequest(f"{name} must be a date YYYY-MM-DD, got {value!r}", code="bad_date") from None


def parse_month(value: str | None, default: dt.date) -> dt.date:
    """``YYYY-MM`` → the first day of that month (default: the month of ``default``)."""
    if value in (None, ""):
        return month_start(default)
    try:
        y, m = str(value).split("-")[:2]
        return dt.date(int(y), int(m), 1)
    except (ValueError, TypeError):
        raise BadRequest(f"month must be YYYY-MM, got {value!r}", code="bad_month") from None


def window(frm: str | None, to: str | None, default_days: int, anchor: dt.date) -> tuple[dt.date, dt.date]:
    hi = parse_day(to, "to") or anchor
    lo = parse_day(frm, "from") or (hi - dt.timedelta(days=default_days - 1))
    if lo > hi:
        raise BadRequest("from must be on or before to", code="bad_window")
    if (hi - lo).days + 1 > MAX_WINDOW_DAYS:
        raise BadRequest(f"the window may span at most {MAX_WINDOW_DAYS} days", code="bad_window")
    return lo, hi


def clamp_limit(limit: int | None, default: int = 100) -> int:
    if limit is None:
        return default
    if limit < 1:
        raise BadRequest("limit must be ≥ 1", code="bad_limit")
    return min(int(limit), MAX_LIMIT)


def clamp_offset(offset: int | None) -> int:
    if offset is None:
        return 0
    if offset < 0:
        raise BadRequest("offset must be ≥ 0", code="bad_offset")
    return int(offset)


def sort_rows(rows: list[dict], sort: str | None, allowed: Sequence[str], default: str) -> list[dict]:
    spec = (sort or default).strip()
    desc = spec.startswith("-")
    col = spec.lstrip("-+")
    if col not in allowed:
        raise BadRequest(f"sort must be one of {', '.join(allowed)} (prefix - for descending)", code="bad_sort")
    present = [r for r in rows if r.get(col) is not None]
    nulls = [r for r in rows if r.get(col) is None]
    present.sort(key=lambda r: r[col], reverse=desc)
    return present + nulls


def page(rows: list[dict], limit: int, offset: int) -> list[dict]:
    return rows[offset: offset + limit]


def facets(rows: Iterable[dict], *cols: str) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {c: {} for c in cols}
    for r in rows:
        for c in cols:
            v = r.get(c)
            key = "unknown" if v is None else str(v)
            out[c][key] = out[c].get(key, 0) + 1
    return out


def text_match(row: dict, q: str | None, cols: Sequence[str]) -> bool:
    if not q:
        return True
    needle = q.strip().lower()
    return any(needle in str(row.get(c) or "").lower() for c in cols)


def decode_json(rows: list[dict], *cols: str) -> list[dict]:
    for r in rows:
        for c in cols:
            if c in r:
                r[c] = loads(r[c], r[c])
    return rows


def severity_key(sev: Any) -> int:
    return SEVERITY_RANK.get(str(sev or "").lower(), 9)
