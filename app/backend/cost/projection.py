"""Month-end projection + projected breach date (pure; basis = estimate).

    projected_month_end = MTD billed + forecast remainder

* MTD billed = Σ billed cost of the month's days up to the latest day with data (``cut``; today when the collector
  is fresh — its partial day included).
* forecast remainder = max(0, forecast(cut) − actual(cut)) + Σ forecast(cut+1 … month end), where forecast(d) is:
  1. the collector's ``cost_forecast`` for the scope (dow-seasonal linear trend, 56-day fit) when it has one, else
  2. the account forecast × the scope's share of billed spend over the 28 complete days before ``cut``, else
  3. the 7-day run-rate (mean daily billed of the 7 complete days before ``cut``).
  The same rule the collector uses for its own ``projected_month_end`` (``src/collector/cost/forecast.py``).
* projected breach date = the first day the cumulative path (actuals to ``cut``, then the forecast) reaches the
  budget amount.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Mapping

from backend.cost.common import days, month_end, month_start

SHARE_DAYS = 28
RUN_RATE_DAYS = 7


@dataclass
class Projection:
    mtd: float
    remainder: float
    projected: float
    method: str
    cut: dt.date
    path: list[tuple[dt.date, float, str]] = field(default_factory=list)   # (day, amount, "actual" | "forecast")

    def breach_date(self, amount: float) -> dt.date | None:
        if amount is None:
            return None
        total = 0.0
        for day, value, _ in self.path:
            total += value
            if total >= amount and (amount > 0 or total > 0):
                return day
        return None


def _cut(actual: Mapping[dt.date, float], today: dt.date) -> dt.date:
    seen = [d for d, v in actual.items() if v and d <= today]
    return max(seen) if seen else today


def share(actual: Mapping[dt.date, float], total: Mapping[dt.date, float], cut: dt.date) -> float:
    window = [cut - dt.timedelta(days=k) for k in range(1, SHARE_DAYS + 1)]
    denom = sum(total.get(d, 0.0) for d in window)
    if denom <= 0:
        return 0.0
    return max(0.0, sum(actual.get(d, 0.0) for d in window) / denom)


def project(actual: Mapping[dt.date, float], today: dt.date, *, forecast: Mapping[dt.date, float] | None = None,
            forecast_method: str | None = None, total_actual: Mapping[dt.date, float] | None = None,
            total_forecast: Mapping[dt.date, float] | None = None, total_method: str | None = None,
            cut: dt.date | None = None) -> Projection:
    """Projection for one scope. ``actual`` = daily billed of the scope (from 28 days before the month start);
    ``forecast`` = the scope's own daily forecast (or None); ``total_*`` = the account series for the share
    fallback; ``cut`` = the latest day with data in the estate (default: the account series' / this scope's)."""
    ms, me = month_start(today), month_end(today)
    if cut is None:
        cut = _cut(total_actual if total_actual else actual, today)
    if cut < ms:  # no spend recorded this month yet
        cut_in_month = None
    else:
        cut_in_month = cut
    mtd = sum(v for d, v in actual.items() if ms <= d <= today)

    fc: dict[dt.date, float]
    if forecast:
        fc = {d: float(v or 0.0) for d, v in forecast.items()}
        method = f"MTD billed + forecast remainder ({forecast_method or 'collector forecast'})"
    elif total_forecast and total_actual is not None:
        s = share(actual, total_actual, cut)
        fc = {d: float(v or 0.0) * s for d, v in total_forecast.items()}
        method = (f"MTD billed + account forecast remainder × this scope's {s * 100:.1f}% share of billed spend over the "
                  f"{SHARE_DAYS} days before {cut.isoformat()} ({total_method or 'collector forecast'})")
    else:
        window = [cut - dt.timedelta(days=k) for k in range(1, RUN_RATE_DAYS + 1)]
        rate = sum(actual.get(d, 0.0) for d in window) / RUN_RATE_DAYS
        fc = {d: rate for d in days(ms, me)}
        method = f"MTD billed + {RUN_RATE_DAYS}-day run-rate (${rate:,.2f}/day) × remaining days (no forecast available)"

    path: list[tuple[dt.date, float, str]] = []
    remainder = 0.0
    for d in days(ms, me):
        a = float(actual.get(d, 0.0))
        f = float(fc.get(d, 0.0))
        if cut_in_month is not None and d < cut_in_month:
            path.append((d, a, "actual"))
        elif cut_in_month is not None and d == cut_in_month:
            extra = max(0.0, f - a)
            remainder += extra
            path.append((d, a + extra, "actual" if extra == 0 else "forecast"))
        else:
            remainder += f
            path.append((d, f, "forecast"))
    return Projection(round(mtd, 4), round(remainder, 4), round(mtd + remainder, 4), method, cut, path)


def data_cut(actual: Mapping[dt.date, float], today: dt.date) -> dt.date:
    """The latest day ≤ today with any billed spend (the collector's freshness), else today."""
    return _cut(actual, today)
