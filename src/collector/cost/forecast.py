"""Spend forecast — day-of-week seasonal linear trend, 56-day fit, empirical p10/p90 (pure Python).

Model (ordinary least squares on the last ≤ 56 complete days):
    cost_t = b0 + b1·t + Σ_{k=1..6} c_k·[weekday(t) = k]          (weekday 0 = Monday is the baseline)
Prediction interval: forecast + the 10th / 90th percentile of the in-sample residuals, widened by sqrt(1 + h/n)
for a day h steps past the fit window (n = fitted days); forecasts and bands are clipped at $0 and always satisfy
p10 ≤ forecast ≤ p90. With fewer than MIN_FIT_DAYS days the method falls back to the trailing mean (stated in
`method`). Basis of every number = estimate.
"""
from __future__ import annotations

import datetime as dt
import math
from typing import Mapping, Sequence

FIT_DAYS = 56
MIN_FIT_DAYS = 14
METHOD = "dow-seasonal linear trend, 56-day fit"
FALLBACK_METHOD = "trailing mean (insufficient history for the dow-seasonal trend)"


def _solve(a: list[list[float]], b: list[float]) -> list[float]:
    """Gaussian elimination with partial pivoting; tiny ridge on the diagonal keeps singular designs solvable."""
    n = len(b)
    m = [row[:] + [b[i]] for i, row in enumerate(a)]
    for i in range(n):
        m[i][i] += 1e-9
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(m[r][col]))
        m[col], m[piv] = m[piv], m[col]
        p = m[col][col]
        if abs(p) < 1e-12:
            continue
        for r in range(n):
            if r != col:
                f = m[r][col] / p
                if f:
                    for c in range(col, n + 1):
                        m[r][c] -= f * m[col][c]
    return [(m[i][n] / m[i][i]) if abs(m[i][i]) > 1e-12 else 0.0 for i in range(n)]


def _features(t: float, weekday: int) -> list[float]:
    return [1.0, t] + [1.0 if weekday == k else 0.0 for k in range(1, 7)]


def fit(days: Sequence[dt.date], values: Sequence[float]) -> dict:
    """OLS fit → {'coef': [b0, b1, c1..c6], 'origin': date, 'residuals': [...], 'n': n, 'method': str}."""
    n = len(values)
    if n == 0:
        return {"coef": None, "origin": None, "residuals": [], "n": 0, "method": FALLBACK_METHOD, "mean": 0.0}
    origin = days[0]
    if n < MIN_FIT_DAYS:
        mean = sum(values) / n
        return {"coef": None, "origin": origin, "residuals": [v - mean for v in values], "n": n,
                "method": FALLBACK_METHOD, "mean": mean}
    x = [_features(float((d - origin).days), d.weekday()) for d in days]
    k = len(x[0])
    xtx = [[sum(x[r][i] * x[r][j] for r in range(n)) for j in range(k)] for i in range(k)]
    xty = [sum(x[r][i] * values[r] for r in range(n)) for i in range(k)]
    coef = _solve(xtx, xty)
    fitted = [sum(c * f for c, f in zip(coef, row)) for row in x]
    return {"coef": coef, "origin": origin, "residuals": [v - f for v, f in zip(values, fitted)], "n": n,
            "method": METHOD, "mean": sum(values) / n}


def predict(model: dict, day: dt.date) -> float:
    if model["coef"] is None:
        return float(model.get("mean", 0.0))
    t = float((day - model["origin"]).days)
    return sum(c * f for c, f in zip(model["coef"], _features(t, day.weekday())))


def quantile(xs: Sequence[float], q: float) -> float:
    """Linear-interpolated sample quantile (numpy default)."""
    if not xs:
        return 0.0
    s = sorted(xs)
    pos = (len(s) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    return s[lo] + (s[hi] - s[lo]) * (pos - lo)


def band(model: dict, forecast: float, steps_ahead: int) -> tuple[float, float, float]:
    """(forecast, p10, p90) clipped ≥ 0 with p10 ≤ forecast ≤ p90."""
    res = model["residuals"]
    n = max(model["n"], 1)
    widen = math.sqrt(1.0 + max(steps_ahead, 0) / n)
    q10 = min(quantile(res, 0.10), 0.0) * widen
    q90 = max(quantile(res, 0.90), 0.0) * widen
    f = max(forecast, 0.0)
    p10 = max(f + q10, 0.0)
    p90 = max(f + q90, f)
    return f, min(p10, f), p90


def forecast_series(points: Mapping[dt.date, float], last_complete_day: dt.date, horizon_end: dt.date,
                    fit_days: int = FIT_DAYS) -> tuple[list[dict], dict]:
    """Rows for the fit window (actual + fitted) and every future day up to horizon_end (actual = None).

    `points` = daily billed cost (missing days inside the window = $0, i.e. no spend).
    """
    first_seen = min((d for d, v in points.items() if v), default=None)
    start = last_complete_day - dt.timedelta(days=fit_days - 1)
    if first_seen is not None and first_seen > start:
        start = first_seen  # a scope that only began spending recently: fit from its first day
    days, vals = [], []
    d = start
    while d <= last_complete_day:
        days.append(d)
        vals.append(float(points.get(d, 0.0)))
        d += dt.timedelta(days=1)
    model = fit(days, vals)
    rows = []
    for day, actual in zip(days, vals):
        f, p10, p90 = band(model, predict(model, day), 0)
        rows.append({"forecast_date": day, "actual_cost": round(actual, 4), "forecast_cost": round(f, 4),
                     "p10": round(p10, 4), "p90": round(p90, 4)})
    d = last_complete_day + dt.timedelta(days=1)
    while d <= horizon_end:
        f, p10, p90 = band(model, predict(model, d), (d - last_complete_day).days)
        rows.append({"forecast_date": d, "actual_cost": None, "forecast_cost": round(f, 4),
                     "p10": round(p10, 4), "p90": round(p90, 4)})
        d += dt.timedelta(days=1)
    return rows, model


def month_projection(points: Mapping[dt.date, float], forecasts: Mapping[dt.date, float], today: dt.date,
                     today_partial: float) -> tuple[float, float]:
    """(month_to_date, projected_month_end).

    month_to_date        = billed spend of the month's complete days + today's partial (real billed spend).
    projected_month_end  = month_to_date + max(0, forecast(today) − today_partial) + Σ forecast(tomorrow … EOM).
    """
    first = today.replace(day=1)
    mtd = sum(float(v) for d, v in points.items() if first <= d < today) + float(today_partial or 0.0)
    nxt = (first + dt.timedelta(days=32)).replace(day=1)
    rest = max(0.0, float(forecasts.get(today, 0.0)) - float(today_partial or 0.0))
    d = today + dt.timedelta(days=1)
    while d < nxt:
        rest += float(forecasts.get(d, 0.0))
        d += dt.timedelta(days=1)
    return round(mtd, 4), round(mtd + rest, 4)


def horizon_end(today: dt.date, days_ahead: int = 30) -> dt.date:
    """max(end of the current month, today + days_ahead)."""
    eom = (today.replace(day=1) + dt.timedelta(days=32)).replace(day=1) - dt.timedelta(days=1)
    return max(eom, today + dt.timedelta(days=days_ahead))
