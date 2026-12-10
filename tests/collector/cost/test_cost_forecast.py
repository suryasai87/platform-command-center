import datetime as dt
import random

import pytest

from collector.cost import forecast

WEEKLY = [0.0, 12.0, 20.0, 18.0, 9.0, -25.0, -34.0]  # Mon..Sun offsets


def truth(d, origin):
    t = (d - origin).days
    return 500.0 + 3.0 * t + WEEKLY[d.weekday()]


def synthetic(n_days, last, noise=4.0, seed=7):
    rnd = random.Random(seed)
    origin = last - dt.timedelta(days=n_days - 1)
    return {origin + dt.timedelta(days=i): truth(origin + dt.timedelta(days=i), origin) + rnd.gauss(0, noise)
            for i in range(n_days)}, origin


def test_recovers_trend_and_weekly_seasonality():
    last = dt.date(2026, 12, 8)
    pts, origin = synthetic(56, last)
    days = sorted(pts)
    mdl = forecast.fit(days, [pts[d] for d in days])
    assert mdl["method"] == forecast.METHOD
    b0, b1, *c = mdl["coef"]
    assert b1 == pytest.approx(3.0, abs=0.15)
    # weekday effects relative to the origin weekday baseline are recovered
    base = WEEKLY[0]
    for k in range(1, 7):
        assert c[k - 1] == pytest.approx(WEEKLY[k] - base, abs=5.0)


def test_forecast_tracks_truth_and_bands_are_ordered():
    last = dt.date(2026, 12, 8)
    pts, origin = synthetic(56, last)
    end = forecast.horizon_end(last + dt.timedelta(days=1), 30)
    rows, mdl = forecast.forecast_series(pts, last, end)
    future = [r for r in rows if r["actual_cost"] is None]
    assert len(future) == (end - last).days and len([r for r in rows if r["actual_cost"] is not None]) == 56
    for r in future:
        exp = truth(r["forecast_date"], origin)
        assert r["forecast_cost"] == pytest.approx(exp, rel=0.03)
    for r in rows:
        assert 0 <= r["p10"] <= r["forecast_cost"] <= r["p90"]
    # the band widens with the horizon
    assert (future[-1]["p90"] - future[-1]["p10"]) > (future[0]["p90"] - future[0]["p10"])
    # ~80 % of in-sample actuals fall inside p10..p90
    hist = [r for r in rows if r["actual_cost"] is not None]
    inside = sum(1 for r in hist if r["p10"] <= r["actual_cost"] <= r["p90"])
    assert 0.65 <= inside / len(hist) <= 0.95


def test_short_history_falls_back_to_trailing_mean_and_clips_at_zero():
    last = dt.date(2026, 12, 8)
    pts = {last - dt.timedelta(days=i): 10.0 for i in range(5)}
    rows, mdl = forecast.forecast_series(pts, last, last + dt.timedelta(days=3))
    assert mdl["method"] == forecast.FALLBACK_METHOD
    assert all(r["forecast_cost"] == pytest.approx(10.0) for r in rows)
    decline = {last - dt.timedelta(days=i): max(0.0, 100.0 - 0 * i) if i > 30 else 3.0 * i for i in range(56)}
    rows, _ = forecast.forecast_series(decline, last, last + dt.timedelta(days=60))
    assert all(r["forecast_cost"] >= 0 and r["p10"] >= 0 for r in rows)


def test_month_projection():
    today = dt.date(2026, 12, 10)
    pts = {dt.date(2026, 12, d): 100.0 for d in range(1, 10)}       # 9 complete days
    pts[dt.date(2026, 11, 30)] = 999.0                               # previous month ignored
    fc = {dt.date(2026, 12, d): 120.0 for d in range(10, 32)}
    mtd, proj = forecast.month_projection(pts, fc, today, today_partial=50.0)
    assert mtd == pytest.approx(950.0)
    assert proj == pytest.approx(950.0 + (120.0 - 50.0) + 21 * 120.0)
    # partial already above the forecast → nothing more for today
    _, proj2 = forecast.month_projection(pts, fc, today, today_partial=500.0)
    assert proj2 == pytest.approx(900.0 + 500.0 + 21 * 120.0)


def test_horizon_end():
    assert forecast.horizon_end(dt.date(2026, 12, 9), 30) == dt.date(2027, 1, 8)
    assert forecast.horizon_end(dt.date(2026, 2, 1), 10) == dt.date(2026, 2, 28)


def test_quantile_matches_linear_interpolation():
    assert forecast.quantile([1, 2, 3, 4], 0.5) == pytest.approx(2.5)
    assert forecast.quantile([5], 0.9) == 5
    assert forecast.quantile([], 0.1) == 0.0
