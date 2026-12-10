import datetime as dt

import pytest

from collector.cost import anomaly

D0 = dt.date(2026, 11, 1)


def days(n, start=D0):
    return [start + dt.timedelta(days=i) for i in range(n)]


def series(values, start=D0):
    return {d: v for d, v in zip(days(len(values), start), values)}


def test_robust_stats_median_and_mad():
    med, mad, scale = anomaly.robust_stats([1, 2, 3, 4, 100])
    assert med == 3 and mad == 1
    assert scale == pytest.approx(max(1.4826, 1.2533 * (2 + 1 + 0 + 1 + 97) / 5, 0.03, 1.0))


def test_flat_history_uses_scale_floor_not_infinity():
    z, expected, mad = anomaly.robust_z(1000.0, [100.0] * 28)
    assert mad == 0 and expected == 100
    assert z == pytest.approx(900.0 / 1.0)  # floor = max(1 % of 100, $1) = $1


@pytest.mark.parametrize("z,delta,sev", [
    (6.0, 500.0, "critical"), (6.0, 499.99, "high"), (10.0, 250.0, "high"), (4.5, 200.0, "high"),
    (4.49, 10_000.0, "medium"), (3.5, 50.0, "medium"), (3.49, 10_000.0, None), (100.0, 49.0, None),
])
def test_severity_thresholds(z, delta, sev):
    assert anomaly.severity(z, delta) == sev


def test_detect_flags_spike_with_drivers_and_ignores_drops():
    base = [100.0 + (i % 3) for i in range(40)]
    total = base[:]
    total[35] = 900.0   # spike
    total[37] = 0.0     # drop: never an anomaly
    pts = series(total)
    a = {d: 60.0 for d in days(40)}
    b = {d: 40.0 + (i % 3) for i, d in enumerate(days(40))}
    a[days(40)[35]] = 760.0
    b[days(40)[35]] = 140.0
    children = {"CLUSTER:a": a, "JOB:b": b, "APP:c": {d: 0.0 for d in days(40)}}
    rows = anomaly.detect("workspace", "ws1", "My WS", pts, days(40)[30:], children=children,
                          child_labels={"CLUSTER:a": "cluster a"}, child_kind="resource")
    assert [r["usage_date"] for r in rows] == [days(40)[35]]
    r = rows[0]
    assert r["severity"] == "critical"
    assert r["expected_cost"] == pytest.approx(101.0)
    assert r["actual_cost"] == 900.0 and r["z_score"] > 6
    assert r["deviation_pct"] == pytest.approx(100 * (900 - 101) / 101, rel=1e-3)
    assert [d["key"] for d in r["top_drivers"]] == ["CLUSTER:a", "JOB:b"]  # no zero/negative drivers
    assert r["top_drivers"][0]["label"] == "cluster a" and r["top_drivers"][0]["delta"] == pytest.approx(700.0)
    assert r["anomaly_id"] == anomaly.anomaly_id("workspace", "ws1", days(40)[35])


def test_missing_days_are_zero_and_drivers_capped_at_five():
    pts = {D0 + dt.timedelta(days=30): 400.0}  # first spend ever after 30 empty days
    children = {f"R:{i}": {D0 + dt.timedelta(days=30): 10.0 * (i + 1)} for i in range(8)}
    rows = anomaly.detect("product", "APPS", None, pts, [D0 + dt.timedelta(days=30)], children=children)
    assert rows[0]["expected_cost"] == 0 and rows[0]["severity"] == "high"  # z huge, Δ 400 → high (< $500)
    assert rows[0]["deviation_pct"] is None  # undefined against a $0 baseline
    assert len(rows[0]["top_drivers"]) == 5 and rows[0]["top_drivers"][0]["key"] == "R:7"


def test_noisy_series_without_spike_has_no_anomaly():
    vals = [1000 + (37 * i) % 200 for i in range(60)]
    assert anomaly.detect("sku", "S", None, series(vals), days(60)[30:]) == []


def test_dense_series_fills_zeros():
    s = anomaly.dense_series({D0: 1.0, D0 + dt.timedelta(days=2): 3.0}, D0, D0 + dt.timedelta(days=3))
    assert [v for _, v in s] == [1.0, 0.0, 3.0, 0.0]
