"""Cost anomaly detection — robust z-score against a trailing 28-day median / MAD (pure Python).

For every scope series (workspace, product, sku, resource, identity) and every evaluated day d:
    window      = the 28 days before d (missing days = $0 — no spend is a real observation)
    expected    = median(window)
    mad         = median(|window − expected|)
    scale       = max(1.4826 · mad, 1.2533 · mean(|window − expected|), 1 % of expected, $1)
    z           = (actual − expected) / scale
Only spend INCREASES are anomalies (actual > expected). Severity needs both the z threshold and the $ increase
(contracts/data_contract.md → cost_anomalies):
    critical  z ≥ 6   and Δ ≥ $500
    high      z ≥ 4.5 and Δ ≥ $200
    medium    z ≥ 3.5 and Δ ≥ $50
The scale floor keeps a perfectly flat history (MAD = 0) from producing an infinite z; the $ thresholds keep
small-dollar noise out. top_drivers = up to 5 child keys with the largest Δ$ on that day (same method per child).
"""
from __future__ import annotations

import datetime as dt
import hashlib
from typing import Iterable, Mapping, Optional, Sequence

WINDOW_DAYS = 28
SEVERITY_RULES = (  # (severity, min z, min Δ$) — checked in order
    ("critical", 6.0, 500.0),
    ("high", 4.5, 200.0),
    ("medium", 3.5, 50.0),
)
SCOPE_TYPES = ("workspace", "product", "sku", "resource", "identity")


def median(xs: Sequence[float]) -> float:
    s = sorted(xs)
    n = len(s)
    if n == 0:
        return 0.0
    mid = n // 2
    return float(s[mid]) if n % 2 else (float(s[mid - 1]) + float(s[mid])) / 2.0


def robust_stats(window: Sequence[float]) -> tuple[float, float, float]:
    """(expected=median, mad, scale) of a trailing window."""
    med = median(window)
    dev = [abs(x - med) for x in window]
    mad = median(dev)
    mean_ad = (sum(dev) / len(dev)) if dev else 0.0
    scale = max(1.4826 * mad, 1.2533 * mean_ad, 0.01 * abs(med), 1.0)
    return med, mad, scale


def robust_z(actual: float, window: Sequence[float]) -> tuple[float, float, float]:
    """(z, expected, mad)."""
    med, mad, scale = robust_stats(window)
    return (actual - med) / scale, med, mad


def severity(z: float, delta: float) -> Optional[str]:
    for sev, min_z, min_delta in SEVERITY_RULES:
        if z >= min_z and delta >= min_delta:
            return sev
    return None


def anomaly_id(scope_type: str, scope_key: str, usage_date: dt.date) -> str:
    return hashlib.sha1(f"{scope_type}|{scope_key}|{usage_date.isoformat()}".encode()).hexdigest()


def dense_series(points: Mapping[dt.date, float], start: dt.date, end: dt.date) -> list[tuple[dt.date, float]]:
    """Daily series start..end inclusive, missing days = 0."""
    out = []
    d = start
    while d <= end:
        out.append((d, float(points.get(d, 0.0))))
        d += dt.timedelta(days=1)
    return out


def child_deltas(children: Mapping[str, Mapping[dt.date, float]], day: dt.date) -> list[tuple[str, float, float, float]]:
    """[(child_key, actual, expected, delta)] for one day, expected = trailing-28-day median of the child."""
    out = []
    start = day - dt.timedelta(days=WINDOW_DAYS)
    for key, pts in children.items():
        actual = float(pts.get(day, 0.0))
        window = [float(pts.get(start + dt.timedelta(days=i), 0.0)) for i in range(WINDOW_DAYS)]
        expected = median(window)
        out.append((key, actual, expected, actual - expected))
    out.sort(key=lambda t: t[3], reverse=True)
    return out


def detect(scope_type: str, scope_key: str, scope_label: Optional[str], points: Mapping[dt.date, float],
           eval_days: Iterable[dt.date], children: Optional[Mapping[str, Mapping[dt.date, float]]] = None,
           child_labels: Optional[Mapping[str, str]] = None, child_kind: Optional[str] = None,
           max_drivers: int = 5) -> list[dict]:
    """Anomaly rows (contract columns, minus detected_at/collected_at) for one scope series."""
    rows = []
    for day in eval_days:
        start = day - dt.timedelta(days=WINDOW_DAYS)
        window = [float(points.get(start + dt.timedelta(days=i), 0.0)) for i in range(WINDOW_DAYS)]
        actual = float(points.get(day, 0.0))
        z, expected, mad = robust_z(actual, window)
        delta = actual - expected
        if delta <= 0:
            continue
        sev = severity(z, delta)
        if sev is None:
            continue
        drivers = []
        if children:
            for key, c_actual, c_expected, c_delta in child_deltas(children, day)[:max_drivers]:
                if c_delta <= 0:
                    break
                drivers.append({"key": key, "label": (child_labels or {}).get(key, key), "kind": child_kind,
                                "actual": round(c_actual, 2), "expected": round(c_expected, 2),
                                "delta": round(c_delta, 2)})
        rows.append({
            "anomaly_id": anomaly_id(scope_type, scope_key, day),
            "usage_date": day,
            "scope_type": scope_type,
            "scope_key": scope_key,
            "scope_label": scope_label or scope_key,
            "actual_cost": round(actual, 4),
            "expected_cost": round(expected, 4),
            "mad": round(mad, 4),
            "z_score": round(z, 3),
            "deviation_pct": round(100.0 * delta / expected, 2) if expected > 0 else None,
            "severity": sev,
            "top_drivers": drivers,
        })
    return rows
