"""Cost basis vocabulary — every number the cost API returns says what it is (CLAUDE.md honesty rules).

* **billed**    — ``system.billing.cost.effective_cost`` (after negotiated discounts) — the authoritative number.
* **list**      — ``system.billing.cost.list_cost``.
* **estimate**  — computed by us (forecasts, savings, labour, idle cost) — always with its ``method``.
* **allocated** — shared cost spread by a chargeback rule — always with the rule text as ``method``.

KPI values travel as ``money(amount, basis, method)`` → ``{"amount", "basis", "method"}``; table columns are named
``billed_cost`` / ``list_cost`` / ``est_*`` / ``allocated_*`` and every table response carries ``column_basis``
(``{column: basis}``) so the UI can badge each column.
"""
from __future__ import annotations

import math
from typing import Any

BASES = ("billed", "list", "estimate", "allocated")

BILLED_METHOD = "system.billing.cost effective_cost (after negotiated discounts)"
LIST_METHOD = "system.billing.cost list_cost"

BASIS_LEGEND = [
    {"basis": "billed", "meaning": "system.billing.cost effective_cost — what Databricks bills after negotiated "
                                   "discounts; the authoritative number"},
    {"basis": "list", "meaning": "system.billing.cost list_cost — list price before discounts"},
    {"basis": "estimate", "meaning": "computed by the Command Center (forecast, savings, labour, idle cost) — always "
                                     "shown with its method"},
    {"basis": "allocated", "meaning": "shared or unattributed cost spread by a chargeback rule — always shown with "
                                      "the rule"},
]


def rnd(value: Any, digits: int = 2) -> float | None:
    """Round a money amount (None / NaN / inf → None)."""
    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    if math.isnan(f) or math.isinf(f):
        return None
    return round(f, digits)


def money(amount: Any, basis: str, method: str | None = None) -> dict:
    """``{"amount", "basis", "method"}`` — the contract's KPI money value."""
    if basis not in BASES:
        raise ValueError(f"unknown cost basis {basis!r}")
    return {"amount": rnd(amount), "basis": basis, "method": method}


def pct(part: Any, whole: Any, digits: int = 2) -> float | None:
    """``part / whole × 100`` (None when not computable)."""
    try:
        p, w = float(part or 0.0), float(whole or 0.0)
    except (TypeError, ValueError):
        return None
    if w == 0:
        return None
    return round(p / w * 100.0, digits)


def delta_pct(current: Any, previous: Any) -> float | None:
    """Percent change previous → current (None when there is no previous spend)."""
    try:
        c, p = float(current or 0.0), float(previous or 0.0)
    except (TypeError, ValueError):
        return None
    if p == 0:
        return None
    return round((c - p) / abs(p) * 100.0, 2)


# column → basis maps for the table responses (``column_basis``)
EXPLORE_COLUMNS = {"billed_cost": "billed", "list_cost": "list", "delta_pct_vs_prev": "billed", "share_pct": "billed"}
FORECAST_COLUMNS = {"actual_cost": "billed", "forecast_cost": "estimate", "p10": "estimate", "p90": "estimate",
                    "month_to_date": "billed", "projected_month_end": "estimate"}
QUERY_COLUMNS = {"attributed_list_cost": "list"}
JOB_COLUMNS = {"billed_cost": "billed", "failed_run_cost": "estimate"}
INVENTORY_COLUMNS = {"billed_cost_30d": "billed"}
ANOMALY_COLUMNS = {"actual_cost": "billed", "expected_cost": "estimate", "mad": "estimate"}
REC_COLUMNS = {"est_monthly_savings": "estimate"}
PROVISIONING_COLUMNS = {"est_hourly_cost": "estimate"}
HOURLY_COLUMNS = {"billed_cost": "billed", "list_cost": "list"}
BUDGET_COLUMNS = {"spent_mtd": "billed", "projected_month_end": "estimate"}
CHARGEBACK_COLUMNS = {"direct_billed": "billed", "allocated_shared": "allocated", "total": "allocated",
                      "labour_estimate": "estimate"}
LABOR_COLUMNS = {"estimate": "estimate", "rate": "estimate"}
