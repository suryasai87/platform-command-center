"""Budgets — ``pcc.budget`` CRUD (``[fin]``, versioned, audited) + live status against billed spend.

Status of a monthly budget (``status``):

* ``spent_mtd``            billed — Σ cost_daily.billed_cost this month for the budget's scope;
* ``projected_month_end``  estimate — ``projection.project`` (MTD + forecast remainder for that scope);
* ``pct_spent`` / ``pct_projected`` — of ``amount_usd``;
* ``thresholds_crossed``   the budget's thresholds (% of amount) already reached by billed spend;
* ``projected_breach_date`` first day the cumulative actual-then-forecast path reaches the amount (in the past
  when already breached, null when the projection stays below it);
* ``state``                ``breached`` (billed ≥ amount) · ``at_risk`` (projection ≥ amount) · ``ok``.

Scopes: ``account`` (everything) · ``workspace`` (workspace id) · ``product`` (billing_origin_product) ·
``business_unit`` / ``team`` (tag + ``pcc.cost_mapping`` overlay, as in the explorer) · ``tag``
(``"<dimension>=<value>"``, dimension one of business_unit, department, team, environment, project, cost_center).
"""
from __future__ import annotations

import datetime as dt
import re
from collections import defaultdict
from typing import Any, Mapping

from pydantic import BaseModel, Field

from backend.core import audit, reader, writes
from backend.core.errors import BadRequest, Conflict, NotFound
from backend.core.identity import is_email, normalise_email
from backend.core.jsonutil import clean, loads, parse_date
from backend.core.reader import ReadResult
from backend.cost import engine, store
from backend.cost import mappings as mapping_mod
from backend.cost.basis import BUDGET_COLUMNS, pct, rnd
from backend.cost.common import month_end, month_start, prev_month_start, with_notes
from backend.cost.dims import TAG_DIMS, Mappings
from backend.cost.projection import Projection, data_cut, project

FIN = ("finops_admin",)
SCOPES = ("account", "workspace", "business_unit", "team", "product", "tag")
DEFAULT_THRESHOLDS = [50, 80, 100]
COLUMNS = ("budget_id", "name", "scope_type", "scope_value", "period", "amount_usd", "thresholds", "owner_email",
           "created_by", "created_at", "active", "version", "updated_at")
_PRODUCT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_ .-]{0,99}$")


# ---------------------------------------------------------------------------------------------- scope rules

def scope_dimension(scope_type: str, scope_value: str | None) -> tuple[str | None, str | None]:
    """→ (explorer dimension, key) for a budget scope; ``(None, None)`` for the account."""
    if scope_type == "account":
        return None, None
    if scope_type == "tag":
        dim_name, _, value = (scope_value or "").partition("=")
        return dim_name.strip(), value.strip()
    return scope_type, scope_value


def validate_scope(scope_type: str, scope_value: str | None) -> str | None:
    if scope_type not in SCOPES:
        raise BadRequest(f"scope_type must be one of {', '.join(SCOPES)}", code="bad_scope")
    value = (scope_value or "").strip() or None
    if scope_type == "account":
        return None
    if value is None:
        raise BadRequest(f"scope_value is required for scope_type {scope_type}", code="bad_scope")
    if len(value) > 200:
        raise BadRequest("scope_value is too long (max 200)", code="bad_scope")
    if scope_type == "workspace" and not value.isdigit():
        raise BadRequest("a workspace budget's scope_value is the workspace id (digits)", code="bad_scope")
    if scope_type == "product":
        if not _PRODUCT_RE.match(value):
            raise BadRequest("a product budget's scope_value is a billing_origin_product (e.g. SQL, JOBS)",
                             code="bad_scope")
        value = value.upper()
    if scope_type == "tag":
        dim_name, sep, tag_value = value.partition("=")
        if not sep or dim_name.strip() not in TAG_DIMS or not tag_value.strip():
            raise BadRequest(f"a tag budget's scope_value is '<dimension>=<value>' with dimension one of "
                             f"{', '.join(TAG_DIMS)} (e.g. project=claims)", code="bad_scope")
        value = f"{dim_name.strip()}={tag_value.strip()}"
    return value


def validate_thresholds(values: list[float] | None) -> list[float]:
    if values is None:
        return list(DEFAULT_THRESHOLDS)
    if not 1 <= len(values) <= 10:
        raise BadRequest("thresholds: 1–10 percentages of the amount", code="bad_thresholds")
    out = []
    for v in values:
        try:
            f = float(v)
        except (TypeError, ValueError):
            raise BadRequest("thresholds must be numbers", code="bad_thresholds") from None
        if not 1 <= f <= 1000:
            raise BadRequest("each threshold is a percentage between 1 and 1000", code="bad_thresholds")
        out.append(int(f) if f.is_integer() else round(f, 2))
    if len(set(out)) != len(out):
        raise BadRequest("thresholds must be unique", code="bad_thresholds")
    return sorted(out)


# ---------------------------------------------------------------------------------------------- reads

def list_budgets(include_inactive: bool = False) -> store.AppRead:
    """Active budgets come from the shared overlay read (``store.cost_state``); deleted ones need their own read."""
    if include_inactive:
        return store.app_read("budget", f"SELECT {', '.join(COLUMNS)} FROM budget ORDER BY lower(name), budget_id")
    read = store.state_part("budget")
    read.rows = sorted(({k: r.get(k) for k in COLUMNS} for r in read.rows),
                       key=lambda r: (str(r.get("name") or "").lower(), r.get("budget_id") or ""))
    return read


def _normalise(row: Mapping[str, Any]) -> dict:
    out = clean(dict(row))
    out["thresholds"] = loads(out.get("thresholds"), out.get("thresholds")) or list(DEFAULT_THRESHOLDS)
    out["amount_usd"] = rnd(out.get("amount_usd"))
    return out


def _series_by_day(res: ReadResult, key_col: str | None = None) -> dict[Any, dict[dt.date, float]]:
    out: dict[Any, dict[dt.date, float]] = defaultdict(lambda: defaultdict(float))
    for r in res.rows:
        d = parse_date(r.get("bucket"))
        if d is None or r.get("billed_cost") is None:
            continue
        out[r.get(key_col) if key_col else None][d] += float(r["billed_cost"])
    return out


def _forecast_by_day(res: ReadResult) -> tuple[dict[tuple[str, str], dict[dt.date, float]], dict[tuple[str, str], str]]:
    fc: dict[tuple[str, str], dict[dt.date, float]] = defaultdict(dict)
    methods: dict[tuple[str, str], str] = {}
    for r in res.rows:
        d = parse_date(r.get("forecast_date"))
        if d is None or r.get("forecast_cost") is None:
            continue
        key = ("total", "*") if r.get("scope_type") == "total" else (r.get("scope_type"), r.get("scope_key"))
        fc[key][d] = float(r["forecast_cost"])
        if r.get("method"):
            methods[key] = r["method"]
    return fc, methods


def history_start(today: dt.date) -> dt.date:
    """Start of the daily window every projection needs (previous month + the 28-day share window)."""
    return min(prev_month_start(today), today - dt.timedelta(days=35))


def product_daily(today: dt.date) -> ReadResult:
    """billed by day × product over ``history_start .. today`` — also the account series (sum over products)."""
    return engine.aggregate(["product"], since=history_start(today), until=today, by_date=True)


def read_forecasts(today: dt.date) -> ReadResult:
    """Every total / workspace / product forecast row of the month (one read, no dependency on the budgets)."""
    return reader.read_table("cost_forecast",
                             columns=["scope_type", "scope_key", "forecast_date", "forecast_cost", "method", "collected_at"],
                             where={"scope_type": ["total", "workspace", "product"]},
                             since=("forecast_date", month_start(today)), until=("forecast_date", month_end(today)))


def workspace_daily(today: dt.date) -> ReadResult:
    """billed by day × workspace over ``history_start .. today`` (workspace budgets + the by-workspace view)."""
    return engine.aggregate(["workspace"], since=history_start(today), until=today, by_date=True)


def static_fetchers(today: dt.date) -> dict[str, Any]:
    """Reads every budget status needs whatever the budgets are — run them in the view's first parallel stage."""
    return {"base": lambda: product_daily(today), "forecasts": lambda: read_forecasts(today),
            "dim:workspace": lambda: workspace_daily(today)}


def account_projection(today: dt.date, base: ReadResult, forecasts: ReadResult) -> tuple[Projection, dt.date]:
    """The account's month-end projection (same rule as an account budget)."""
    total = _series_by_day(base).get(None, {})
    fc, methods = _forecast_by_day(forecasts)
    cut = data_cut(total, today)
    return project(total, today, forecast=fc.get(("total", "*")), forecast_method=methods.get(("total", "*")),
                   cut=cut), cut


def dynamic_fetchers(budgets: list[dict], today: dt.date, mappings: Mappings) -> dict[str, Any]:
    """Reads only some budgets need: business_unit / team / tag scopes (one aggregate per dimension)."""
    by_dim: dict[str, set[str]] = defaultdict(set)
    for b in budgets:
        dim_name, key = scope_dimension(b["scope_type"], b.get("scope_value"))
        if dim_name and key and dim_name not in ("product", "workspace"):
            by_dim[dim_name].add(key)
    lo = history_start(today)
    return {f"dim:{dn}": (lambda dn=dn, ks=sorted(keys): engine.aggregate(
        [dn], since=lo, until=today, by_date=True, filters={dn: ks}, mappings=mappings)) for dn, keys in by_dim.items()}


def statuses_from(budgets: list[dict], today: dt.date, got: Mapping[str, Any]) -> tuple[dict[str, dict], list[ReadResult]]:
    """Pure: ``{budget_id: status}`` from the results of ``static_fetchers`` + ``dynamic_fetchers`` (+ the ReadResults used)."""
    base: ReadResult = got["base"]
    forecast: ReadResult = got["forecasts"]
    used: list[ReadResult] = [base, forecast] + [v for k, v in got.items() if k.startswith("dim:")]
    product_series = _series_by_day(base, "product")
    total: dict[dt.date, float] = defaultdict(float)
    for series in product_series.values():
        for d, v in series.items():
            total[d] += v
    cut = data_cut(total, today)
    fc, methods = _forecast_by_day(forecast)
    dim_series = {k[4:]: _series_by_day(v, k[4:]) for k, v in got.items() if k.startswith("dim:")}
    dim_series["product"] = product_series
    total_fc, total_method = fc.get(("total", "*")), methods.get(("total", "*"))
    out: dict[str, dict] = {}
    for b in budgets:
        dim_name, key = scope_dimension(b["scope_type"], b.get("scope_value"))
        if dim_name is None:
            proj = project(total, today, forecast=total_fc, forecast_method=total_method, cut=cut)
        else:
            actual = dim_series.get(dim_name, {}).get(key, {})
            own = fc.get((dim_name, key)) if dim_name in ("workspace", "product") else None
            proj = project(actual, today, forecast=own, forecast_method=methods.get((dim_name, key)),
                           total_actual=total, total_forecast=total_fc, total_method=total_method, cut=cut)
        out[b["budget_id"]] = status_of(b, proj, today)
    return out, used


def compute_statuses(budgets: list[dict], today: dt.date, mappings: Mappings,
                     got: Mapping[str, Any] | None = None) -> tuple[dict[str, dict], list[ReadResult]]:
    """``{budget_id: status}`` + every ReadResult used. ``got`` = results of ``static_fetchers`` already read."""
    if not budgets:
        return {}, []
    have = dict(got or {})
    fns = {k: f for k, f in {**static_fetchers(today), **dynamic_fetchers(budgets, today, mappings)}.items()
           if k not in have}
    have.update(reader.parallel(fns, max_workers=10) if fns else {})
    return statuses_from(budgets, today, have)


def status_of(budget: Mapping[str, Any], proj: Projection, today: dt.date) -> dict:
    amount = float(budget.get("amount_usd") or 0.0)
    spent, projected = proj.mtd, proj.projected
    pct_spent = pct(spent, amount) if amount > 0 else None
    thresholds = loads(budget.get("thresholds"), budget.get("thresholds")) or DEFAULT_THRESHOLDS
    crossed = [t for t in thresholds if amount > 0 and spent >= amount * float(t) / 100.0]
    if (amount > 0 and spent >= amount) or (amount == 0 and spent > 0):
        state = "breached"
    elif amount > 0 and projected >= amount:
        state = "at_risk"
    else:
        state = "ok"
    breach = proj.breach_date(amount) if (state != "ok" and amount >= 0) else None
    return {
        "month": month_start(today).isoformat()[:7], "spent_mtd": rnd(spent), "projected_month_end": rnd(projected),
        "pct_spent": pct_spent, "pct_projected": pct(projected, amount) if amount > 0 else None,
        "thresholds_crossed": crossed, "projected_breach_date": breach.isoformat() if breach else None,
        "state": state, "method": proj.method, "data_through": proj.cut.isoformat(), "basis": dict(BUDGET_COLUMNS),
    }


def summary(active: list[dict], statuses: Mapping[str, dict], ok: bool, estate_mtd: float | None = None) -> dict:
    """Budget counts + the ESTATE budget (account-scope budgets only — summing every scope would double count).

    ``estate_amount_usd`` = Σ amount of active account budgets (null when there is none); ``estate_spent_mtd`` =
    billed month to date of the whole estate; ``estate_pct_spent`` of the two."""
    if not ok:
        return {"count": None, "breached": None, "at_risk": None, "estate_budgets": None, "estate_amount_usd": None,
                "estate_spent_mtd": rnd(estate_mtd), "estate_pct_spent": None, "estate_state": None}
    account = [b for b in active if b.get("scope_type") == "account"]
    amount = sum(float(b.get("amount_usd") or 0) for b in account) if account else None
    if estate_mtd is None and account:
        st = statuses.get(account[0]["budget_id"]) or {}
        estate_mtd = st.get("spent_mtd")
    states = [statuses.get(b["budget_id"], {}).get("state") for b in account]
    worst = next((s for s in ("breached", "at_risk", "ok") if s in states), None)
    return {"count": len(active), "breached": sum(1 for s in statuses.values() if s["state"] == "breached"),
            "at_risk": sum(1 for s in statuses.values() if s["state"] == "at_risk"),
            "estate_budgets": len(account), "estate_amount_usd": rnd(amount),
            "estate_spent_mtd": rnd(estate_mtd) if account or estate_mtd is not None else None,
            "estate_pct_spent": pct(estate_mtd, amount) if amount else None, "estate_state": worst,
            "basis": {"estate_spent_mtd": "billed"}}


def with_status(budgets: list[dict], statuses: Mapping[str, dict]) -> list[dict]:
    out = []
    for b in budgets:
        st = statuses.get(b["budget_id"])
        item = dict(b)
        item["status"] = st
        if st:
            item.update({k: st[k] for k in ("spent_mtd", "projected_month_end", "pct_spent", "pct_projected",
                                            "thresholds_crossed", "projected_breach_date", "state", "method",
                                            "data_through")})
        out.append(item)
    return out


def view(today: dt.date, include_inactive: bool = False) -> tuple[dict, ReadResult, ReadResult]:
    """``GET /api/cost/budgets`` body: items with live status + a summary (one parallel stage of reads)."""
    got = reader.parallel({"budgets": lambda: list_budgets(include_inactive),
                           "mappings": mapping_mod.current, **static_fetchers(today)}, max_workers=10)
    read = got.pop("budgets")
    m, mread = got.pop("mappings")
    budgets = [_normalise(r) for r in read.rows]
    active = [b for b in budgets if b.get("active")]
    statuses, used = compute_statuses(active, today, m, got)
    items = with_status(budgets, statuses)
    base = got["base"]
    total = _series_by_day(base).get(None, {})
    ms = month_start(today)
    estate_mtd = sum(v for d, v in total.items() if ms <= d <= today)
    summary_ = summary(active, statuses, read.ok, estate_mtd)
    res = with_notes(reader.combine(base, *used), store.notes(read, mread))
    data = {"items": items, "total": len(items), "summary": summary_, "column_basis": dict(BUDGET_COLUMNS),
            "scope_types": list(SCOPES), "store": {"ok": read.ok, "error": read.error}}
    return data, res, base


# ---------------------------------------------------------------------------------------------- writes

class BudgetCreate(BaseModel):
    name: str = Field(max_length=200)
    scope_type: str
    scope_value: str | None = None
    amount_usd: float
    thresholds: list[float] | None = None
    owner_email: str | None = None
    reason: str | None = Field(default=None, max_length=1000)


class BudgetUpdate(BaseModel):
    version: int
    name: str | None = Field(default=None, max_length=200)
    scope_type: str | None = None
    scope_value: str | None = None
    amount_usd: float | None = None
    thresholds: list[float] | None = None
    owner_email: str | None = None
    reason: str | None = Field(default=None, max_length=1000)


class BudgetDelete(BaseModel):
    reason: str = Field(max_length=1000)
    version: int | None = None


def _name(value: str) -> str:
    name = " ".join((value or "").split())
    if not 1 <= len(name) <= 120:
        raise BadRequest("name is required (1–120 characters)", code="bad_name")
    return name


def _amount(value: float) -> float:
    try:
        f = float(value)
    except (TypeError, ValueError):
        raise BadRequest("amount_usd must be a number", code="bad_amount") from None
    if not 0 < f <= 1_000_000_000:
        raise BadRequest("amount_usd must be > 0 and ≤ 1,000,000,000", code="bad_amount")
    return round(f, 2)


def _owner(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    email = normalise_email(value)
    if not is_email(email):
        raise BadRequest("owner_email must be an email address", code="bad_owner")
    return email


def _row(conn: Any, budget_id: str, lock: bool = True) -> dict | None:
    cur = conn.execute(f"SELECT {', '.join(COLUMNS)} FROM budget WHERE budget_id = %s" + (" FOR UPDATE" if lock else ""),
                       (budget_id,))
    r = cur.fetchone()
    return _normalise(dict(zip(COLUMNS, r))) if r else None


def _name_taken(conn: Any, name: str, exclude_id: str | None = None) -> bool:
    r = conn.execute("SELECT budget_id FROM budget WHERE active AND lower(name) = lower(%s) AND budget_id <> %s",
                     (name, exclude_id or "")).fetchone()
    return r is not None


def _try_status(budget: dict) -> dict:
    """Live status for a just-written budget (best effort — a read problem never fails the write)."""
    from backend.cost.common import anchored

    def build(today: dt.date) -> tuple[dict, ReadResult, ReadResult]:
        dim_name, _ = scope_dimension(budget["scope_type"], budget.get("scope_value"))
        m = mapping_mod.current()[0] if dim_name in TAG_DIMS else Mappings()   # the overlay only matters for tags
        statuses, used = compute_statuses([budget], today, m)
        return statuses, reader.combine(*used), used[0]

    try:
        statuses, _ = anchored(build)
        return with_status([budget], statuses)[0]
    except Exception:
        return {**budget, "status": None}


def create(body: BudgetCreate, user: Any, request: Any = None) -> dict:
    from psycopg.types.json import Jsonb

    name = _name(body.name)
    scope_value = validate_scope(body.scope_type, body.scope_value)
    amount = _amount(body.amount_usd)
    thresholds = validate_thresholds(body.thresholds)
    owner = _owner(body.owner_email)
    writes.guard_write(user, roles=FIN)
    with writes.transaction() as conn:
        if _name_taken(conn, name):
            raise Conflict(f"an active budget named {name!r} already exists", code="duplicate_name")
        r = conn.execute(
            "INSERT INTO budget (name, scope_type, scope_value, amount_usd, thresholds, owner_email, created_by) "
            "VALUES (%s, %s, %s, %s, %s, %s, %s) RETURNING budget_id",
            (name, body.scope_type, scope_value, amount, Jsonb(thresholds), owner, user.email)).fetchone()
        row = _row(conn, r[0], lock=False)
        audit.record(user.email, "budget.create", "budget", r[0],
                     {"reason": (body.reason or "").strip() or None, "after": _audit_view(row)}, request=request, conn=conn)
    store.invalidate()
    return _try_status(row)  # type: ignore[arg-type]


def _audit_view(row: dict | None) -> dict | None:
    if row is None:
        return None
    return {k: row.get(k) for k in ("name", "scope_type", "scope_value", "amount_usd", "thresholds", "owner_email",
                                    "active", "version")}


def update(budget_id: str, body: BudgetUpdate, user: Any, request: Any = None) -> dict:
    from psycopg.types.json import Jsonb

    changes: dict[str, Any] = {}
    if body.name is not None:
        changes["name"] = _name(body.name)
    if body.amount_usd is not None:
        changes["amount_usd"] = _amount(body.amount_usd)
    if body.thresholds is not None:
        changes["thresholds"] = validate_thresholds(body.thresholds)
    if "owner_email" in body.model_fields_set:
        changes["owner_email"] = _owner(body.owner_email)
    scope_change = body.scope_type is not None or "scope_value" in body.model_fields_set
    writes.guard_write(user, roles=FIN)
    with writes.transaction() as conn:
        row = _row(conn, budget_id)
        if row is None:
            raise NotFound(f"budget {budget_id} not found", code="not_found")
        if not row["active"]:
            raise Conflict("this budget was deleted", code="inactive")
        if int(row["version"]) != int(body.version):
            raise Conflict(f"budget changed since you loaded it (version {row['version']}, you sent {body.version})",
                           code="stale", extra={"version": int(row["version"])})
        if scope_change:
            st = body.scope_type or row["scope_type"]
            sv = body.scope_value if "scope_value" in body.model_fields_set else row["scope_value"]
            changes["scope_type"], changes["scope_value"] = st, validate_scope(st, sv)
        if "name" in changes and _name_taken(conn, changes["name"], budget_id):
            raise Conflict(f"an active budget named {changes['name']!r} already exists", code="duplicate_name")
        if not changes:
            raise BadRequest("nothing to change", code="no_changes")
        sets, params = [], []
        for k, v in changes.items():
            sets.append(f"{k} = %s")
            params.append(Jsonb(v) if k == "thresholds" else v)
        conn.execute(f"UPDATE budget SET {', '.join(sets)}, version = version + 1, updated_at = now() "
                     "WHERE budget_id = %s", (*params, budget_id))
        after = _row(conn, budget_id, lock=False)
        audit.record(user.email, "budget.update", "budget", budget_id,
                     {"reason": (body.reason or "").strip() or None, "before": _audit_view(row),
                      "after": _audit_view(after)}, request=request, conn=conn)
    store.invalidate()
    return _try_status(after)  # type: ignore[arg-type]


def delete(budget_id: str, body: BudgetDelete, user: Any, request: Any = None) -> dict:
    reason = (body.reason or "").strip()
    if len(reason) < 3:
        raise BadRequest("a reason (≥ 3 characters) is required", code="reason_required")
    writes.guard_write(user, roles=FIN)
    with writes.transaction() as conn:
        row = _row(conn, budget_id)
        if row is None:
            raise NotFound(f"budget {budget_id} not found", code="not_found")
        if not row["active"]:
            raise Conflict("this budget is already deleted", code="inactive")
        if body.version is not None and int(row["version"]) != int(body.version):
            raise Conflict(f"budget changed since you loaded it (version {row['version']}, you sent {body.version})",
                           code="stale", extra={"version": int(row["version"])})
        conn.execute("UPDATE budget SET active = false, version = version + 1, updated_at = now() WHERE budget_id = %s",
                     (budget_id,))
        after = _row(conn, budget_id, lock=False)
        audit.record(user.email, "budget.delete", "budget", budget_id,
                     {"reason": reason, "before": _audit_view(row), "after": _audit_view(after)},
                     request=request, conn=conn)
    store.invalidate()
    return after  # type: ignore[return-value]
