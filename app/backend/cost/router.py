"""Cost API (``contracts/api.md`` → "Executive overview → /api/overview/cost" and "Cost").

Reads: any signed-in user; the read envelope; never 5xx (``reader.safe_read`` + ``common.anchored``).
Writes: ``[fin]`` (finops_admin or platform_admin) through ``core.writes`` — 400 → 503 → 403 → 404/409, audited.
"""
from __future__ import annotations

import datetime as dt
from typing import Any, Callable

from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import Response

from backend.core import reader
from backend.core.identity import User, get_user, require_roles
from backend.cost import budgets, chargeback, exports, mappings, recs, views
from backend.cost import dims as D
from backend.cost.basis import BASIS_LEGEND
from backend.cost.common import anchored

router = APIRouter(prefix="/api", tags=["cost"])
signed_in = require_roles()


def _read(build: Callable[[dt.date], tuple[Any, Any, Any]], empty: Callable[[], Any]) -> dict:
    return reader.safe_read(lambda: anchored(build), empty)


def _query_lists(request: Request) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in request.query_params.multi_items():
        out.setdefault(k, []).append(v)
    return out


def _empty_list(**extra: Any) -> Callable[[], dict]:
    return lambda: {"items": [], "total": 0, **extra}


# ---------------------------------------------------------------------------------------------- overview

def _empty_overview() -> dict:
    return {"mtd": None, "mtd_list": None, "discount": None, "prev_period": None, "projected_month_end": None,
            "budgets": {"count": None, "breached": None, "at_risk": None}, "anomalies_open": None,
            "savings_potential": None, "top_recs": [], "by_product": [], "trend_30d": [],
            "cloud_infra": {"status": "unknown", "integration_required": views.CLOUD_INFRA_DEFAULT}}


@router.get("/overview/cost")
def overview_cost(_: User = Depends(signed_in)) -> dict:
    """Executive cost KPIs: MTD billed vs last month, list, discount, projection (estimate), budgets, anomalies,
    savings potential (estimate), top recs, by product, 30-day trend, cloud infra coverage."""
    return _read(lambda t: views.overview(t, 30), _empty_overview)


@router.get("/cost/overview")
def cost_overview(days: int = Query(30), _: User = Depends(signed_in)) -> dict:
    """The overview + by_workspace, top_resources, top_identities, basis_legend."""
    return _read(lambda t: views.overview(t, days, extended=True),
                 lambda: {**_empty_overview(), "by_workspace": [], "top_resources": [], "top_identities": [],
                          "basis_legend": BASIS_LEGEND})


@router.get("/cost/dimensions")
def dimensions(_: User = Depends(signed_in)) -> dict:
    """The explorer dimensions (group_by / filter names) and the special keys."""
    return {"source": "live", "as_of": None, "degraded_reason": None,
            "data": {"items": [{"name": d.name, "title": d.title, "tag": d.tag,
                                "workspace_mapping": d.workspace_mapping} for d in D.DIMENSIONS.values()],
                     "null_token": D.NONE_TOKEN, "other_key": D.OTHER_KEY, "unattributed_key": D.UNATTRIBUTED_KEY,
                     "basis_legend": BASIS_LEGEND}}


# ---------------------------------------------------------------------------------------------- explorer

@router.get("/cost/explore")
def explore(request: Request, group_by: str = Query("product"), from_: str | None = Query(None, alias="from"),
            to: str | None = Query(None), grain: str = Query("day"), basis: str = Query("billed"),
            limit: int | None = Query(None), top: int | None = Query(None), _: User = Depends(signed_in)) -> dict:
    """Any dimension × dimension filters (``?product=SQL&workspace=…``, repeated or comma-separated; ``__none__`` =
    unattributed) × time grain; rows + top-N series + "__other__" + unattributed share."""
    filters = D.parse_filters(_query_lists(request))
    D.dim(group_by)
    return _read(lambda t: views.explore(t, group_by=group_by, frm=from_, to=to, grain=grain, basis=basis,
                                         filters=filters, limit=limit, top=top),
                 lambda: {"group_by": group_by, "rows": [], "series": [], "series_keys": [],
                          "total": {"billed_cost": None, "list_cost": None},
                          "unattributed": {"billed_cost": None, "share_pct": None}})


@router.get("/cost/resources/{resource_type}/{resource_id:path}")
def resource(resource_type: str, resource_id: str, _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.resource_detail(t, resource_type, resource_id),
                 lambda: {"inventory": None, "utilization": None, "trend": [], "by_identity": [], "recs": [],
                          "alerts": []})


@router.get("/cost/queries")
def queries(warehouse_id: str | None = None, executed_by: str | None = None, workspace_id: str | None = None,
            q: str | None = None, limit: int | None = Query(None), offset: int | None = Query(None),
            _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.queries(warehouse_id=warehouse_id, executed_by=executed_by, workspace_id=workspace_id,
                                         q=q, limit=limit, offset=offset), _empty_list(basis="list"))


@router.get("/cost/jobs")
def jobs(q: str | None = None, compute_kind: str | None = None, failed_only: bool = False,
         workspace_id: str | None = None, sort: str | None = None, limit: int | None = Query(None),
         offset: int | None = Query(None), _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.jobs(q=q, compute_kind=compute_kind, failed_only=failed_only, workspace_id=workspace_id,
                                      sort=sort, limit=limit, offset=offset), _empty_list())


@router.get("/cost/inventory")
def inventory(resource_type: str | None = None, idle: bool = False, q: str | None = None,
              workspace_id: str | None = None, state: str | None = None, sort: str | None = None,
              limit: int | None = Query(None), offset: int | None = Query(None), _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.inventory(resource_type=resource_type, idle=idle, q=q, workspace_id=workspace_id,
                                           state=state, sort=sort, limit=limit, offset=offset), _empty_list())


@router.get("/cost/anomalies")
def anomalies(severity: str | None = None, scope_type: str | None = None, since: str | None = None,
              limit: int | None = Query(None), offset: int | None = Query(None), _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.anomalies(t, severity=severity, scope_type=scope_type, since=since, limit=limit,
                                           offset=offset), _empty_list())


@router.get("/cost/provisioning")
def provisioning(unusual: bool | None = None, since: str | None = None, actor: str | None = None,
                 resource_type: str | None = None, limit: int | None = Query(None), offset: int | None = Query(None),
                 _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.provisioning(t, unusual=unusual, since=since, actor=actor, resource_type=resource_type,
                                              limit=limit, offset=offset), _empty_list())


@router.get("/cost/hourly")
def hourly(hours: int = Query(72), workspace_id: str | None = None, product: str | None = None,
           _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.hourly(hours=hours, workspace_id=workspace_id, product=product),
                 _empty_list(series=[]))


@router.get("/cost/forecast")
def forecast(scope_type: str = Query("total"), scope_key: str | None = None, _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: views.forecast(t, scope_type=scope_type, scope_key=scope_key),
                 lambda: {"series": [], "month_to_date": None, "projected_month_end": None, "method": None})


# ---------------------------------------------------------------------------------------------- budgets

@router.get("/cost/budgets")
def list_budgets(include_inactive: bool = False, _: User = Depends(signed_in)) -> dict:
    """Budgets with live status (spent MTD billed, projected month end estimate, thresholds, breach date, state)."""
    return _read(lambda t: budgets.view(t, include_inactive), _empty_list(summary={}))


@router.post("/cost/budgets")
def create_budget(body: budgets.BudgetCreate, request: Request, user: User = Depends(get_user)) -> dict:
    return budgets.create(body, user, request)


@router.put("/cost/budgets/{budget_id}")
def update_budget(budget_id: str, body: budgets.BudgetUpdate, request: Request, user: User = Depends(get_user)) -> dict:
    return budgets.update(budget_id, body, user, request)


@router.delete("/cost/budgets/{budget_id}")
def delete_budget(budget_id: str, request: Request, body: budgets.BudgetDelete = Body(...),
                  user: User = Depends(get_user)) -> dict:
    return budgets.delete(budget_id, body, user, request)


# ---------------------------------------------------------------------------------------------- optimisation

@router.get("/cost/optimization")
def optimization(rec_type: str | None = None, severity: str | None = None, status: str | None = None,
                 q: str | None = None, workspace_id: str | None = None, resource_type: str | None = None,
                 limit: int | None = Query(None), offset: int | None = Query(None), _: User = Depends(signed_in)) -> dict:
    def build(_t: dt.date):
        data, res = recs.view(rec_type=rec_type, severity=severity, status=status, q=q, limit=limit, offset=offset,
                              workspace_id=workspace_id, resource_type=resource_type)
        return data, res, res

    return _read(build, _empty_list(total_est_monthly_savings=None))


@router.post("/cost/optimization/{rec_id}/state")
def rec_state(rec_id: str, body: recs.RecStateBody, request: Request, user: User = Depends(get_user)) -> dict:
    return recs.set_state(rec_id, body, user, request)


# ---------------------------------------------------------------------------------------------- chargeback + labour

@router.get("/cost/chargeback")
def chargeback_view(dimension: str = Query("business_unit"), month: str | None = None,
                    allocation: str = Query("direct"), labour: bool = False, _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: chargeback.chargeback(t, dimension=dimension, month=month, allocation=allocation,
                                                 labour=labour),
                 lambda: {"rows": [], "unattributed_billed": None, "method": None, "month": month})


@router.get("/cost/chargeback/export")
def chargeback_export(request: Request, format: str = Query("csv"), dimension: str = Query("business_unit"),
                      month: str | None = None, allocation: str = Query("direct"), labour: bool = False,
                      user: User = Depends(get_user)) -> Response:
    """CSV download of the chargeback view, logged in ``pcc.export_log`` + the audit chain (503 if it cannot be
    logged — every export is evidence)."""
    from backend.core.errors import BadRequest

    if format != "csv":
        raise BadRequest("format must be csv", code="bad_format")
    if dimension not in chargeback.DIMENSIONS:
        raise BadRequest(f"dimension must be one of {', '.join(chargeback.DIMENSIONS)}", code="bad_dimension")
    if allocation not in chargeback.ALLOCATIONS:
        raise BadRequest("allocation must be direct or proportional", code="bad_allocation")
    env = _read(lambda t: chargeback.chargeback(t, dimension=dimension, month=month, allocation=allocation,
                                                labour=labour),
                lambda: {"rows": [], "unattributed_billed": None, "method": "unavailable", "month": month or "",
                         "dimension": dimension, "allocation": allocation})
    data = env["data"]
    body = chargeback.to_csv({**data, "rows": data.get("rows") or []}) if data.get("rows") is not None else ""
    body = (f"# source: {env['source']} as of {env['as_of']}"
            + (f" — {env['degraded_reason']}" if env.get("degraded_reason") else "") + "\n" + body)
    filters = {"dimension": dimension, "month": data.get("month"), "allocation": allocation, "labour": labour,
               "source": env["source"]}
    export_id = chargeback.log_export(user, "cost.chargeback", filters, len(data.get("rows") or []), request)
    name = f"chargeback_{dimension}_{data.get('month') or 'month'}_{allocation}.csv"
    return Response(body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Export-Id": export_id})


@router.post("/cost/exports")
def log_export(body: exports.ExportBody, request: Request, user: User = Depends(get_user)) -> dict:
    """Record a client-built CSV export in pcc.export_log + the audit chain (viewer allowed)."""
    return exports.record(body, user, request)


@router.get("/cost/labor")
def labor(month: str | None = None, _: User = Depends(signed_in)) -> dict:
    return _read(lambda t: chargeback.labor(t, month),
                 lambda: {"rows": [], "total": None, "basis": "estimate", "method": chargeback.LABOR_METHOD,
                          "support_effort": {"status": "not_available",
                                             "integration_required": chargeback.SUPPORT_DEFAULT}})


# ---------------------------------------------------------------------------------------------- mappings + rate cards

@router.get("/cost/mappings")
def get_mappings(_: User = Depends(signed_in)) -> dict:
    return mappings.list_mappings()


@router.put("/cost/mappings")
def put_mappings(body: mappings.MappingsBody, request: Request, user: User = Depends(get_user)) -> dict:
    return mappings.put_mappings(body, user, request)


@router.get("/cost/rate-cards")
def get_rate_cards(_: User = Depends(signed_in)) -> dict:
    return mappings.list_rate_cards()


@router.put("/cost/rate-cards/{role}")
def put_rate_card(role: str, body: mappings.RateCardBody, request: Request, user: User = Depends(get_user)) -> dict:
    return mappings.put_rate_card(role, body, user, request)
