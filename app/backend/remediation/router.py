"""``/api/remediation/*`` (contracts/api.md → Remediation). GETs never 5xx; writes keep 400 → 503 → 403 → 409."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.core.identity import User, get_user
from backend.remediation import catalogue as cat
from backend.remediation import context, service
from backend.remediation.envelope import app_read

router = APIRouter(prefix="/api/remediation", tags=["remediation"])


class PreviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_type: str
    params: dict = Field(default_factory=dict)


class CreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    origin_type: str = "manual"
    origin_id: str | None = Field(default=None, max_length=300)
    action_type: str
    params: dict = Field(default_factory=dict)
    reason: str = Field(max_length=4000)


class ApproveBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=4000)
    break_glass: bool = False


class ReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(max_length=4000)


class ExecuteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(max_length=4000)


class ReviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject_type: str = Field(max_length=100)
    subject_id: str = Field(max_length=300)
    queue: str
    note: str = Field(max_length=4000)


class CloseReviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    outcome: str = Field(max_length=2000)
    note: str | None = Field(default=None, max_length=4000)


# ---------------------------------------------------------------------------------------------- reads

@router.get("/actions")
def actions() -> dict:
    def build() -> dict:
        led = context.scope_context().ledger
        items = cat.catalogue(led.types_present() if led.usable else set())
        from backend.core.config import get_settings

        mode = get_settings().execution_mode
        return {"items": items, "total": len(items), "execution_mode": mode,
                "ledger": {"usable": led.usable, "source": led.source, "objects": len(led.rows), "error": led.error}}

    return app_read(build, lambda: {"items": cat.catalogue(set()), "total": len(cat.ACTIONS)}, source="live")


@router.get("/requests")
def list_requests(status: str | None = None, mine: bool = False, awaiting_me: bool = False, domain: str | None = None,
                  q: str | None = None, limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0),
                  user: User = Depends(get_user)) -> dict:
    return app_read(lambda: service.list_requests(user=user, status=status, mine=mine, awaiting_me=awaiting_me,
                                                  domain=domain, q=q, limit=limit, offset=offset),
                    lambda: {"items": [], "total": 0, "facets": {}})


@router.get("/requests/{request_id}")
def request_detail(request_id: str, user: User = Depends(get_user)) -> dict:
    return app_read(lambda: service.detail(request_id, user),
                    lambda: {"request": None, "approvals": [], "execution_log": [], "audit": [], "can": {},
                             "approval_rule": None})


@router.get("/reviews")
def reviews(status: str | None = None, queue: str | None = None) -> dict:
    return app_read(lambda: {"items": service.list_reviews(status=status, queue=queue)}, lambda: {"items": []})


# ---------------------------------------------------------------------------------------------- writes

@router.post("/preview")
def preview(body: PreviewBody, user: User = Depends(get_user)) -> dict:
    """The canonical plan for an action (no request is created, nothing is written)."""
    return service.preview(body.action_type, body.params, user=user)


@router.post("/requests")
def create(body: CreateBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.create_request(user, origin_type=body.origin_type, origin_id=body.origin_id,
                                  action_type=body.action_type, params=body.params, reason=body.reason, request=request)


@router.post("/requests/{request_id}/approve")
def approve(request_id: str, body: ApproveBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.approve(request_id, user, reason=body.reason, break_glass=body.break_glass, request=request)


@router.post("/requests/{request_id}/reject")
def reject(request_id: str, body: ReasonBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.reject(request_id, user, reason=body.reason, request=request)


@router.post("/requests/{request_id}/cancel")
def cancel(request_id: str, body: ReasonBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.cancel(request_id, user, reason=body.reason, request=request)


@router.post("/requests/{request_id}/execute/preview")
def execute_preview(request_id: str, request: Request, user: User = Depends(get_user)) -> dict:
    return service.execute_preview(request_id, user, request=request)


@router.post("/requests/{request_id}/execute")
def execute(request_id: str, body: ExecuteBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.execute(request_id, user, token=body.token, request=request)


@router.post("/requests/{request_id}/rollback")
def rollback(request_id: str, body: ReasonBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.rollback(request_id, user, reason=body.reason, request=request)


@router.post("/reviews")
def open_review(body: ReviewBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.open_review(user, subject_type=body.subject_type, subject_id=body.subject_id, queue=body.queue,
                               note=body.note, request=request)


@router.post("/reviews/{review_id}/close")
def close_review(review_id: str, body: CloseReviewBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.close_review(review_id, user, outcome=body.outcome, note=body.note, request=request)
