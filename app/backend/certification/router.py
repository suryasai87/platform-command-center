"""``/api/certifications/*`` (contracts/api.md → Certification)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from backend.core.identity import User, get_user
from backend.certification import service
from backend.remediation.envelope import app_read

router = APIRouter(prefix="/api/certifications", tags=["certification"])


class CreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=300)
    scope: dict = Field(default_factory=dict)
    due_at: str | None = None
    reviewer: str | None = Field(default=None, max_length=300)


class DecideBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str
    comment: str | None = Field(default=None, max_length=4000)


class OptionalReasonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str | None = Field(default=None, max_length=4000)


class BulkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_ids: list[str] = Field(default_factory=list)
    decision: str
    comment: str | None = Field(default=None, max_length=4000)


@router.get("")
def campaigns() -> dict:
    return app_read(service.list_campaigns, lambda: {"items": [], "total": 0})


@router.get("/{campaign_id}")
def campaign(campaign_id: str, decision: str | None = None, q: str | None = None,
             limit: int = Query(1000, ge=1, le=2000), offset: int = Query(0, ge=0)) -> dict:
    return app_read(lambda: service.get_campaign(campaign_id, decision=decision, q=q, limit=limit, offset=offset),
                    lambda: {"campaign": None, "items": [], "progress": {}})


@router.post("")
def create(body: CreateBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.create_campaign(user, name=body.name, scope=body.scope, due_at=body.due_at, reviewer=body.reviewer,
                                   request=request)


@router.post("/{campaign_id}/activate")
def activate(campaign_id: str, request: Request, body: OptionalReasonBody | None = None,
             user: User = Depends(get_user)) -> dict:
    return service.activate(campaign_id, user, reason=(body.reason if body else None), request=request)


@router.post("/{campaign_id}/close")
def close(campaign_id: str, request: Request, body: OptionalReasonBody | None = None,
          user: User = Depends(get_user)) -> dict:
    return service.close(campaign_id, user, reason=(body.reason if body else None), request=request)


@router.post("/{campaign_id}/items/{item_id}/decide")
def decide(campaign_id: str, item_id: str, body: DecideBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.decide(campaign_id, item_id, user, decision=body.decision, comment=body.comment, request=request)


@router.post("/{campaign_id}/bulk-decide")
def bulk_decide(campaign_id: str, body: BulkBody, request: Request, user: User = Depends(get_user)) -> dict:
    return service.bulk_decide(campaign_id, body.item_ids, user, decision=body.decision, comment=body.comment,
                               request=request)
