"""``/api/genie/*`` — space info + ask (READ-ONLY; errors are labelled answers, never 5xx)."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.core.errors import BadRequest
from backend.core.identity import User, require_roles
from backend.genie import service

router = APIRouter(prefix="/api/genie", tags=["genie"])
signed_in = require_roles()


class AskBody(BaseModel):
    question: str = Field(max_length=service.MAX_QUESTION)
    conversation_id: str | None = Field(default=None, max_length=128)


@router.get("/space")
def space(_: User = Depends(signed_in)) -> dict:
    """``data: {available, space_id, title, sample_questions, url, reason}`` (source ``live`` — the Genie API)."""
    try:
        info = service.space_info()
    except Exception as exc:
        info = {"available": False, "space_id": None, "title": None, "sample_questions": service.DEFAULT_QUESTIONS,
                "url": None, "reason": f"{type(exc).__name__}: {str(exc)[:200]}"}
    return {"source": "live", "as_of": None, "degraded_reason": None if info.get("available") else info.get("reason"),
            "data": info}


@router.post("/ask")
def ask(body: AskBody, _: User = Depends(signed_in)) -> dict:
    """``{conversation_id, message_id, status, text, sql, columns, rows (≤ 500), suggested_questions, …}``."""
    question = " ".join((body.question or "").split())
    if not question:
        raise BadRequest("question is required", code="question_required")
    return service.ask(question, body.conversation_id or None)


@router.get("/conversations/{conversation_id}/messages/{message_id}")
def message(conversation_id: str, message_id: str, _: User = Depends(signed_in)) -> dict:
    """Check again on an answer that was still running when ``/ask`` timed out."""
    return service.resume(conversation_id, message_id)
