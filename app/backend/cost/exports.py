"""``POST /api/cost/exports`` — record a CSV the UI built client-side (explorer, provisioning, inventory, jobs,
labour …) in ``pcc.export_log`` + the audit chain. Every export is evidence; any signed-in user may export what they
can read (viewer allowed). Server-built exports (``/api/cost/chargeback/export``) log themselves."""
from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, Field

from backend.core.errors import BadRequest
from backend.core.jsonutil import iso_ts
from backend.cost.chargeback import log_export

_KIND_RE = re.compile(r"^cost(\.[a-z0-9_-]{1,40}){1,3}$")
MAX_FILTERS_BYTES = 16_000
MAX_ROWS = 10_000_000


class ExportBody(BaseModel):
    kind: str = Field(max_length=120)
    filters: dict[str, Any] = Field(default_factory=dict)
    row_count: int


def record(body: ExportBody, user: Any, request: Any = None) -> dict:
    import datetime as dt

    kind = (body.kind or "").strip().lower()
    if not kind.startswith("cost."):
        kind = f"cost.{kind}"
    if not _KIND_RE.match(kind):
        raise BadRequest("kind must look like cost.<view>[.<detail>] (e.g. cost.explorer, cost.inventory)",
                         code="bad_kind")
    if not 0 <= int(body.row_count) <= MAX_ROWS:
        raise BadRequest(f"row_count must be between 0 and {MAX_ROWS}", code="bad_row_count")
    try:
        size = len(json.dumps(body.filters, default=str))
    except (TypeError, ValueError):
        raise BadRequest("filters must be JSON", code="bad_filters") from None
    if size > MAX_FILTERS_BYTES:
        raise BadRequest(f"filters are too large ({size} bytes, max {MAX_FILTERS_BYTES})", code="bad_filters")
    export_id = log_export(user, kind, json.loads(json.dumps(body.filters, default=str)), int(body.row_count), request)
    return {"export_id": export_id, "kind": kind, "row_count": int(body.row_count),
            "at": iso_ts(dt.datetime.now(dt.UTC)), "logged": True}
