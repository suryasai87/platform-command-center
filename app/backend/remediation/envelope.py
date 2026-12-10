"""Read envelope for the app's OWN state (``pcc.*`` tables: alerts, requests, campaigns, audit).

The app store has no warehouse or synthetic copy, so a store outage answers an empty, labelled payload (HTTP 200,
``source: "synthetic"``, ``degraded_reason`` says why) — reads never 5xx. 4xx ``AppError`` (403 / 404) propagate.
"""
from __future__ import annotations

import datetime as dt
import logging
from typing import Any, Callable

from backend.core.errors import AppError
from backend.core.jsonutil import clean, iso_ts

log = logging.getLogger("pcc.workflow.envelope")


def app_read(build: Callable[[], Any], empty: Callable[[], Any], *, source: str = "lakebase") -> dict:
    try:
        data = build()
        return {"source": source, "as_of": iso_ts(dt.datetime.now(dt.timezone.utc)), "degraded_reason": None,
                "data": clean(data)}
    except AppError as exc:
        if exc.status < 500:
            raise
        reason = exc.detail
    except Exception as exc:  # noqa: BLE001 — reads never 5xx
        log.exception("app-store read failed")
        reason = f"{type(exc).__name__}: {str(exc)[:200]}"
    return {"source": "synthetic", "as_of": None,
            "degraded_reason": f"the app store (Lakebase) is unavailable — no app state can be shown: {reason}",
            "data": clean(empty())}
