"""SQL warehouse client — Statement Execution API with named parameters.

* ``wait_timeout`` must be 5–50 s: we wait up to 50 s server-side with ``on_wait_timeout=CONTINUE`` and keep
  polling until the caller's overall deadline, then cancel.
* Values are always bound as named parameters (``:name``); user input is never interpolated into SQL.
  ``LIMIT`` cannot be a parameter — callers inline a validated ``int``.
* ``data_array`` values arrive as strings and are coerced with the manifest's type names; large INLINE
  results arrive in chunks.
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import math
import time
from typing import Any

from backend.core.config import get_settings, workspace_client

log = logging.getLogger("pcc.warehouse")

_INT = {"INT", "LONG", "SHORT", "BYTE", "INTEGER", "BIGINT", "SMALLINT", "TINYINT"}
_FLOAT = {"DOUBLE", "FLOAT", "DECIMAL", "REAL", "NUMERIC"}


class WarehouseError(RuntimeError):
    """kind: ``not_configured`` | ``not_found`` (table/schema missing) | ``permission`` | ``timeout`` | ``failed``."""

    def __init__(self, message: str, kind: str = "failed") -> None:
        super().__init__(message)
        self.kind = kind

    @property
    def transient(self) -> bool:
        return self.kind in ("timeout", "failed")


def _classify(message: str) -> str:
    m = message.upper()
    if any(k in m for k in ("TABLE_OR_VIEW_NOT_FOUND", "SCHEMA_NOT_FOUND", "CATALOG_NOT_FOUND", "UNRESOLVED_COLUMN",
                            "DOES NOT EXIST", "CANNOT BE FOUND")):
        return "not_found"
    if any(k in m for k in ("PERMISSION_DENIED", "INSUFFICIENT_PERMISSIONS", "USER DOES NOT HAVE", "NOT AUTHORIZED")):
        return "permission"
    return "failed"


def _param(name: str, value: Any):
    from databricks.sdk.service.sql import StatementParameterListItem

    if value is None:
        return StatementParameterListItem(name=name, value=None, type="STRING")
    if isinstance(value, bool):
        return StatementParameterListItem(name=name, value="true" if value else "false", type="BOOLEAN")
    if isinstance(value, int):
        return StatementParameterListItem(name=name, value=str(value), type="BIGINT")
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return StatementParameterListItem(name=name, value=None, type="DOUBLE")
        return StatementParameterListItem(name=name, value=repr(value), type="DOUBLE")
    if isinstance(value, dt.datetime):
        v = value.astimezone(dt.timezone.utc).replace(tzinfo=None) if value.tzinfo else value
        return StatementParameterListItem(name=name, value=v.isoformat(sep=" "), type="TIMESTAMP")
    if isinstance(value, dt.date):
        return StatementParameterListItem(name=name, value=value.isoformat(), type="DATE")
    if isinstance(value, (list, tuple, set, dict)):
        raise WarehouseError(f"parameter {name!r}: collections are not supported — expand them into named parameters")
    return StatementParameterListItem(name=name, value=str(value), type="STRING")


def _coerce(raw: Any, type_name: str) -> Any:
    if raw is None:
        return None
    try:
        if type_name in _INT:
            return int(float(raw))
        if type_name in _FLOAT:
            v = float(raw)
            return None if math.isnan(v) or math.isinf(v) else v
        if type_name == "BOOLEAN":
            return str(raw).lower() in ("true", "1")
        if type_name in ("ARRAY", "MAP", "STRUCT"):
            return json.loads(raw)
    except (TypeError, ValueError):
        return None
    return raw


def query(sql: str, params: dict[str, Any] | None = None, timeout_s: int = 50) -> list[dict]:
    """Run one statement and return typed rows. Raises WarehouseError on any failure."""
    from databricks.sdk.service.sql import Disposition, ExecuteStatementRequestOnWaitTimeout, Format, StatementState

    warehouse_id = get_settings().warehouse_id
    if not warehouse_id:
        raise WarehouseError("PCC_WAREHOUSE_ID is not configured", kind="not_configured")
    w = workspace_client()
    wait = max(5, min(50, int(timeout_s)))
    try:
        resp = w.statement_execution.execute_statement(
            warehouse_id=warehouse_id, statement=sql,
            parameters=[_param(k, v) for k, v in (params or {}).items()] or None,
            wait_timeout=f"{wait}s", on_wait_timeout=ExecuteStatementRequestOnWaitTimeout.CONTINUE,
            format=Format.JSON_ARRAY, disposition=Disposition.INLINE)
    except WarehouseError:
        raise
    except Exception as exc:  # noqa: BLE001 — SDK/HTTP errors
        msg = f"{type(exc).__name__}: {str(exc)[:300]}"
        raise WarehouseError(f"warehouse request failed: {msg}", kind=_classify(msg)) from exc

    deadline = time.monotonic() + max(timeout_s, wait)
    while resp.status and resp.status.state in (StatementState.PENDING, StatementState.RUNNING):
        if time.monotonic() > deadline:
            try:
                w.statement_execution.cancel_execution(resp.statement_id)
            except Exception:  # noqa: BLE001
                log.debug("cancel failed", exc_info=True)
            raise WarehouseError(f"statement exceeded {timeout_s}s", kind="timeout")
        time.sleep(0.5)
        resp = w.statement_execution.get_statement(resp.statement_id)

    state = resp.status.state if resp.status else None
    if state != StatementState.SUCCEEDED:
        err = getattr(getattr(resp.status, "error", None), "message", None) or str(state)
        raise WarehouseError(f"warehouse statement {getattr(state, 'value', state)}: {err[:400]}", kind=_classify(err))

    cols = list(resp.manifest.schema.columns or []) if resp.manifest and resp.manifest.schema else []
    names = [c.name for c in cols]
    types = [str(getattr(c.type_name, "value", c.type_name) or "STRING").upper() for c in cols]
    data = list((resp.result.data_array if resp.result else None) or [])
    chunk = resp.result.next_chunk_index if resp.result else None
    while chunk is not None:
        part = w.statement_execution.get_statement_result_chunk_n(resp.statement_id, chunk)
        data.extend(part.data_array or [])
        chunk = part.next_chunk_index
    return [{names[i]: _coerce(v, types[i]) for i, v in enumerate(row)} for row in data]


def execute(sql: str, params: dict[str, Any] | None = None, timeout_s: int = 120) -> None:
    """Run a statement for its side effect (DML/DDL)."""
    query(sql, params, timeout_s=timeout_s)


def ping() -> float:
    t0 = time.perf_counter()
    query("SELECT 1 AS ok", timeout_s=30)
    return (time.perf_counter() - t0) * 1000.0
