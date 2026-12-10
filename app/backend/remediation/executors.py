"""Executors (contracts/actions.md): ``app_sp`` (in-process SDK calls as the app service principal),
``privileged_job`` (``jobs run-now`` of the break-glass executor job + polling + ``get-run-output``) and ``dry_run``
(records the exact calls as "would execute" with the CLI equivalent — nothing is called)."""
from __future__ import annotations

import json
import logging
import time
from typing import Any

from backend.core import config
from backend.core.config import get_settings
from backend.core.errors import StoreUnavailable
from backend.remediation.planner import cli_for

log = logging.getLogger("pcc.remediation.executors")
MAX_RESPONSE_CHARS = 8000


def _trim(obj: Any) -> Any:
    text = json.dumps(obj, default=str)
    if len(text) <= MAX_RESPONSE_CHARS:
        return obj
    return {"truncated": True, "preview": text[:MAX_RESPONSE_CHARS]}


def _error_status(exc: Exception) -> int:
    for attr in ("status_code", "http_status_code"):
        v = getattr(exc, attr, None)
        if isinstance(v, int):
            return v
    name = type(exc).__name__
    return {"NotFound": 404, "ResourceDoesNotExist": 404, "PermissionDenied": 403, "Unauthenticated": 401,
            "BadRequest": 400, "InvalidParameterValue": 400, "ResourceConflict": 409, "AlreadyExists": 409,
            "TooManyRequests": 429, "DeadlineExceeded": 504, "InternalError": 500, "TemporarilyUnavailable": 503}.get(name, 500)


def run_calls(calls: list[dict]) -> tuple[bool, list[dict]]:
    """Execute ``calls`` in order as the app service principal; stop at the first failure. → (ok, steps)."""
    api = config.workspace_client().api_client
    steps: list[dict] = []
    for i, c in enumerate(calls):
        t0 = time.perf_counter()
        try:
            resp = api.do(c["method"], c["path"], body=c.get("body"), query=c.get("query"))
            steps.append({"step": f"call {i + 1}/{len(calls)}", "method": c["method"], "path": c["path"],
                          "body": c.get("body"), "status_code": 200, "response": _trim(resp if resp is not None else {}),
                          "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
        except Exception as exc:  # noqa: BLE001 — recorded, then the request fails
            steps.append({"step": f"call {i + 1}/{len(calls)}", "method": c["method"], "path": c["path"],
                          "body": c.get("body"), "status_code": _error_status(exc),
                          "response": {"error": type(exc).__name__, "message": " ".join(str(exc).split())[:1000],
                                       "error_code": getattr(exc, "error_code", None)},
                          "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
            return False, steps
    return True, steps


def dry_run_steps(calls: list[dict]) -> list[dict]:
    return [{"step": "would_execute", "method": c["method"], "path": c["path"], "body": c.get("body"),
             "status_code": None, "response": {"dry_run": True, "message": "Dry-run — no change made", "cli": cli_for(c)},
             "latency_ms": None} for c in calls]


# ---------------------------------------------------------------------------------------------- privileged job

def executor_job_id() -> str:
    jid = get_settings().executor_job_id
    if not jid:
        raise StoreUnavailable("the break-glass executor job is not configured (PCC_EXECUTOR_JOB_ID)",
                               code="executor_not_configured")
    return jid


def trigger_job(request_id: str, token: str) -> int:
    """``POST /api/2.2/jobs/run-now`` with ``{request_id, token}`` (idempotency token = request id)."""
    res = config.workspace_client().api_client.do(
        "POST", "/api/2.2/jobs/run-now",
        body={"job_id": int(executor_job_id()), "job_parameters": {"request_id": request_id, "token": token},
              "idempotency_token": f"pcc-exec-{request_id}"[:64]})
    run_id = (res or {}).get("run_id")
    if not run_id:
        raise RuntimeError(f"run-now returned no run_id: {res}")
    return int(run_id)


TERMINAL_LIFE_CYCLE = ("TERMINATED", "SKIPPED", "INTERNAL_ERROR")


def job_run(run_id: int | str) -> dict:
    """``{terminal, ok, state, message, task_run_id, url, output}`` — ``output`` = the notebook's exit JSON when the
    run is terminal (``get-run-output`` of the task run)."""
    api = config.workspace_client().api_client
    run = api.do("GET", "/api/2.2/jobs/runs/get", query={"run_id": int(run_id)}) or {}
    state = run.get("state") or {}
    status = run.get("status") or {}
    life = state.get("life_cycle_state") or status.get("state")
    result_state = state.get("result_state") or (status.get("termination_details") or {}).get("code")
    terminal = life in TERMINAL_LIFE_CYCLE or status.get("state") == "TERMINATED"
    tasks = run.get("tasks") or []
    task_run_id = tasks[0].get("run_id") if tasks else run_id
    out = {"terminal": bool(terminal), "state": life, "result_state": result_state,
           "message": state.get("state_message") or (status.get("termination_details") or {}).get("message"),
           "task_run_id": task_run_id, "url": run.get("run_page_url"), "output": None}
    if terminal:
        try:
            ro = api.do("GET", "/api/2.2/jobs/runs/get-output", query={"run_id": int(task_run_id)}) or {}
            raw = (ro.get("notebook_output") or {}).get("result")
            out["output"] = json.loads(raw) if raw else None
            if ro.get("error"):
                out["error"] = ro.get("error")
                out["error_trace"] = (ro.get("error_trace") or "")[-2000:]
        except Exception as exc:  # noqa: BLE001
            out["output_error"] = f"{type(exc).__name__}: {str(exc)[:300]}"
    out["ok"] = bool(terminal and isinstance(out.get("output"), dict) and out["output"].get("ok") is True)
    return out
