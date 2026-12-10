"""Job status (``GET /api/admin/jobs``, source ``live``) and the governed "run now" for the collect and audit jobs.

Only ``collect`` (platform_admin or finops_admin) and ``audit`` (platform_admin) can be started from the app; setup
and executor never (the executor is triggered by the remediation workflow with a signed token). Every run uses a
Jobs-API ``idempotency_token`` (client-supplied, or derived from job + actor + minute) so a double submit never
starts two runs, and the run is written to the audit chain in the same transaction as the API call.
"""
from __future__ import annotations

import concurrent.futures
import datetime as dt
import hashlib
import logging
import re
from typing import Any

from backend.core import audit, config, writes
from backend.core.config import get_settings, workspace_host
from backend.core.errors import AppError, BadRequest, Conflict, NotFound, StoreUnavailable
from backend.core.jsonutil import iso_ts

log = logging.getLogger("pcc.admin.jobs")
KEYS = ("setup", "collect", "audit", "executor")
RUNNABLE: dict[str, tuple[str, ...]] = {"collect": ("platform_admin", "finops_admin"), "audit": ("platform_admin",)}
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_pool = concurrent.futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="pcc-jobs")
TIMEOUT_S = 8.0


def job_ids() -> dict[str, str | None]:
    s = get_settings()
    return {"setup": s.setup_job_id, "collect": s.collect_job_id, "audit": s.audit_job_id, "executor": s.executor_job_id}


def _api():
    return config.workspace_client().api_client


def _job_url(job_id: Any, run_id: Any = None) -> str | None:
    if not job_id:
        return None
    host = workspace_host()
    if not host:
        return None
    return f"{host}/jobs/{job_id}" + (f"/runs/{run_id}" if run_id else "")


def _ms(v: Any) -> str | None:
    try:
        return iso_ts(dt.datetime.fromtimestamp(int(v) / 1000, tz=dt.timezone.utc)) if v else None
    except (TypeError, ValueError, OverflowError):
        return None


def _one(key: str, job_id: str | None) -> dict:
    s = get_settings()
    item: dict[str, Any] = {"key": key, "job_id": job_id, "name": f"{s.app_name}-{key}", "schedule": None,
                            "timezone": None, "paused": None, "last_run": None, "url": _job_url(job_id),
                            "runnable": key in RUNNABLE, "run_roles": list(RUNNABLE.get(key, ())), "error": None}
    if not job_id:
        item["error"] = "job id not configured for this deployment"
        return item
    api = _api()
    try:
        job = api.do("GET", "/api/2.2/jobs/get", query={"job_id": int(job_id)}) or {}
        st = job.get("settings") or {}
        item["name"] = st.get("name") or item["name"]
        sched = st.get("schedule") or {}
        item["schedule"] = sched.get("quartz_cron_expression")
        item["timezone"] = sched.get("timezone_id")
        item["paused"] = (sched.get("pause_status") == "PAUSED") if sched else None
    except Exception as exc:  # noqa: BLE001 — one job's error never fails the panel
        item["error"] = f"job unavailable: {type(exc).__name__}: {str(exc)[:160]}"
    try:
        runs = (api.do("GET", "/api/2.2/jobs/runs/list", query={"job_id": int(job_id), "limit": 1}) or {}).get("runs") or []
        if runs:
            r = runs[0]
            state = r.get("state") or r.get("status") or {}
            start, end = r.get("start_time"), r.get("end_time")
            dur = r.get("run_duration") or r.get("execution_duration")
            if not dur and start and end:
                dur = int(end) - int(start)
            item["last_run"] = {"run_id": r.get("run_id"), "state": state.get("life_cycle_state") or state.get("state"),
                                "result": state.get("result_state") or (state.get("termination_details") or {}).get("code"),
                                "started_at": _ms(start), "duration_s": round(int(dur) / 1000, 1) if dur else None,
                                "url": r.get("run_page_url") or _job_url(job_id, r.get("run_id"))}
    except Exception as exc:  # noqa: BLE001
        item["error"] = item["error"] or f"runs unavailable: {type(exc).__name__}: {str(exc)[:160]}"
    return item


def status() -> tuple[dict, str | None]:
    ids = job_ids()
    futures = {k: _pool.submit(_one, k, ids[k]) for k in KEYS}
    items = []
    for k in KEYS:
        try:
            items.append(futures[k].result(timeout=TIMEOUT_S))
        except Exception as exc:  # noqa: BLE001
            items.append({"key": k, "job_id": ids[k], "name": None, "schedule": None, "paused": None, "last_run": None,
                          "url": _job_url(ids[k]), "runnable": k in RUNNABLE, "error": f"timed out ({type(exc).__name__})"})
    errors = [f"{i['key']}: {i['error']}" for i in items if i.get("error")]
    return {"items": items, "total": len(items)}, ("; ".join(errors) or None)


def _token(key: str, actor: str, supplied: str | None) -> str:
    if supplied:
        return supplied
    minute = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d%H%M")
    return "pcc-" + hashlib.sha256(f"{key}|{actor}|{minute}".encode()).hexdigest()[:40]


def run_now(key: str, user: Any, idempotency_token: str | None, reason: str | None, request: Any) -> dict:
    """400 (unknown / not runnable / bad token) → 503 (kiosk, store, job not configured) → 403 (role) → 409 (already
    running) → start the run + audit it in one transaction."""
    if key not in KEYS:
        raise NotFound(f"unknown job {key!r} (one of {', '.join(KEYS)})", code="unknown_job")
    if key not in RUNNABLE:
        raise BadRequest(f"the {key} job cannot be started from the app (only collect and audit)", code="not_runnable")
    tok = (idempotency_token or "").strip() or None
    if tok and not TOKEN_RE.match(tok):
        raise BadRequest("idempotency_token must be 8–64 characters of [A-Za-z0-9_-]", code="invalid_token")
    why = " ".join((reason or "").split()) or None
    if why and len(why) > 500:
        raise BadRequest("reason is limited to 500 characters", code="reason_too_long")
    writes.require_writable()
    writes.require_store()
    job_id = job_ids()[key]
    if not job_id:
        raise StoreUnavailable(f"the {key} job id is not configured for this deployment", code="not_configured")
    writes.guard_write(user, roles=RUNNABLE[key])
    api = _api()
    try:
        active = (api.do("GET", "/api/2.2/jobs/runs/list", query={"job_id": int(job_id), "active_only": "true",
                                                                  "limit": 1}) or {}).get("runs") or []
    except Exception as exc:  # noqa: BLE001
        raise StoreUnavailable(f"the Jobs API is unavailable: {type(exc).__name__}: {str(exc)[:160]}",
                               code="job_unavailable") from exc
    if active:
        r = active[0]
        raise Conflict(f"the {key} job is already running (run {r.get('run_id')})", code="already_running",
                       extra={"run_id": r.get("run_id"), "url": r.get("run_page_url") or _job_url(job_id, r.get("run_id"))})
    token = _token(key, user.email, tok)
    with writes.transaction() as conn:
        try:
            resp = api.do("POST", "/api/2.2/jobs/run-now", body={"job_id": int(job_id), "idempotency_token": token}) or {}
        except AppError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise StoreUnavailable(f"run-now failed: {type(exc).__name__}: {str(exc)[:200]}", code="job_unavailable") from exc
        run_id = resp.get("run_id")
        if not run_id:
            raise StoreUnavailable("run-now returned no run id", code="job_unavailable")
        url = _job_url(job_id, run_id)
        audit.record(user.email, "job.run", "job", key, {"job_id": str(job_id), "run_id": run_id,
                                                         "idempotency_token": token, "reason": why},
                     request=request, conn=conn)
    return {"key": key, "job_id": str(job_id), "run_id": run_id, "url": url, "idempotency_token": token}
