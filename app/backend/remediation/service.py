"""Request lifecycle (contracts/actions.md) — the governed write boundary for every platform change.

Every write keeps the order 400 → 503 → 403 → 409, takes ``SELECT … FOR UPDATE`` on the request, writes the audit
chain in the same transaction and relies on the database for one-use / one-active guarantees:

* ``remediation_request_active_uq``  — one active request per (target_key, action_type)  → 409 ``active_request``
* ``action_token_one_use_uq``        — one execution per request (a used token)           → replay / 409
* ``approval_request_approver_uq``   — one decision per approver                           → 409
* ``approval_sod_check`` trigger     — approver ≠ requester unless policy / break-glass   (defence in depth)

Execute = re-plan (drift → ``stale`` + 409) → consume the token + ``executing`` (one transaction) → run the
executor outside the transaction → record the result (second transaction). ``privileged_job`` runs finish
asynchronously (``finalize_job``; the poller sweeps them after a restart).
"""
from __future__ import annotations

import datetime as dt
import logging
import threading
import time
from typing import Any, Callable

from psycopg.types.json import Jsonb

from backend.core import audit, lakebase, writes
from backend.core.config import get_settings
from backend.core.errors import AppError, BadRequest, Conflict, Forbidden, NotFound, StoreUnavailable
from backend.core.jsonutil import clean
from backend.remediation import catalogue as cat
from backend.remediation import context, executors, states, tokens
from backend.remediation.planner import PlanError, plan as canonical_plan

log = logging.getLogger("pcc.remediation")

ORIGINS = ("alert", "finding", "recommendation", "certification", "manual", "rollback")
MIN_REASON = 3
JOB_POLL_S = 5.0
JOB_MAX_WAIT_S = 1800.0
INTERRUPTED_AFTER_S = 600.0
BACKGROUND_FINALIZE = True      # privileged_job runs are awaited in a daemon thread (tests turn it off and finalise explicitly)

REQUEST_COLS = ("request_id", "origin_type", "origin_id", "action_type", "params", "target_key", "risk", "mode",
                "scope_reason", "plan", "plan_hash", "status", "requested_by", "requested_at", "reason", "version",
                "executed_at", "result", "rollback_of", "rolled_back_by", "stale", "updated_at", "token_jti",
                "job_run_id", "executed_by", "executor", "domain", "expires_at")
_SEL = "SELECT " + ", ".join(REQUEST_COLS) + " FROM remediation_request"


# ---------------------------------------------------------------------------------------------- roles

def domain_roles(domain: str) -> tuple[str, ...]:
    return {"security": ("security_admin",), "cost": ("finops_admin",)}.get(domain, ("security_admin", "finops_admin"))


def approver_roles(domain: str) -> tuple[str, ...]:
    return ("approver", *domain_roles(domain))


def _reason(text: str | None, what: str = "reason") -> str:
    r = " ".join((text or "").split())
    if len(r) < MIN_REASON:
        raise BadRequest(f"a {what} is required (at least {MIN_REASON} characters)", code="reason_required")
    return r[:4000]


def _plan_error(exc: Exception) -> AppError:
    if isinstance(exc, cat.ParamError):
        return BadRequest(str(exc), code="invalid_params")
    if isinstance(exc, PlanError):
        if exc.status >= 500:
            return StoreUnavailable(str(exc), code=exc.code)
        return BadRequest(str(exc), code=exc.code)
    raise exc


def make_plan(action_type: str, params: Any, *, actor: str | None, with_blast: bool = True,
              rollback_of: dict | None = None, fresh: bool = False) -> dict:
    """The canonical plan with the app's context (ledger, deny list, live state, serving facts)."""
    try:
        cat.spec(action_type)
    except cat.ParamError as exc:
        raise BadRequest(str(exc), code="invalid_action") from exc
    try:
        ctx = context.plan_context(with_facts=with_blast, rollback_of=rollback_of, fresh=fresh)
        return canonical_plan(action_type, params, actor=actor, ctx=ctx, with_blast=with_blast)
    except (cat.ParamError, PlanError) as exc:
        raise _plan_error(exc) from exc


PREVIEW_ROLES = ("security_admin", "finops_admin", "approver", "auditor")


def preview(action_type: str, params: Any, *, user: Any) -> dict:
    """Plan without writing anything. 400 (params) → 403 (the plan reads live ACLs / configs through the app SP, so
    viewers may not probe arbitrary objects)."""
    try:
        cat.validate_params(action_type, params)
    except cat.ParamError as exc:
        raise BadRequest(str(exc), code="invalid_params") from exc
    from backend.core.identity import check

    check(user, *PREVIEW_ROLES)
    return {"plan": make_plan(action_type, params, actor=user.email)}


# ---------------------------------------------------------------------------------------------- reads

def _row(conn: Any, request_id: str, *, lock: bool = False) -> dict:
    rows = lakebase.fetch_all(conn, _SEL + " WHERE request_id = %s" + (" FOR UPDATE" if lock else ""), (request_id,))
    if not rows:
        raise NotFound(f"no remediation request {request_id}", code="not_found")
    return rows[0]


def _policy(conn: Any) -> dict[str, dict]:
    rows = lakebase.fetch_all(conn, "SELECT risk, approvals_required, allow_break_glass, allow_self FROM approval_policy")
    return {r["risk"]: r for r in rows}


def _approvals(conn: Any, request_id: str) -> list[dict]:
    return lakebase.fetch_all(conn, "SELECT approval_id, request_id, approver, decision, reason, break_glass, at "
                                    "FROM approval WHERE request_id = %s ORDER BY at", (request_id,))


def public(row: dict) -> dict:
    out = clean(dict(row))
    out["dry_run_label"] = "Dry-run — no change made" if out.get("mode") == "dry_run" else None
    return out


def get_request(request_id: str) -> dict:
    return public(_load_plain(request_id))


def detail(request_id: str, user: Any) -> dict:
    """``{request, approvals, execution_log, audit, can, approval_rule}``. Lazily finalises a finished job run."""
    req = _load_plain(request_id)
    if req["status"] == "executing" and req.get("job_run_id"):
        try:
            finalize_job(request_id, wait=False)
            req = _load_plain(request_id)
        except Exception as exc:  # noqa: BLE001 — a read never fails on the finaliser
            log.info("lazy finalize failed: %s", exc)
    req = _maybe_expire(req)
    with lakebase.transaction() as conn:
        approvals = _approvals(conn, request_id)
        policy = _policy(conn)
        log_rows = lakebase.fetch_all(
            conn, "SELECT log_id, request_id, executor, step, method, path, body, status_code, response, latency_ms, at, "
                  "job_run_id FROM execution_log WHERE request_id = %s ORDER BY at, log_id", (request_id,))
    trail = audit.recent(200, subject_type="request", subject_id=request_id)
    rule = states.rule_for(req["risk"], policy)
    rule["satisfied"] = states.satisfied(req["risk"], policy, approvals)
    return {"request": public(req), "approvals": clean(approvals), "execution_log": clean(log_rows),
            "audit": clean(trail), "can": capabilities(req, user, policy, approvals), "approval_rule": rule}


def _load_plain(request_id: str) -> dict:
    rows = lakebase.app_query(_SEL + " WHERE request_id = %s", (request_id,))
    if not rows:
        raise NotFound(f"no remediation request {request_id}", code="not_found")
    return rows[0]


def capabilities(req: dict, user: Any, policy: dict, approvals: list[dict]) -> dict:
    email = (getattr(user, "email", "") or "").lower()
    domain = req.get("domain") or cat.spec(req["action_type"]).domain
    is_req = email == str(req["requested_by"]).lower()
    can_apr = bool(user) and user.can(*approver_roles(domain)) and not getattr(user, "anonymous", False)
    rule = states.rule_for(req["risk"], policy)
    decided = {str(a["approver"]).lower() for a in approvals}
    status = req["status"]
    return {
        "approve": status == "pending_approval" and can_apr and email not in decided and (
            not is_req or rule["allow_self"] or rule["allow_break_glass"]),
        "break_glass": status == "pending_approval" and can_apr and is_req and bool(rule["allow_break_glass"])
                       and not rule["allow_self"],
        "reject": status == "pending_approval" and can_apr and not is_req and email not in decided,
        "cancel": status in ("draft", "pending_approval", "approved") and (is_req or user.can("platform_admin")),
        "execute": status == "approved" and not req.get("stale") and (is_req or can_apr),
        "rollback": status == "executed" and req.get("mode") == "live" and bool((req.get("plan") or {}).get("rollback_action"))
                    and user.can(*domain_roles(domain)),
    }


def list_requests(*, user: Any, status: str | None = None, mine: bool = False, awaiting_me: bool = False,
                  domain: str | None = None, q: str | None = None, limit: int = 100, offset: int = 0) -> dict:
    clauses, params = [], []
    if status:
        sts = [x for x in status.split(",") if x in states.STATES]
        if sts:
            clauses.append("status = ANY(%s)")
            params.append(sts)
    if mine:
        clauses.append("lower(requested_by) = %s")
        params.append(user.email.lower())
    if domain in ("security", "cost"):
        clauses.append("(domain = %s OR domain = 'both')")
        params.append(domain)
    if q:
        clauses.append("(request_id ILIKE %s OR action_type ILIKE %s OR target_key ILIKE %s OR reason ILIKE %s)")
        params += [f"%{q}%"] * 4
    if awaiting_me:
        clauses.append("status = 'pending_approval' AND NOT EXISTS (SELECT 1 FROM approval a WHERE a.request_id = "
                       "remediation_request.request_id AND lower(a.approver) = %s)")
        params.append(user.email.lower())
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    limit = max(1, min(int(limit or 100), 1000))
    rows = lakebase.app_query(_SEL + where + " ORDER BY requested_at DESC LIMIT %s OFFSET %s",
                              (*params, limit, max(0, int(offset or 0))))
    total = lakebase.app_query("SELECT count(*) AS n FROM remediation_request" + where, tuple(params) or None)
    facets = lakebase.app_query("SELECT status, count(*) AS n FROM remediation_request GROUP BY status")
    items = [public(r) for r in rows]
    if awaiting_me:
        items = [r for r in items if user.can(*approver_roles(r.get("domain") or "both"))]
    for r in items:
        plan = r.pop("plan", None) or {}
        r["summary"] = (plan.get("blast_radius") or {}).get("summary")
        r["calls"] = len(plan.get("calls") or [])
    return {"items": items, "total": int(total[0]["n"]) if total else len(items),
            "facets": {"status": {f["status"]: int(f["n"]) for f in facets}}}


# ---------------------------------------------------------------------------------------------- submit

Hook = Callable[[Any, dict], None]


def create_request(user: Any, *, origin_type: str, origin_id: str | None, action_type: str, params: Any,
                   reason: str | None, request: Any = None, check_role: bool = True,
                   on_created: Hook | None = None, rollback_of: dict | None = None,
                   plan: dict | None = None) -> dict:
    """Plan + insert a request (``pending_approval``, or ``in_review`` for submit_for_review). 400 → 503 → 403 → 409."""
    if origin_type not in ORIGINS:
        raise BadRequest(f"origin_type must be one of {', '.join(ORIGINS)}", code="invalid_origin")
    why = _reason(reason)
    try:
        s = cat.spec(action_type)
    except cat.ParamError as exc:
        raise BadRequest(str(exc), code="invalid_action") from exc
    if s.rollback_only and origin_type != "rollback":
        raise BadRequest(f"{action_type} is only available as the rollback of another request", code="rollback_only")
    try:
        cat.validate_params(action_type, params)
    except cat.ParamError as exc:
        raise BadRequest(str(exc), code="invalid_params") from exc
    writes.guard_write(user, roles=domain_roles(s.domain) if check_role else ())
    p = plan or make_plan(action_type, params, actor=user.email, rollback_of=rollback_of)
    review = action_type == "submit_for_review"
    now = dt.datetime.now(dt.timezone.utc)
    with writes.transaction() as conn:
        policy = _policy(conn)
        status = "in_review" if review else "pending_approval"
        auto = (not review) and states.satisfied(p["risk"], policy, [])
        if auto:
            status = "approved"
        try:
            rows = lakebase.fetch_all(
                conn,
                "INSERT INTO remediation_request (origin_type, origin_id, action_type, params, target_key, risk, mode, "
                "scope_reason, plan, plan_hash, status, requested_by, reason, rollback_of, executor, domain, expires_at) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING request_id",
                (origin_type, origin_id, action_type, Jsonb(p["params"]), p["target_key"], p["risk"], p["mode"],
                 p["scope_reason"], Jsonb(clean(p)), p["plan_hash"], status, user.email.lower(), why,
                 (rollback_of or {}).get("request_id"), p["executor"], s.domain,
                 None if review else now + dt.timedelta(hours=states.EXPIRE_AFTER_H)))
        except AppError as exc:
            raise _active_conflict(exc, p) from exc
        except Exception as exc:  # noqa: BLE001
            from backend.core.errors import classify_store_error

            raise _active_conflict(classify_store_error(exc), p) from exc
        rid = rows[0]["request_id"]
        audit.record(user.email, "request.submit", "request", rid,
                     {"action_type": action_type, "origin_type": origin_type, "origin_id": origin_id, "risk": p["risk"],
                      "risk_reason": p["risk_reason"], "mode": p["mode"], "scope_reason": p["scope_reason"],
                      "plan_hash": p["plan_hash"], "target_key": p["target_key"], "reason": why,
                      "rollback_of": (rollback_of or {}).get("request_id"),
                      "auto_approved": auto or None}, request=request, conn=conn)
        if auto:
            audit.record("system:remediation", "request.auto_approve", "request", rid,
                         {"reason": f"approval policy for {p['risk']} risk requires 0 approvals"}, conn=conn)
        if review:
            subject_type, queue = review_routing(conn, origin_type, p["params"])
            lakebase.fetch_all(
                conn, "INSERT INTO review_item (subject_type, subject_id, queue, note, opened_by, request_id, kind) "
                      "VALUES (%s, %s, %s, %s, %s, %s, 'review') RETURNING review_id",
                (subject_type, p["params"]["subject"], queue, p["params"].get("note") or why, user.email.lower(), rid))
        row = _row(conn, rid)
        _origin_update(conn, row, "created")
        if on_created is not None:
            on_created(conn, row)
    return public(row)


FINOPS_SUBJECTS = ("recommendation", "cost_anomaly", "provisioning_event", "budget")


def review_routing(conn: Any, origin_type: str, params: dict) -> tuple[str, str]:
    """(subject_type, queue) of a submit_for_review item. Cost subjects — ``cost_anomaly:<id>``,
    ``provisioning_event:<id>``, recommendations, budgets, cost alerts — go to the FinOps queue; the rest to security."""
    subject = str(params.get("subject") or "")
    prefix = subject.split(":", 1)[0] if ":" in subject else ""
    subject_type = params.get("subject_type") or (prefix if prefix in FINOPS_SUBJECTS else None) or \
        ("recommendation" if origin_type == "recommendation" else origin_type if origin_type in ("alert", "finding") else "other")
    if params.get("queue") in ("security", "finops"):
        return subject_type, params["queue"]
    if subject_type in FINOPS_SUBJECTS or origin_type == "recommendation":
        return subject_type, "finops"
    if subject_type == "alert":
        rows = lakebase.fetch_all(conn, "SELECT category FROM alert WHERE alert_id = %s", (subject,))
        if rows and rows[0]["category"] == "cost":
            return subject_type, "finops"
    return subject_type, "security"


def _active_conflict(exc: AppError, p: dict) -> AppError:
    if isinstance(exc, Conflict) and exc.code == "duplicate":
        existing = lakebase.app_query(
            "SELECT request_id, status FROM remediation_request WHERE target_key = %s AND action_type = %s "
            "AND status IN ('draft', 'pending_approval', 'approved', 'executing') LIMIT 1", (p["target_key"], p["action_type"]))
        rid = existing[0]["request_id"] if existing else None
        return Conflict(f"an active {p['action_type']} request already exists for this target"
                        + (f" ({rid}, {existing[0]['status']})" if existing else ""),
                        code="active_request_exists", extra={"request_id": rid})
    return exc


# ---------------------------------------------------------------------------------------------- approve / reject / cancel

def approve(request_id: str, user: Any, *, reason: str | None, break_glass: bool = False, request: Any = None) -> dict:
    why = " ".join((reason or "").split())
    if break_glass and len(why) < states.BREAK_GLASS_MIN_CHARS:
        raise BadRequest(f"break-glass needs a justification of at least {states.BREAK_GLASS_MIN_CHARS} characters",
                         code="break_glass_reason")
    if not break_glass:
        why = _reason(reason)
    writes.guard_write(user)
    with writes.transaction() as conn:
        req = _row(conn, request_id, lock=True)
        domain = req.get("domain") or cat.spec(req["action_type"]).domain
        if not user.can(*approver_roles(domain)):
            raise Forbidden(f"approving a {domain} request requires the {' or '.join(approver_roles(domain))} role",
                            code="forbidden", extra={"required_roles": list(approver_roles(domain))})
        req = _expire_locked(conn, req)
        if req["status"] != "pending_approval":
            raise Conflict(f"the request is {req['status']} — only pending requests can be approved", code="invalid_state",
                           extra={"status": req["status"]})
        policy = _policy(conn)
        prior = _approvals(conn, request_id)
        decision = states.evaluate_approval(approver=user.email, requester=req["requested_by"], risk=req["risk"],
                                            break_glass=break_glass, reason=why, policy_rows=policy,
                                            prior_approvers={a["approver"] for a in prior})
        if not decision.ok:
            if decision.code == "already_decided":
                raise Conflict(decision.message, code=decision.code)
            if decision.code == "break_glass_reason":
                raise BadRequest(decision.message, code=decision.code)
            raise Forbidden(decision.message, code=decision.code)
        lakebase.fetch_all(conn, "INSERT INTO approval (request_id, approver, decision, reason, break_glass) "
                                 "VALUES (%s, %s, 'approve', %s, %s) RETURNING approval_id",
                           (request_id, user.email.lower(), why, decision.break_glass))
        approvals = _approvals(conn, request_id)
        done = states.satisfied(req["risk"], policy, approvals)
        detail = {"reason": why, "risk": req["risk"], "approvals": len(approvals), "satisfied": done,
                  "plan_hash": req["plan_hash"]}
        if decision.break_glass:
            detail["BREAK_GLASS"] = True
        audit.record(user.email, "request.approve", "request", request_id, detail, request=request, conn=conn)
        if decision.break_glass:
            rev = lakebase.fetch_all(
                conn, "INSERT INTO review_item (subject_type, subject_id, queue, note, opened_by, request_id, kind) "
                      "VALUES ('request', %s, %s, %s, %s, %s, 'break_glass') RETURNING review_id",
                (request_id, "finops" if domain == "cost" else "security",
                 f"Break-glass post-hoc review — {user.email.lower()} self-approved a {req['risk']} risk "
                 f"{req['action_type']}: {why}", "system:remediation", request_id))
            audit.record("system:remediation", "review.open", "review", rev[0]["review_id"],
                         {"kind": "break_glass", "request_id": request_id, "BREAK_GLASS": True}, conn=conn)
        if done:
            conn.execute("UPDATE remediation_request SET status = %s, version = version + 1, updated_at = now() "
                         "WHERE request_id = %s", (states.next_state("pending_approval", "approve"), request_id))
        row = _row(conn, request_id)
    return public(row)


def reject(request_id: str, user: Any, *, reason: str | None, request: Any = None) -> dict:
    why = _reason(reason)
    writes.guard_write(user)
    with writes.transaction() as conn:
        req = _row(conn, request_id, lock=True)
        domain = req.get("domain") or cat.spec(req["action_type"]).domain
        if not user.can(*approver_roles(domain)):
            raise Forbidden(f"rejecting a {domain} request requires the {' or '.join(approver_roles(domain))} role",
                            code="forbidden", extra={"required_roles": list(approver_roles(domain))})
        if user.email.lower() == str(req["requested_by"]).lower():
            raise Forbidden("the requester cancels their own request instead of rejecting it", code="self_reject")
        req = _expire_locked(conn, req)
        if req["status"] != "pending_approval":
            raise Conflict(f"the request is {req['status']} — only pending requests can be rejected", code="invalid_state")
        if any(a["approver"].lower() == user.email.lower() for a in _approvals(conn, request_id)):
            raise Conflict(f"{user.email} already decided on this request", code="already_decided")
        lakebase.fetch_all(conn, "INSERT INTO approval (request_id, approver, decision, reason) VALUES (%s, %s, 'reject', %s) "
                                 "RETURNING approval_id", (request_id, user.email.lower(), why))
        conn.execute("UPDATE remediation_request SET status = %s, version = version + 1, updated_at = now() "
                     "WHERE request_id = %s", (states.next_state("pending_approval", "reject"), request_id))
        audit.record(user.email, "request.reject", "request", request_id, {"reason": why}, request=request, conn=conn)
        row = _row(conn, request_id)
        _origin_update(conn, row, "closed")
    return public(row)


def cancel(request_id: str, user: Any, *, reason: str | None, request: Any = None) -> dict:
    why = _reason(reason)
    writes.guard_write(user)
    with writes.transaction() as conn:
        req = _row(conn, request_id, lock=True)
        if user.email.lower() != str(req["requested_by"]).lower() and not user.can("platform_admin"):
            raise Forbidden("only the requester or a platform_admin can cancel a request", code="forbidden",
                            extra={"required_roles": ["platform_admin"]})
        try:
            nxt = states.next_state(req["status"], "cancel")
        except states.IllegalTransition as exc:
            raise Conflict(str(exc), code="invalid_state", extra={"status": req["status"]}) from exc
        conn.execute("UPDATE remediation_request SET status = %s, version = version + 1, updated_at = now() "
                     "WHERE request_id = %s", (nxt, request_id))
        audit.record(user.email, "request.cancel", "request", request_id, {"reason": why, "from": req["status"]},
                     request=request, conn=conn)
        row = _row(conn, request_id)
        _origin_update(conn, row, "closed")
    return public(row)


def _expire_locked(conn: Any, req: dict) -> dict:
    exp = req.get("expires_at")
    if req["status"] == "pending_approval" and exp is not None and exp < dt.datetime.now(dt.timezone.utc):
        conn.execute("UPDATE remediation_request SET status = 'expired', version = version + 1, updated_at = now() "
                     "WHERE request_id = %s", (req["request_id"],))
        audit.record("system:remediation", "request.expire", "request", req["request_id"],
                     {"expired_at": clean(exp), "after_h": states.EXPIRE_AFTER_H}, conn=conn)
        req = _row(conn, req["request_id"])
        _origin_update(conn, req, "closed")
    return req


def _maybe_expire(req: dict) -> dict:
    exp = req.get("expires_at")
    if req["status"] != "pending_approval" or exp is None or exp >= dt.datetime.now(dt.timezone.utc):
        return req
    try:
        with writes.transaction() as conn:
            return _expire_locked(conn, _row(conn, req["request_id"], lock=True))
    except AppError:
        return req


def expire_due() -> int:
    """Poller sweep: expire pending requests older than 72 h. → count."""
    rows = lakebase.app_query("SELECT request_id FROM remediation_request WHERE status = 'pending_approval' "
                              "AND expires_at < now() LIMIT 200")
    n = 0
    for r in rows:
        try:
            with writes.transaction() as conn:
                if _expire_locked(conn, _row(conn, r["request_id"], lock=True))["status"] == "expired":
                    n += 1
        except AppError as exc:
            log.info("expire %s failed: %s", r["request_id"], exc.detail)
    return n


# ---------------------------------------------------------------------------------------------- execute

def _confirm_key() -> str:
    key = get_settings().action_confirm_key
    if not key or len(key) < tokens.MIN_KEY_LEN:
        raise StoreUnavailable("the action confirm key is not configured (secret action-confirm-key → "
                               "PCC_ACTION_CONFIRM_KEY) — execution is disabled", code="confirm_key_missing")
    return key


def _can_execute(user: Any, req: dict) -> None:
    domain = req.get("domain") or cat.spec(req["action_type"]).domain
    if user.email.lower() != str(req["requested_by"]).lower() and not user.can(*approver_roles(domain)):
        raise Forbidden("only the requester or an approver can execute this request", code="forbidden",
                        extra={"required_roles": list(approver_roles(domain))})


def _mark_stale(request_id: str, old: str, new: dict, actor: str, request: Any) -> Conflict:
    with writes.transaction() as conn:
        conn.execute("UPDATE remediation_request SET stale = true, version = version + 1, updated_at = now() "
                     "WHERE request_id = %s", (request_id,))
        audit.record(actor, "request.stale", "request", request_id,
                     {"approved_plan_hash": old, "current_plan_hash": new["plan_hash"], "mode": new["mode"],
                      "scope_reason": new["scope_reason"]}, request=request, conn=conn)
    return Conflict("the target changed since this request was planned and approved (plan drift) — the request is "
                    "marked stale; cancel it and submit a new one", code="stale",
                    extra={"approved_plan_hash": old, "current_plan_hash": new["plan_hash"], "current_plan": clean(new)})


def execute_preview(request_id: str, user: Any, *, request: Any = None) -> dict:
    """Re-plan, compare with the approved plan, mint the one-use token (TTL 600 s) and record it."""
    writes.guard_write(user)
    key = _confirm_key()
    req = _load_plain(request_id)
    _can_execute(user, req)
    if req["status"] != "approved":
        raise Conflict(f"the request is {req['status']} — only approved requests can be executed", code="invalid_state",
                       extra={"status": req["status"]})
    if req.get("stale"):
        raise Conflict("the request is stale (plan drift) — cancel it and submit a new one", code="stale")
    fresh = make_plan(req["action_type"], req["params"], actor=req["requested_by"], with_blast=True,
                      rollback_of=_rollback_origin(req), fresh=True)
    if fresh["plan_hash"] != req["plan_hash"]:
        raise _mark_stale(request_id, req["plan_hash"], fresh, user.email, request)
    token, claims = tokens.mint(key, request_id=request_id, request_version=int(req["version"]),
                                plan_hash=req["plan_hash"], actor=user.email)
    exp = dt.datetime.fromtimestamp(claims["exp"], dt.timezone.utc)
    with writes.transaction() as conn:
        lakebase.fetch_all(conn, "INSERT INTO action_token (jti, request_id, actor, plan_hash, issued_at, expires_at) "
                                 "VALUES (%s, %s, %s, %s, to_timestamp(%s), %s) RETURNING jti",
                           (claims["jti"], request_id, claims["actor"], req["plan_hash"], claims["iat"], exp))
        audit.record(user.email, "request.execute_preview", "request", request_id,
                     {"jti": claims["jti"], "expires_at": clean(exp), "mode": fresh["mode"], "plan_hash": req["plan_hash"]},
                     request=request, conn=conn)
    return {"plan": clean(fresh), "token": token, "expires_at": clean(exp), "mode": fresh["mode"],
            "dry_run_label": "Dry-run — no change made" if fresh["mode"] == "dry_run" else None}


def _rollback_origin(req: dict) -> dict | None:
    if not req.get("rollback_of"):
        return None
    rows = lakebase.app_query("SELECT request_id, executed_by, requested_by FROM remediation_request WHERE request_id = %s",
                              (req["rollback_of"],))
    return rows[0] if rows else None


def execute(request_id: str, user: Any, *, token: str | None, request: Any = None) -> dict:
    """Consume the token and execute. Replay of the same (used) token → the recorded request (200)."""
    if not token or not isinstance(token, str):
        raise BadRequest("a confirm token from execute/preview is required", code="token_required")
    key = _confirm_key()
    try:
        claims = tokens.verify(token, key, grace_s=10 ** 9)       # expiry is checked below (after the replay check)
    except tokens.TokenError as exc:
        raise BadRequest(exc.message, code=f"token_{exc.code}") from exc
    if claims.get("request_id") != request_id:
        raise BadRequest("the confirm token was issued for another request", code="token_binding")
    writes.guard_write(user)
    if str(claims.get("actor")).lower() != user.email.lower():
        raise Forbidden("the confirm token was issued to another user", code="token_actor")
    req = _load_plain(request_id)
    _can_execute(user, req)
    # replay: the same token already consumed → the recorded result
    used = lakebase.app_query("SELECT jti, used_at, result FROM action_token WHERE jti = %s", (claims["jti"],))
    if not used:
        raise Conflict("the confirm token is unknown to this deployment — preview the execution again", code="token_unknown")
    if used[0]["used_at"] is not None:
        out = public(req)
        out["replayed"] = True
        return out
    if time.time() > int(claims["exp"]):
        raise Conflict("the confirm token has expired — preview the execution again", code="token_expired")
    if int(claims["request_version"]) != int(req["version"]):
        raise Conflict("the request changed since the preview — preview the execution again", code="version_changed",
                       extra={"version": req["version"]})
    if req["status"] != "approved":
        raise Conflict(f"the request is {req['status']} — only approved requests can be executed", code="invalid_state",
                       extra={"status": req["status"]})
    if req.get("stale"):
        raise Conflict("the request is stale (plan drift) — cancel it and submit a new one", code="stale")
    if claims["plan_hash"] != req["plan_hash"]:
        raise Conflict("the confirm token was issued for a different plan", code="token_binding")
    fresh = make_plan(req["action_type"], req["params"], actor=req["requested_by"], with_blast=False,
                      rollback_of=_rollback_origin(req), fresh=True)
    if fresh["plan_hash"] != req["plan_hash"]:
        raise _mark_stale(request_id, req["plan_hash"], fresh, user.email, request)
    with writes.transaction() as conn:
        locked = _row(conn, request_id, lock=True)
        if locked["status"] != "approved" or int(locked["version"]) != int(req["version"]) or locked.get("stale"):
            raise Conflict("the request changed while executing — reload it", code="version_changed")
        upd = conn.execute("UPDATE action_token SET used_at = now() WHERE jti = %s AND request_id = %s AND used_at IS NULL",
                           (claims["jti"], request_id))
        if upd.rowcount != 1:
            raise Conflict("the confirm token was already used", code="token_used")
        executor = fresh["executor"]
        conn.execute("UPDATE remediation_request SET status = 'executing', version = version + 1, updated_at = now(), "
                     "token_jti = %s, executed_by = %s, executor = %s WHERE request_id = %s",
                     (claims["jti"], user.email.lower(), executor, request_id))
        audit.record(user.email, "request.execute", "request", request_id,
                     {"jti": claims["jti"], "mode": fresh["mode"], "executor": executor, "plan_hash": fresh["plan_hash"],
                      "calls": len(fresh["calls"])}, request=request, conn=conn)
    # ---- outside the transaction: run the executor
    if executor == "privileged_job":
        return _start_job(request_id, token, user, request)
    if executor in ("dry_run", "none"):
        steps, ok = executors.dry_run_steps(fresh["calls"]), True
        result = {"ok": True, "mode": "dry_run", "message": "Dry-run — no change made", "calls": len(fresh["calls"]),
                  "cli": fresh["cli"], "executed_by": user.email.lower()}
        log_executor = "dry_run"
    else:
        ok, steps = executors.run_calls(fresh["calls"])
        result = {"ok": ok, "mode": "live", "executor": "app_sp", "calls": len(fresh["calls"]),
                  "executed_by": user.email.lower(), "steps": len(steps),
                  "error": None if ok else (steps[-1]["response"] if steps else "no step ran")}
        log_executor = "app_sp"
    row = _finish(request_id, ok=ok, result=result, steps=steps, executor=log_executor, actor=user.email, request=request)
    _after_finish(row)
    return public(row)


def _start_job(request_id: str, token: str, user: Any, request: Any) -> dict:
    try:
        run_id = executors.trigger_job(request_id, token)
    except Exception as exc:  # noqa: BLE001 — recorded as a failed execution
        msg = getattr(exc, "detail", None) or f"{type(exc).__name__}: {' '.join(str(exc).split())[:400]}"
        row = _finish(request_id, ok=False, result={"ok": False, "mode": "live", "executor": "privileged_job",
                                                     "error": f"could not trigger the executor job: {msg}",
                                                     "executed_by": user.email.lower()},
                      steps=[], executor="privileged_job", actor=user.email, request=request)
        _after_finish(row)
        return public(row)
    with writes.transaction() as conn:
        conn.execute("UPDATE remediation_request SET job_run_id = %s, updated_at = now() WHERE request_id = %s",
                     (str(run_id), request_id))
        lakebase.fetch_all(conn, "INSERT INTO execution_log (request_id, executor, step, method, path, body, status_code, "
                                 "response, job_run_id) VALUES (%s, 'privileged_job', 'job_triggered', 'POST', "
                                 "'/api/2.2/jobs/run-now', %s, 200, %s, %s) RETURNING log_id",
                           (request_id, Jsonb({"job_id": executors.executor_job_id(), "job_parameters": {
                               "request_id": request_id, "token": "<one-use token, already consumed>"}}),
                            Jsonb({"run_id": run_id}), str(run_id)))
        audit.record(user.email, "request.job_triggered", "request", request_id,
                     {"job_id": executors.executor_job_id(), "run_id": run_id}, request=request, conn=conn)
        row = _row(conn, request_id)
    if BACKGROUND_FINALIZE:
        threading.Thread(target=_wait_job, args=(request_id,), name=f"pcc-exec-{request_id[:8]}", daemon=True).start()
    return public(row)


def _wait_job(request_id: str) -> None:
    try:
        finalize_job(request_id, wait=True)
    except Exception:  # noqa: BLE001 — the poller sweep retries
        log.warning("job finalizer for %s failed", request_id, exc_info=True)


def finalize_job(request_id: str, *, wait: bool) -> dict | None:
    """Poll the executor run; when terminal record executed / failed (idempotent). → the run state."""
    deadline = time.time() + (JOB_MAX_WAIT_S if wait else 0)
    while True:
        req = _load_plain(request_id)
        if req["status"] != "executing" or not req.get("job_run_id"):
            return None
        run = executors.job_run(req["job_run_id"])
        if run["terminal"]:
            out = run.get("output") if isinstance(run.get("output"), dict) else {}
            steps = []
            for s in out.get("steps") or []:
                steps.append({**s, "job_run_id": req["job_run_id"]})
            result = {"ok": run["ok"], "mode": "live", "executor": "privileged_job", "job_run_id": req["job_run_id"],
                      "run_state": run.get("state"), "result_state": run.get("result_state"), "run_url": run.get("url"),
                      "executor_output": out or None, "executed_by": req.get("executed_by"),
                      "error": None if run["ok"] else (out.get("error") or run.get("error") or run.get("message")
                                                       or run.get("output_error") or "executor run failed")}
            row = _finish(request_id, ok=run["ok"], result=result, steps=steps, executor="privileged_job",
                          actor="system:executor", request=None, job_run_id=req["job_run_id"])
            _after_finish(row)
            return run
        if not wait or time.time() > deadline:
            return run
        time.sleep(JOB_POLL_S)


def sweep_executing() -> dict:
    """Poller sweep: finalise finished executor runs; fail in-process executions interrupted by a restart."""
    out = {"finalized": 0, "interrupted": 0}
    rows = lakebase.app_query("SELECT request_id, job_run_id, updated_at FROM remediation_request WHERE status = 'executing'")
    for r in rows:
        try:
            if r.get("job_run_id"):
                run = finalize_job(r["request_id"], wait=False)
                if run and run.get("terminal"):
                    out["finalized"] += 1
            elif (dt.datetime.now(dt.timezone.utc) - r["updated_at"]).total_seconds() > INTERRUPTED_AFTER_S:
                row = _finish(r["request_id"], ok=False,
                              result={"ok": False, "mode": "live", "error": "execution interrupted (the app restarted "
                                      "while it ran) — verify the target state; the plan's calls may be partly applied"},
                              steps=[], executor="app_sp", actor="system:remediation", request=None)
                _after_finish(row)
                out["interrupted"] += 1
        except Exception as exc:  # noqa: BLE001
            log.info("sweep of %s failed: %s", r["request_id"], exc)
    return out


def _finish(request_id: str, *, ok: bool, result: dict, steps: list[dict], executor: str, actor: str, request: Any,
            job_run_id: str | None = None) -> dict:
    with writes.transaction() as conn:
        req = _row(conn, request_id, lock=True)
        if req["status"] != "executing":
            return req                                      # already finalised (idempotent)
        nxt = states.next_state("executing", "succeed" if ok else "fail")
        for s in steps:
            lakebase.fetch_all(conn, "INSERT INTO execution_log (request_id, executor, step, method, path, body, status_code, "
                                     "response, latency_ms, job_run_id) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
                                     "RETURNING log_id",
                               (request_id, executor, s.get("step"), s.get("method"), s.get("path"),
                                Jsonb(clean(s.get("body"))), s.get("status_code"), Jsonb(clean(s.get("response"))),
                                s.get("latency_ms"), s.get("job_run_id") or job_run_id))
        conn.execute("UPDATE remediation_request SET status = %s, result = %s, executed_at = now(), version = version + 1, "
                     "updated_at = now() WHERE request_id = %s", (nxt, Jsonb(clean(result)), request_id))
        if req.get("token_jti"):
            conn.execute("UPDATE action_token SET result = %s WHERE jti = %s", (Jsonb(clean(result)), req["token_jti"]))
        audit.record(actor, "request.executed" if ok else "request.failed", "request", request_id,
                     {"mode": result.get("mode"), "executor": executor, "ok": ok, "error": result.get("error"),
                      "job_run_id": job_run_id, "steps": len(steps)}, request=request, conn=conn)
        row = _row(conn, request_id)
        if ok and row.get("rollback_of"):
            orig = _row(conn, row["rollback_of"], lock=True)
            if states.can(orig["status"], "roll_back"):
                conn.execute("UPDATE remediation_request SET status = 'rolled_back', rolled_back_by = %s, "
                             "version = version + 1, updated_at = now() WHERE request_id = %s", (request_id, orig["request_id"]))
                audit.record(actor, "request.rolled_back", "request", orig["request_id"], {"by_request": request_id},
                             conn=conn)
        _origin_update(conn, row, "finished")
    return row


def _after_finish(row: dict) -> None:
    """Best effort after a finished execution: verify a live security change through the fast lane (alert →
    remediated with evidence) — never fails the execution response."""
    try:
        from backend.alerts import verify

        verify.after_execution(row)
    except ImportError:
        return
    except Exception:  # noqa: BLE001
        log.warning("post-execution verification failed for %s", row.get("request_id"), exc_info=True)


def _origin_update(conn: Any, row: dict, event: str) -> None:
    """Overlay the request's progress on its origin (finding_state / rec_state; alerts + cert items do their own)."""
    origin, oid = row.get("origin_type"), row.get("origin_id")
    if not oid or origin not in ("finding", "recommendation"):
        return
    table = "finding_state" if origin == "finding" else "rec_state"
    key = "finding_id" if origin == "finding" else "rec_id"
    if event == "created":
        status = "remediating" if row["status"] != "in_review" else "in_review"
    elif event == "finished":
        status = "remediated" if row["status"] == "executed" and row.get("mode") == "live" else "open"
    else:
        status = "open"
    note = f"request {row['request_id']} {row['status']}" + (" (dry-run — no change made)" if row.get("mode") == "dry_run" else "")
    conn.execute(f"INSERT INTO {table} ({key}, status, note, updated_by, request_id) VALUES (%s, %s, %s, %s, %s) "
                 f"ON CONFLICT ({key}) DO UPDATE SET status = EXCLUDED.status, note = EXCLUDED.note, "
                 f"updated_by = EXCLUDED.updated_by, request_id = EXCLUDED.request_id, updated_at = now(), "
                 f"version = {table}.version + 1",
                 (oid, status, note, "system:remediation", row["request_id"]))


# ---------------------------------------------------------------------------------------------- rollback

def rollback(request_id: str, user: Any, *, reason: str | None, request: Any = None) -> dict:
    why = _reason(reason)
    writes.guard_write(user)
    orig = _load_plain(request_id)
    domain = orig.get("domain") or cat.spec(orig["action_type"]).domain
    if not user.can(*domain_roles(domain)):
        raise Forbidden(f"rolling back a {domain} change requires the {' or '.join(domain_roles(domain))} role",
                        code="forbidden", extra={"required_roles": list(domain_roles(domain))})
    if orig["status"] != "executed":
        raise Conflict(f"only executed requests can be rolled back (this one is {orig['status']})", code="invalid_state")
    if orig.get("mode") != "live":
        raise Conflict("a dry-run made no change — there is nothing to roll back", code="nothing_to_roll_back")
    ra = (orig.get("plan") or {}).get("rollback_action")
    if not ra:
        raise Conflict(f"{orig['action_type']} has no rollback action", code="no_rollback")
    return create_request(user, origin_type="rollback", origin_id=request_id, action_type=ra["action_type"],
                          params=ra["params"], reason=f"rollback of {request_id}: {why}", request=request,
                          rollback_of=orig)


# ---------------------------------------------------------------------------------------------- reviews

def list_reviews(*, status: str | None = None, queue: str | None = None, limit: int = 200) -> list[dict]:
    clauses, params = [], []
    if status in ("open", "closed"):
        clauses.append("status = %s")
        params.append(status)
    if queue in ("security", "finops"):
        clauses.append("queue = %s")
        params.append(queue)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    return clean(lakebase.app_query("SELECT review_id, subject_type, subject_id, queue, note, opened_by, opened_at, status, "
                                    "closed_by, closed_at, outcome, request_id, kind, version FROM review_item" + where +
                                    " ORDER BY opened_at DESC LIMIT %s", (*params, max(1, min(int(limit), 1000)))))


def open_review(user: Any, *, subject_type: str, subject_id: str, queue: str, note: str | None, request: Any = None) -> dict:
    if not subject_type or not subject_id:
        raise BadRequest("subject_type and subject_id are required", code="validation")
    if queue not in ("security", "finops"):
        raise BadRequest("queue must be security or finops", code="validation")
    text = _reason(note, "note")
    writes.guard_write(user, roles=("security_admin",) if queue == "security" else ("finops_admin",))
    with writes.transaction() as conn:
        rows = lakebase.fetch_all(conn, "INSERT INTO review_item (subject_type, subject_id, queue, note, opened_by, kind) "
                                        "VALUES (%s, %s, %s, %s, %s, 'review') RETURNING *",
                                  (subject_type, subject_id, queue, text, user.email.lower()))
        audit.record(user.email, "review.open", "review", rows[0]["review_id"],
                     {"subject_type": subject_type, "subject_id": subject_id, "queue": queue, "note": text},
                     request=request, conn=conn)
    return clean(rows[0])


def close_review(review_id: str, user: Any, *, outcome: str | None, note: str | None, request: Any = None) -> dict:
    out = _reason(outcome, "outcome")
    writes.guard_write(user)
    with writes.transaction() as conn:
        rows = lakebase.fetch_all(conn, "SELECT * FROM review_item WHERE review_id = %s FOR UPDATE", (review_id,))
        if not rows:
            raise NotFound(f"no review item {review_id}")
        item = rows[0]
        role = ("security_admin",) if item["queue"] == "security" else ("finops_admin",)
        if not user.can(*role, "auditor"):
            raise Forbidden(f"closing a {item['queue']} review requires the {role[0]} or auditor role", code="forbidden",
                            extra={"required_roles": [*role, "auditor"]})
        if item["status"] != "open":
            raise Conflict("the review item is already closed", code="invalid_state")
        text = out + (f" — {' '.join(note.split())}" if note else "")
        rows = lakebase.fetch_all(conn, "UPDATE review_item SET status = 'closed', closed_by = %s, closed_at = now(), "
                                        "outcome = %s, version = version + 1, updated_at = now() WHERE review_id = %s RETURNING *",
                                  (user.email.lower(), text[:4000], review_id))
        audit.record(user.email, "review.close", "review", review_id,
                     {"outcome": text, "kind": item.get("kind"), "request_id": item.get("request_id"),
                      "BREAK_GLASS": True if item.get("kind") == "break_glass" else None}, request=request, conn=conn)
        rid = item.get("request_id")
        if rid and item.get("kind") == "review":
            req = _row(conn, rid, lock=True)
            if states.can(req["status"], "close"):
                conn.execute("UPDATE remediation_request SET status = 'closed', version = version + 1, updated_at = now(), "
                             "result = %s WHERE request_id = %s", (Jsonb({"review_outcome": text}), rid))
                audit.record(user.email, "request.close", "request", rid, {"review_id": review_id, "outcome": text},
                             conn=conn)
                _origin_update(conn, _row(conn, rid), "closed")
    return clean(rows[0])
