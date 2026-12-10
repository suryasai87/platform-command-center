"""Governed remediation (``contracts/actions.md``) — backend-workflow track.

Every change the app makes to the platform goes through ONE workflow: a request is planned by the ONE canonical
``planner.plan()`` (exact calls, rollback, CLI, blast radius, risk, scope verdict), approved per
``pcc.approval_policy``, confirmed with an HMAC-signed one-use token (``tokens``) and executed by an executor
(``app_sp`` in-process, ``privileged_job`` = the break-glass executor job, or ``dry_run``).

Pure modules (stdlib + ``backend.core.jsonutil`` only — the executor notebook imports them, so they must not pull in
FastAPI, psycopg or the SDK at import time): ``catalogue``, ``scope``, ``tokens``, ``planner``, ``policy``,
``states``. App-side: ``service`` (request lifecycle), ``executors``, ``facts`` (blast radius), ``router``.
"""
from __future__ import annotations

# Objects the safety rules of this package depend on — /api/health reports any that are missing.
REQUIRED = [
    "remediation_request_active_uq", "action_token_one_use_uq", "approval_request_approver_uq", "approval_sod_check",
    "remediation_request_token_jti_uq", "cert_item_campaign_grant_uq",
]
