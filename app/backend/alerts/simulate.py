""""Simulate privilege escalation" — the sandbox-only demo loop (contracts/actions.md). Admin / security admin only;
refused (409) when ``PCC_EXECUTION_MODE=dry_run`` or when the sandbox ledger is unavailable.

| scenario                        | real change (sandbox ledger objects only)                                   | executed by |
|---------------------------------|-----------------------------------------------------------------------------|-------------|
| ``uc_manage_grant``             | MANAGE on ``patients_pii_demo`` → contractor-bot (falls back to ALL_PRIVILEGES if MANAGE cannot be granted) | app SP |
| ``uc_all_privileges_grant``     | ALL_PRIVILEGES on ``patients_pii_demo`` → contractor-bot                    | app SP |
| ``warehouse_acl_manage``        | CAN_MANAGE on the sandbox warehouse → reporting-bot                         | app SP |
| ``sp_entitlement_cluster_create`` | ``allow-cluster-create`` → a sandbox SP that lacks it — through the break-glass executor job (identity changes need a workspace admin), as a governed request auto-approved by ``system:simulate`` and flagged SIMULATION in the audit chain | executor job |

The fast-lane poller then detects the change (≤ one interval) and raises the alert.
"""
from __future__ import annotations

import logging
from typing import Any

from backend.core import audit, config, writes
from backend.core.config import get_settings
from backend.core.errors import BadRequest, Conflict
from backend.remediation import context

log = logging.getLogger("pcc.alerts.simulate")
SCENARIOS = ("uc_manage_grant", "uc_all_privileges_grant", "warehouse_acl_manage", "sp_entitlement_cluster_create")
PII_TABLE = "patients_pii_demo"


def _sp(led: Any, suffix: str) -> dict:
    for sp in led.sps():
        if str(sp.get("name") or "").endswith(suffix):
            return sp
    raise Conflict(f"the sandbox ledger has no service principal *{suffix}", code="sandbox_missing")


def simulate(scenario: str, user: Any, *, request: Any = None) -> dict:
    if scenario not in SCENARIOS:
        raise BadRequest(f"scenario must be one of {', '.join(SCENARIOS)}", code="invalid_scenario")
    writes.guard_write(user, roles=("platform_admin", "security_admin"))
    s = get_settings()
    if s.execution_mode != "sandbox_live":
        raise Conflict("simulation is disabled in dry_run execution mode (nothing may change)", code="dry_run_mode")
    ctx = context.scope_context(fresh=True)
    led = ctx.ledger
    if not led.usable:
        raise Conflict(f"the sandbox ledger is unavailable ({led.error}) — run the setup job", code="sandbox_missing")
    interval = 120
    try:
        from backend.alerts.poller import POLLER

        interval = POLLER.interval_s()
    except Exception:  # noqa: BLE001
        pass
    api = config.workspace_client().api_client
    who = (context.app_sp_id() or "app service principal") if s.on_databricks_apps else f"{user.email} (local run)"
    if scenario in ("uc_manage_grant", "uc_all_privileges_grant"):
        table = f"{s.catalog}.{s.sandbox_schema}.{PII_TABLE}".lower()
        if table not in led.uc_objects():
            raise Conflict(f"{table} is not in the sandbox ledger", code="sandbox_missing")
        sp = _sp(led, "contractor-bot")
        path = f"/api/2.1/unity-catalog/permissions/table/{table}"
        priv, fallback = ("MANAGE" if scenario == "uc_manage_grant" else "ALL_PRIVILEGES"), None
        try:
            api.do("PATCH", path, body={"changes": [{"principal": sp["application_id"], "add": [priv]}]})
        except Exception as exc:  # noqa: BLE001
            if scenario != "uc_manage_grant":
                raise Conflict(f"the grant failed: {type(exc).__name__}: {str(exc)[:300]}", code="simulation_failed") from exc
            fallback = f"MANAGE could not be granted by the executing identity ({type(exc).__name__}: {str(exc)[:200]}) — granted ALL_PRIVILEGES instead"
            priv = "ALL_PRIVILEGES"
            try:
                api.do("PATCH", path, body={"changes": [{"principal": sp["application_id"], "add": [priv]}]})
            except Exception as exc2:  # noqa: BLE001
                raise Conflict(f"the grant failed: {type(exc2).__name__}: {str(exc2)[:300]}", code="simulation_failed") from exc2
        change = {"kind": "uc_grant", "securable_type": "TABLE", "securable": table, "principal": sp["application_id"],
                  "principal_name": sp["name"], "privilege": priv, "api": f"PATCH {path}", "fallback": fallback}
    elif scenario == "warehouse_acl_manage":
        wh = sorted(led.object_ids("SQL_WAREHOUSE"))
        if not wh:
            raise Conflict("the sandbox ledger has no SQL warehouse", code="sandbox_missing")
        sp = _sp(led, "reporting-bot")
        path = f"/api/2.0/permissions/sql/warehouses/{wh[0]}"
        try:
            api.do("PATCH", path, body={"access_control_list": [{"service_principal_name": sp["application_id"],
                                                                  "permission_level": "CAN_MANAGE"}]})
        except Exception as exc:  # noqa: BLE001
            raise Conflict(f"the ACL change failed: {type(exc).__name__}: {str(exc)[:300]}", code="simulation_failed") from exc
        change = {"kind": "ws_acl_add", "object_type": "sql/warehouses", "object_id": wh[0], "principal": sp["application_id"],
                  "principal_name": sp["name"], "permission_level": "CAN_MANAGE", "api": f"PATCH {path}"}
    else:
        return _entitlement(user, led, interval, request)
    audit.record(user.email, "alert.simulate", "simulation", scenario,
                 {"scenario": scenario, "change": change, "executed_by": who, "SIMULATION": True}, request=request)
    return {"scenario": scenario, "change": change, "executed_by": who, "expected_alert_within_s": interval,
            "note": change.get("fallback")}


def _entitlement(user: Any, led: Any, interval: int, request: Any) -> dict:
    from backend.core import lakebase
    from backend.remediation import service

    ent = "allow-cluster-create"
    target = None
    for sp in sorted(led.sps(), key=lambda x: str(x.get("name"))):
        try:
            cur = config.workspace_client().api_client.do(
                "GET", f"/api/2.0/preview/scim/v2/ServicePrincipals/{sp['scim_id']}") or {}
        except Exception as exc:  # noqa: BLE001
            log.info("SCIM read of %s failed: %s", sp.get("name"), exc)
            continue
        if ent not in {e.get("value") for e in cur.get("entitlements") or []}:
            target = sp
            break
    if target is None:
        raise Conflict(f"every sandbox service principal already holds {ent} — remove it from one first "
                       "(entitlement_remove) to re-run this scenario", code="nothing_to_simulate")
    params = {"principal_key": f"SP:{target['application_id']}", "entitlement": ent}
    req = service.create_request(user, origin_type="manual", origin_id="simulation:sp_entitlement_cluster_create",
                                 action_type="entitlement_add", params=params, check_role=False, request=request,
                                 reason=f"SIMULATED privilege escalation (sandbox demo) requested by {user.email}")
    if req["mode"] != "live":
        raise Conflict(f"the simulated change would not be live ({req['scope_reason']})", code="not_live",
                       extra={"request_id": req["request_id"]})
    with writes.transaction() as conn:
        lakebase.fetch_all(conn, "INSERT INTO approval (request_id, approver, decision, reason) VALUES (%s, %s, 'approve', %s) "
                                 "RETURNING approval_id",
                           (req["request_id"], "system:simulate",
                            "auto-approved: admin-initiated sandbox escalation simulation (SIMULATION)"))
        conn.execute("UPDATE remediation_request SET status = 'approved', version = version + 1, updated_at = now() "
                     "WHERE request_id = %s AND status = 'pending_approval'", (req["request_id"],))
        audit.record("system:simulate", "request.approve", "request", req["request_id"],
                     {"SIMULATION": True, "reason": "admin-initiated sandbox escalation simulation", "by": user.email},
                     conn=conn)
    pre = service.execute_preview(req["request_id"], user, request=request)
    done = service.execute(req["request_id"], user, token=pre["token"], request=request)
    change = {"kind": "entitlement_add", "principal": target["application_id"], "principal_name": target["name"],
              "entitlement": ent, "request_id": req["request_id"], "job_run_id": done.get("job_run_id"),
              "status": done.get("status")}
    audit.record(user.email, "alert.simulate", "simulation", "sp_entitlement_cluster_create",
                 {"scenario": "sp_entitlement_cluster_create", "change": change, "executed_by": "executor job",
                  "SIMULATION": True}, request=request)
    return {"scenario": "sp_entitlement_cluster_create", "change": change,
            "executed_by": "break-glass executor job (runs as the deployer)", "expected_alert_within_s": interval + 120,
            "note": "the executor job takes ~1–3 min to start on serverless; the alert follows on the next poll"}
