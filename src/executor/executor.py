# Databricks notebook source
# MAGIC %md
# MAGIC # Platform Command Center — break-glass executor (contracts/actions.md)
# MAGIC
# MAGIC Runs as the deployer (a workspace admin) and performs ONLY sandbox identity changes (SCIM entitlements,
# MAGIC active flag, sandbox group membership) that the app's service principal may not make itself. Triggered by the
# MAGIC app (`jobs run-now` with `request_id` + `token`); never scheduled. Before any call it re-verifies, with the
# MAGIC SAME code the app uses (`backend.remediation.*` from the bundle's `app/` folder):
# MAGIC
# MAGIC 1. the HMAC-SHA256 confirm token (key = secret `<scope>/action-confirm-key`) — signature, expiry (+ grace), bindings;
# MAGIC 2. the request in Lakebase (`<app_schema>.remediation_request`, read through role `pcc_collector_reader`):
# MAGIC    status `executing`, the consumed token's jti, plan hash, version, mode `live`, executor `privileged_job`,
# MAGIC    the recorded token row and the approvals against `approval_policy`;
# MAGIC 3. a fresh canonical plan against the sandbox ledger (`pcc_serving.sandbox_resources`) — identical plan hash,
# MAGIC    `scope_check` = live (ledger + hard deny list).
# MAGIC
# MAGIC It returns JSON through `dbutils.notebook.exit`; the app reads `get-run-output` and records the result.
# MAGIC The job never writes Lakebase.

# COMMAND ----------

# MAGIC %pip install -q "psycopg[binary]==3.2.3"

# COMMAND ----------

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable

SECRET_KEY_NAME = "action-confirm-key"
TOKEN_GRACE_S = 900          # the job can start minutes after the app consumed the token
DEFAULT_APP_SCHEMA = "pcc"


def bundle_app_dir(notebook_path: str | None = None, cwd: str | None = None) -> Path | None:
    """``<bundle files>/app``: the notebook lives at ``<files>/src/executor/executor`` → ``../../app``."""
    candidates = []
    if notebook_path:
        p = notebook_path if notebook_path.startswith("/Workspace") else f"/Workspace{notebook_path}"
        candidates.append(Path(p).parent.parent.parent / "app")
    if cwd:
        candidates.append(Path(cwd).parent.parent / "app")
    try:
        candidates.append(Path(__file__).resolve().parent.parent.parent / "app")
    except NameError:
        pass
    for c in candidates:
        if (c / "backend" / "remediation" / "planner.py").exists():
            return c
    return None


def _import_backend(app_dir: Path | None) -> None:
    if app_dir is not None and str(app_dir) not in sys.path:
        sys.path.insert(0, str(app_dir))


# ---------------------------------------------------------------------------------------------- verification (pure)

def verify_request(*, request_id: str, token: str, key: str, request: dict | None, token_row: dict | None,
                   approvals: list[dict] | None, policy_rows: dict | None, ledger_rows: list[dict] | None,
                   ledger_source: str, protected: list[str], catalog: str, sandbox_schema: str,
                   now: float | None = None, api_get: Callable[..., Any] | None = None) -> dict:
    """Every check the executor runs before it acts. → ``{ok, claims, plan, checks: [...], error}`` (pure: the caller
    passes the rows it read). ``approvals`` / ``token_row`` = None means the role could not read them (reported)."""
    from backend.remediation import planner, scope, states, tokens

    checks: list[dict] = []

    def fail(stage: str, msg: str, **extra: Any) -> dict:
        checks.append({"check": stage, "ok": False, "detail": msg})
        return {"ok": False, "stage": stage, "error": msg, "checks": checks, **extra}

    def ok(stage: str, detail: str = "") -> None:
        checks.append({"check": stage, "ok": True, "detail": detail})

    try:
        claims = tokens.verify(token, key, now=now, grace_s=TOKEN_GRACE_S)
    except tokens.TokenError as exc:
        return fail("token", f"{exc.code}: {exc.message}")
    ok("token", f"signature valid, jti {claims['jti']}, actor {claims['actor']}")
    if claims["request_id"] != request_id:
        return fail("token_binding", "the token was issued for another request")
    if request is None:
        return fail("request", f"request {request_id} not found in the app store")
    if request.get("status") != "executing":
        return fail("request_state", f"request is {request.get('status')} (must be executing — approved and consumed by the app)")
    if request.get("token_jti") != claims["jti"]:
        return fail("request_token", "the request was consumed with a different token")
    if request.get("plan_hash") != claims["plan_hash"]:
        return fail("request_plan", "the token's plan hash differs from the request's approved plan")
    if int(request.get("version") or 0) != int(claims["request_version"]) + 1:
        return fail("request_version", f"request version {request.get('version')} ≠ token version "
                                       f"{claims['request_version']} + 1 (changed after execution started)")
    if request.get("mode") != "live" or request.get("executor") != "privileged_job":
        return fail("request_mode", f"mode {request.get('mode')} / executor {request.get('executor')} — the executor only runs "
                                    "live privileged_job requests")
    ok("request", f"executing, version {request.get('version')}, plan {str(request.get('plan_hash'))[:12]}…")
    if token_row is not None:
        if not token_row.get("used_at") or token_row.get("request_id") != request_id or \
                token_row.get("plan_hash") != claims["plan_hash"]:
            return fail("token_row", "the recorded token is not the consumed one-use token for this request and plan")
        ok("token_row", f"one-use token consumed at {token_row.get('used_at')}")
    else:
        ok("token_row", "not readable by the executor role (grant SELECT on action_token) — skipped")
    if approvals is not None:
        if not states.satisfied(request["risk"], policy_rows or {}, approvals):
            return fail("approvals", f"the approvals do not satisfy the {request['risk']} risk policy")
        ok("approvals", f"{sum(1 for a in approvals if a.get('decision') == 'approve')} approval(s) satisfy the policy")
    else:
        ok("approvals", "not readable by the executor role (grant SELECT on approval) — skipped")
    ledger = scope.Ledger.from_rows(ledger_rows or [], ledger_source)
    ctx = planner.PlanContext(scope=scope.ScopeContext(execution_mode="sandbox_live", catalog=catalog,
                                                       sandbox_schema=sandbox_schema, ledger=ledger,
                                                       protected_principals=scope.protected_set(protected)),
                              api_get=api_get, facts=None)
    try:
        plan = planner.plan(request["action_type"], request.get("params") or {}, actor=request.get("requested_by"),
                            ctx=ctx, with_blast=False)
    except Exception as exc:  # noqa: BLE001
        return fail("plan", f"{type(exc).__name__}: {exc}")
    if plan["mode"] != "live":
        return fail("scope", f"scope_check refused: {plan['scope_reason']}", plan=plan)
    if plan["executor"] != "privileged_job":
        return fail("scope", f"the action's executor is {plan['executor']}, not privileged_job", plan=plan)
    ok("scope", plan["scope_reason"])
    if plan["plan_hash"] != request["plan_hash"]:
        return fail("plan_hash", "the fresh plan differs from the approved plan (drift) — nothing was changed", plan=plan)
    ok("plan_hash", "fresh plan identical to the approved plan")
    return {"ok": True, "claims": claims, "plan": plan, "checks": checks}


def execute_calls(calls: list[dict], do: Callable[..., Any]) -> tuple[bool, list[dict]]:
    steps = []
    for i, c in enumerate(calls):
        t0 = time.perf_counter()
        try:
            resp = do(c["method"], c["path"], body=c.get("body"), query=c.get("query"))
            steps.append({"step": f"call {i + 1}/{len(calls)}", "method": c["method"], "path": c["path"], "body": c.get("body"),
                          "status_code": 200, "response": resp if resp is not None else {},
                          "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
        except Exception as exc:  # noqa: BLE001
            steps.append({"step": f"call {i + 1}/{len(calls)}", "method": c["method"], "path": c["path"], "body": c.get("body"),
                          "status_code": getattr(exc, "status_code", None) or 500,
                          "response": {"error": type(exc).__name__, "message": " ".join(str(exc).split())[:1000]},
                          "latency_ms": round((time.perf_counter() - t0) * 1000, 1)})
            return False, steps
    return True, steps


# ---------------------------------------------------------------------------------------------- Lakebase (deployer)

def _connect(w: Any, project: str, database: str = "databricks_postgres") -> Any:
    import psycopg

    ep = w.api_client.do("GET", f"/api/2.0/postgres/projects/{project}/branches/production/endpoints/primary")
    host = ((ep.get("status") or {}).get("hosts") or {}).get("host")
    user = w.current_user.me().user_name
    last = None
    for attempt in range(5):
        try:
            token = w.api_client.do("POST", "/api/2.0/postgres/credentials",
                                    body={"endpoint": f"projects/{project}/branches/production/endpoints/primary"})["token"]
            return psycopg.connect(host=host, port=5432, dbname=database, user=user, password=token, sslmode="require",
                                   connect_timeout=20, application_name="pcc-executor", autocommit=True)
        except Exception as exc:  # noqa: BLE001 — the endpoint may be waking from scale-to-zero
            last = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"cannot connect to Lakebase {project}: {last}")


def _rows(conn: Any, sql: str, params: tuple) -> list[dict] | None:
    """Rows, or None when the executor role may not read the table (insufficient privilege)."""
    import psycopg

    try:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            cols = [d.name for d in cur.description]
            return [dict(zip(cols, r)) for r in cur.fetchall()]
    except psycopg.errors.InsufficientPrivilege:
        conn.rollback() if not conn.autocommit else None
        return None


def run(args: dict, *, w: Any, key: str) -> dict:
    from psycopg import sql as psql

    schema = args.get("app_schema") or DEFAULT_APP_SCHEMA
    started = time.time()
    me = w.current_user.me().user_name
    conn = _connect(w, args["project"])
    try:
        t = lambda name: psql.SQL("{}.{}").format(psql.Identifier(schema), psql.Identifier(name))  # noqa: E731
        cols = ("request_id, action_type, params, risk, mode, status, plan_hash, version, requested_by, token_jti, "
                "executor, rollback_of, executed_by")
        req = _rows(conn, psql.SQL(f"SELECT {cols} FROM {{}} WHERE request_id = %s").format(t("remediation_request")),
                    (args["request_id"],))
        if req is None:
            return {"ok": False, "stage": "request", "error": f"the executor identity {me} cannot read {schema}.remediation_request "
                                                             "(grant_app adds it to pcc_collector_reader)"}
        token_rows = _rows(conn, psql.SQL("SELECT jti, request_id, plan_hash, used_at FROM {} WHERE request_id = %s AND "
                                          "used_at IS NOT NULL").format(t("action_token")), (args["request_id"],))
        approvals = _rows(conn, psql.SQL("SELECT approver, decision, break_glass FROM {} WHERE request_id = %s").format(t("approval")),
                          (args["request_id"],))
        pol = _rows(conn, psql.SQL("SELECT risk, approvals_required, allow_break_glass, allow_self FROM {}").format(
            t("approval_policy")), ())
        ledger = _rows(conn, psql.SQL("SELECT resource_key, resource_type, resource_id, resource_name, purpose FROM {}").format(
            psql.Identifier(args.get("serving_schema") or "pcc_serving", "sandbox_resources")), ())
    finally:
        conn.close()
    try:
        ms = w.api_client.do("GET", "/api/2.1/unity-catalog/metastore_summary") or {}
        protected = [ms.get("owner"), me]
    except Exception:  # noqa: BLE001
        protected = [me]
    request = req[0] if req else None
    verdict = verify_request(
        request_id=args["request_id"], token=args["token"], key=key, request=request,
        token_row=(token_rows[0] if token_rows else ({} if token_rows == [] else None)),
        approvals=approvals, policy_rows=({r["risk"]: r for r in pol} if pol is not None else None),
        ledger_rows=ledger, ledger_source="lakebase" if ledger is not None else "none", protected=protected,
        catalog=args["catalog"], sandbox_schema=args["sandbox_schema"],
        api_get=lambda path, query=None: w.api_client.do("GET", path, query=query))
    out = {"request_id": args["request_id"], "executed_as": me, "checks": verdict["checks"],
           "plan_hash": (verdict.get("plan") or {}).get("plan_hash")}
    if not verdict["ok"]:
        return {**out, "ok": False, "stage": verdict["stage"], "error": verdict["error"], "steps": [],
                "duration_s": round(time.time() - started, 1)}
    good, steps = execute_calls(verdict["plan"]["calls"], w.api_client.do)
    return {**out, "ok": good, "steps": steps, "error": None if good else steps[-1]["response"],
            "duration_s": round(time.time() - started, 1)}


def main(dbutils: Any) -> None:  # pragma: no cover — runs on Databricks only
    def widget(name: str, default: str = "") -> str:
        try:
            dbutils.widgets.text(name, default)
            return (dbutils.widgets.get(name) or default).strip()
        except Exception:  # noqa: BLE001
            return default

    args = {k: widget(k) for k in ("request_id", "token", "catalog", "sandbox_schema", "project", "app_name",
                                   "secret_scope")}
    args["app_schema"] = widget("app_schema", DEFAULT_APP_SCHEMA)
    args["serving_schema"] = widget("serving_schema", "pcc_serving")
    try:
        nb_path = dbutils.notebook.entry_point.getDbutils().notebook().getContext().notebookPath().get()
    except Exception:  # noqa: BLE001
        nb_path = None
    app_dir = bundle_app_dir(nb_path, os.getcwd())
    _import_backend(app_dir)
    if app_dir is None or not args["request_id"] or not args["token"]:
        dbutils.notebook.exit(json.dumps({"ok": False, "stage": "setup", "error":
                                          "missing request_id / token, or the bundle's app/ folder was not found "
                                          f"(notebook {nb_path}, cwd {os.getcwd()})"}))
    from databricks.sdk import WorkspaceClient

    key = dbutils.secrets.get(args["secret_scope"] or args["app_name"], SECRET_KEY_NAME)
    try:
        result = run(args, w=WorkspaceClient(), key=key)
    except Exception as exc:  # noqa: BLE001 — always answer JSON
        result = {"ok": False, "stage": "executor", "error": f"{type(exc).__name__}: {str(exc)[:1000]}"}
    result["app_dir"] = str(app_dir)
    dbutils.notebook.exit(json.dumps(result, default=str))


# COMMAND ----------

if __name__ == "__main__" and "dbutils" in globals():  # pragma: no cover
    main(dbutils)  # noqa: F821
