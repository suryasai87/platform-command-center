"""genie_space — ONE Genie space "<app_name> · Cost & Access analytics" over the gold tables that exist.

Idempotent: finds the space by title and updates it in place (full serialized_space replacement), otherwise creates
it (POST /api/2.0/genie/spaces, serialized_space version 2). Records the space id in the gold table `app_settings`
(key `genie_space_id`). Genie answers questions; it never acts — the instructions say so and every table is gold
(row-filtered, read-only for the space's users). Runs in the `rest` environment WITHOUT Spark: table checks use the UC
REST API and the two small writes (app_settings, collector_runs) use the Statement Execution API on --warehouse-id.

    --ask N   after create/update, ask the first N sample questions through the Conversation API and print the
              generated SQL + row counts (smoke evidence; failures are reported, never fatal).
"""
import os
import sys

_d = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else os.getcwd()
_ROOT = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--root"), None)
if _ROOT:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
else:
    while _d != os.path.dirname(_d) and not os.path.isdir(os.path.join(_d, "collector", "common")):
        _d = os.path.dirname(_d)
    sys.path.insert(0, _d)

import hashlib  # noqa: E402
import json  # noqa: E402
import time  # noqa: E402
import traceback  # noqa: E402
from typing import Optional  # noqa: E402

from collector.common import spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402

TASK = "genie_space"
TITLE_SUFFIX = "Cost & Access analytics"

# gold table → one-line description for Genie (UC comments are also available to it)
TABLES = {
    "cost_daily": "Billed Databricks spend per day × workspace × SKU × resource × identity (90 days). billed_cost = "
                  "billed (effective_cost after discounts), list_cost = list, discount_cost = list − billed; tag_* = "
                  "chargeback tags from custom_tags.",
    "cost_anomalies": "Daily spend spikes per scope (workspace, product, sku, resource, identity): robust z-score vs the "
                      "trailing 28-day median; severity critical/high/medium; top_drivers JSON. Billed basis.",
    "cost_forecast": "Daily forecast (estimate) per scope_type total/workspace/product with p10/p90 band; actual_cost is "
                     "NULL for future days; month_to_date (billed) and projected_month_end (estimate) repeat on every row.",
    "optimization_recs": "Cost optimisation recommendations with evidence JSON, est_monthly_savings (estimate; NULL = not "
                         "quantified) and savings_basis (the method).",
    "job_cost": "Per-job billed cost (30 days), runs, failed runs, failed_run_cost (estimate: cost of non-successful runs), "
                "compute kind.",
    "compute_inventory": "Clusters, SQL warehouses, serving endpoints, pools, apps and Lakebase projects with state, size, "
                         "auto-stop / auto-termination and billed_cost_30d.",
    "cost_by_query": "Top 5 000 SQL statements by attributed cost (30 days). attributed_list_cost is LIST-priced, SQL "
                     "warehouse statements only.",
    "principals": "Every identity (users, groups, service principals) with admin flags, privilege tier, dormancy and risk "
                  "score. is_account_admin NULL = unknown.",
    "privileged_identities": "Privileged access paths (workspace/metastore admin, catalog owner, MANAGE, ALL_PRIVILEGES …) "
                             "per principal with source (direct / via group) and dormancy.",
    "risk_findings": "Security risk findings (rule_id, category, severity, principal, securable, recommendation).",
    "uc_grants": "Unity Catalog privilege and ownership rows; inherited_from NULL = granted directly on the securable.",
    "workspace_acls": "Workspace object permissions (clusters, warehouses, jobs, endpoints, apps, secret scopes …).",
    "perm_changes": "Detected permission changes between snapshots (ADDED / REMOVED) with actor when correlated.",
    "privilege_events": "Privilege-relevant audit events (grants, revokes, admin and group changes, ownership changes).",
}

INSTRUCTIONS = [
    "This space is read-only analytics over platform-command-center gold tables: answer questions, never suggest that you "
    "can change anything — remediation happens only in the app's approval workflow.",
    "Cost basis vocabulary: billed = billed_cost (system.billing.cost effective_cost, after negotiated discounts) — the "
    "authoritative number; list = list_cost; estimate = forecasts, est_monthly_savings, failed_run_cost, labour; "
    "allocated = chargeback splits by a rule. Label every number with its basis.",
    "billed = effective_cost: when a question says spend or cost without qualification, sum billed_cost and call it billed.",
    "cost_daily has one row per day × workspace × sku × resource × identity; always SUM(billed_cost) and group by what was "
    "asked; usage_date is a UTC date and today's date is incomplete.",
    "For month to date and the month-end projection use cost_forecast with scope_type = 'total' (scope_key = 'all'); "
    "month_to_date and projected_month_end repeat on every row, so take one value; projected_month_end is an estimate.",
    "optimization_recs.est_monthly_savings is an estimate whose method is in savings_basis; NULL means not quantified — "
    "never treat it as 0 and never add it to billed spend.",
    "cost_by_query.attributed_list_cost is list-priced (not billed) and covers SQL warehouse statements only.",
    "Cloud infrastructure cost (VM, storage, network) is not available — say 'not available — integration required (AWS "
    "CUR / Azure Cost Management export)'; never estimate it.",
    "is_account_admin NULL means unknown (it needs the account-level API): say 'unknown', never 'false' or 'not an admin'.",
    "Service principals appear as application ids (UUIDs) in identity, executed_by, actor, grantee and principal_name.",
    "Rows with is_sandbox = true are live-remediation demo objects; exclude them from estate totals unless asked.",
    "Severity order is critical > high > medium > low; sort findings, anomalies and recommendations by it.",
]

SAMPLE_QUESTIONS = [  # (question, tables it needs)
    ("What is our billed spend month to date and the projected month-end total?", {"cost_forecast"}),
    ("Which 5 products had the highest billed cost in the last 30 days?", {"cost_daily"}),
    ("Show daily billed cost for the last 30 days", {"cost_daily"}),
    ("Which optimization recommendations have the largest estimated monthly savings?", {"optimization_recs"}),
    ("How many cost anomalies were detected per severity in the last 30 days?", {"cost_anomalies"}),
    ("Which jobs had the highest failed run cost in the last 30 days?", {"job_cost"}),
    ("Which SQL warehouses had the highest billed cost in the last 30 days?", {"compute_inventory"}),
    ("What are the 10 most expensive SQL statements by attributed list cost?", {"cost_by_query"}),
    ("Which identities drove the most billed cost in the last 30 days?", {"cost_daily"}),
    ("How many open risk findings are there per severity and category?", {"risk_findings"}),
    ("Which service principals are workspace admins?", {"principals"}),
    ("Which privileged identities have been dormant for more than 30 days?", {"privileged_identities"}),
]


def _extra(p):
    p.add_argument("--ask", type=int, default=0, help="ask the first N sample questions after create/update")
    p.add_argument("--title", default="", help="override the space title")


def _hex_id(*parts: str) -> str:
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:32]


def build_serialized_space(catalog: str, schema: str, existing: list[str]) -> tuple[dict, list[str]]:
    """serialized_space v2 over the existing gold tables (+ the sample questions those tables can answer)."""
    have = set(existing)
    tables = sorted(({"identifier": f"{catalog}.{schema}.{t}", "description": [TABLES[t]]} for t in existing),
                    key=lambda x: x["identifier"])
    questions = [q for q, need in SAMPLE_QUESTIONS if need <= have][:12]
    space = {
        "version": 2,
        "config": {"sample_questions": sorted(({"id": _hex_id("q", q), "question": [q]} for q in questions),
                                              key=lambda x: x["id"])},
        "data_sources": {"tables": tables},
        "instructions": {"text_instructions": [{"id": _hex_id("instructions", schema),
                                                "content": [line + "\n" for line in INSTRUCTIONS]}]},
    }
    return space, questions


def find_space(w, title: str):
    token = None
    while True:
        q = {"page_size": 100}
        if token:
            q["page_token"] = token
        resp = w.api_client.do("GET", "/api/2.0/genie/spaces", query=q) or {}
        for s in resp.get("spaces") or []:
            if s.get("title") == title:
                return s
        token = resp.get("next_page_token")
        if not token:
            return None


def upsert_space(w, title: str, description: str, warehouse_id: str, space: dict) -> tuple[str, str]:
    body = {"title": title, "description": description, "warehouse_id": warehouse_id,
            "serialized_space": json.dumps(space)}
    found = find_space(w, title)
    if found:
        w.api_client.do("PATCH", f"/api/2.0/genie/spaces/{found['space_id']}", body=body)
        return found["space_id"], "updated"
    try:
        resp = w.api_client.do("POST", "/api/2.0/genie/spaces", body=body)
    except Exception as e:  # noqa: BLE001 — some workspaces require an explicit parent folder
        if "parent" not in str(e).lower():
            raise
        me = w.current_user.me().user_name
        resp = w.api_client.do("POST", "/api/2.0/genie/spaces", body={**body, "parent_path": f"/Users/{me}"})
    return resp["space_id"], "created"


def ask(w, space_id: str, question: str, timeout_s: int = 180) -> dict:
    """Start a conversation, wait for the answer, return {status, sql, row_count, text}."""
    base = f"/api/2.0/genie/spaces/{space_id}"
    start = w.api_client.do("POST", f"{base}/start-conversation", body={"content": question})
    cid, mid = start["conversation_id"], start["message_id"]
    deadline = time.time() + timeout_s
    msg = {}
    while time.time() < deadline:
        msg = w.api_client.do("GET", f"{base}/conversations/{cid}/messages/{mid}") or {}
        if msg.get("status") in ("COMPLETED", "FAILED", "CANCELLED", "QUERY_RESULT_EXPIRED"):
            break
        time.sleep(3)
    out = {"question": question, "status": msg.get("status"), "sql": None, "row_count": None, "text": None}
    for att in msg.get("attachments") or []:
        if att.get("query"):
            qd = att["query"]
            out["sql"] = qd.get("query")
            out["row_count"] = (qd.get("query_result_metadata") or {}).get("row_count")
            if out["row_count"] is None and att.get("attachment_id"):
                try:
                    res = w.api_client.do("GET", f"{base}/conversations/{cid}/messages/{mid}/attachments/"
                                                 f"{att['attachment_id']}/query-result")
                    sr = (res or {}).get("statement_response") or {}
                    out["row_count"] = ((sr.get("manifest") or {}).get("total_row_count")
                                        or len(((sr.get("result") or {}).get("data_array")) or []))
                except Exception as e:  # noqa: BLE001
                    out["row_count_error"] = str(e)[:200]
        if att.get("text"):
            out["text"] = (att["text"].get("content") or "")[:500]
    if msg.get("error"):
        out["error"] = str(msg.get("error"))[:300]
    return out


def sql_exec(w, warehouse_id: str, statement: str, params: Optional[dict] = None, timeout_s: int = 300) -> dict:
    """Statement Execution API (this task runs in the `rest` environment — no Spark session)."""
    body = {"warehouse_id": warehouse_id, "statement": statement, "wait_timeout": "50s", "on_wait_timeout": "CONTINUE"}
    if params:
        # a parameter without "value" is SQL NULL
        body["parameters"] = [{"name": k, "type": "STRING", **({} if v is None else {"value": str(v)})}
                              for k, v in params.items()]
    resp = w.api_client.do("POST", "/api/2.0/sql/statements", body=body) or {}
    deadline = time.time() + timeout_s
    while (resp.get("status") or {}).get("state") in ("PENDING", "RUNNING") and time.time() < deadline:
        time.sleep(3)
        resp = w.api_client.do("GET", f"/api/2.0/sql/statements/{resp['statement_id']}") or {}
    state = (resp.get("status") or {}).get("state")
    if state != "SUCCEEDED":
        raise RuntimeError(f"statement {state}: {((resp.get('status') or {}).get('error') or {}).get('message')} :: "
                           f"{statement[:200]}")
    return resp


def table_exists(w, full_name: str) -> bool:
    resp = w.api_client.do("GET", f"/api/2.1/unity-catalog/tables/{full_name}/exists") or {}
    return bool(resp.get("table_exists"))


def write_settings(w, args, values: dict) -> None:
    """MERGE key/value rows into gold `app_settings` (created with the pcc_reader row filter if missing)."""
    target = spark_io.fq(args, "app_settings")
    if not table_exists(w, target.replace("`", "")):
        sql_exec(w, args.warehouse_id,
                 f"CREATE TABLE IF NOT EXISTS {target} (key STRING, value STRING, updated_at TIMESTAMP, "
                 f"collected_at TIMESTAMP) USING DELTA COMMENT 'platform-command-center gold: app_settings (key/value "
                 f"settings published by setup tasks, e.g. genie_space_id)' TBLPROPERTIES "
                 f"('delta.enableDeletionVectors'='true', 'delta.enableRowTracking'='true') "
                 f"WITH ROW FILTER {spark_io.reader_function(args)} ON ()")
    params, rows = {}, []
    for i, (k, v) in enumerate(sorted(values.items())):
        params[f"k{i}"], params[f"v{i}"] = k, v
        rows.append(f"(:k{i}, :v{i})")
    sql_exec(w, args.warehouse_id,
             f"MERGE INTO {target} t USING (SELECT key, value, current_timestamp() AS updated_at, "
             f"current_timestamp() AS collected_at FROM VALUES {', '.join(rows)} AS v(key, value)) s ON t.key = s.key "
             f"WHEN MATCHED THEN UPDATE SET value = s.value, updated_at = s.updated_at, collected_at = s.collected_at "
             f"WHEN NOT MATCHED THEN INSERT (key, value, updated_at, collected_at) "
             f"VALUES (s.key, s.value, s.updated_at, s.collected_at)", params)


def record_run(w, args, started, status: str, rows: dict, error: Optional[str], snap: str) -> None:
    """collector_runs bookkeeping without Spark (same row shape as spark_io.record_run)."""
    ctx = spark_io.job_context()
    run_id = f"{ctx['jobRunId']}:{TASK}" if ctx.get("jobRunId") else hashlib.sha1(f"{snap}:{TASK}".encode()).hexdigest()
    target = spark_io.fq(args, "collector_runs")
    if not table_exists(w, target.replace("`", "")):
        print(f"[genie_space] WARN {target} missing — run not recorded")
        return
    sql_exec(w, args.warehouse_id,
             f"MERGE INTO {target} t USING (SELECT :run_id AS run_id, :job_name AS job_name, :task AS task, "
             f"CAST(:started AS TIMESTAMP) AS started_at, current_timestamp() AS finished_at, :status AS status, "
             f":rows AS rows_written, :error AS error, :snap AS snapshot_id, CAST(:started AS TIMESTAMP) AS collected_at) s "
             f"ON t.run_id = s.run_id WHEN MATCHED THEN UPDATE SET * WHEN NOT MATCHED THEN INSERT *",
             {"run_id": run_id, "job_name": ctx.get("jobName") or "setup", "task": TASK,
              "started": started.strftime("%Y-%m-%d %H:%M:%S"), "status": status,
              "rows": json.dumps(rows, sort_keys=True, default=str), "error": (error or "")[:8000] or None, "snap": snap})


def run(w, args) -> dict:
    if not args.warehouse_id:
        raise ValueError("--warehouse-id is required")
    existing = [t for t in TABLES if table_exists(w, spark_io.fq(args, t).replace("`", ""))]
    missing = [t for t in TABLES if t not in existing]
    if not existing:
        raise RuntimeError("no gold tables exist yet — run the collectors before genie_space")
    title = args.title or f"{args.app_name} · {TITLE_SUFFIX}"
    description = ("Read-only natural-language analytics over the platform-command-center gold tables: billed Databricks "
                   "spend, anomalies, forecast, optimisation recommendations, job and query cost, compute inventory, "
                   "and access / privilege posture. Every number is labelled billed, list or estimate. Genie answers "
                   "questions; it never acts.")
    space, questions = build_serialized_space(args.catalog, args.schema, existing)
    space_id, action = upsert_space(w, title, description, args.warehouse_id, space)
    print(f"[genie_space] {action} space {space_id} '{title}' over {len(existing)} tables; missing (skipped): {missing}")
    write_settings(w, args, {"genie_space_id": space_id, "genie_space_title": title})
    rows = {"space_id": space_id, "action": action, "tables": existing, "skipped_tables": missing,
            "sample_questions": len(questions)}
    answers = []
    for q in questions[: max(args.ask, 0)]:
        try:
            a = ask(w, space_id, q)
        except Exception as e:  # noqa: BLE001
            a = {"question": q, "status": "ERROR", "error": str(e)[:300]}
        answers.append(a)
        print("[genie_space] ASK " + json.dumps(a, default=str))
    if answers:
        rows["answers"] = [{k: a.get(k) for k in ("question", "status", "row_count")} for a in answers]
    return rows


def main():
    from databricks.sdk import WorkspaceClient

    args = parse_args(_extra)
    w = WorkspaceClient()
    started = spark_io.utcnow()
    snap = spark_io.new_snapshot_id(started)
    try:
        rows = run(w, args)
    except Exception as e:  # noqa: BLE001
        try:
            record_run(w, args, started, "failed", {}, f"{type(e).__name__}: {e}\n{traceback.format_exc()[-4000:]}", snap)
        except Exception as e2:  # noqa: BLE001
            print(f"[genie_space] WARN could not record the failed run: {e2}", file=sys.stderr)
        raise
    record_run(w, args, started, "ok", rows, None, snap)
    print(f"[genie_space] done in {(spark_io.utcnow() - started).total_seconds():.0f}s: {json.dumps(rows, default=str)}")


# serverless spark_python_task executes the file with __file__ = None (and __name__ may not be "__main__")
if __name__ == "__main__" or globals().get("__file__") is None:
    main()
