"""Offline test kit for the backend-workflow packages (alerts, remediation, certification, audit).

* ``FakeDatabricks`` — an in-memory workspace that behaves like the real REST APIs the workflow uses (UC permissions +
  tables + ownership, Permissions API incl. inherited entries and PUT semantics, SCIM service principals / users /
  groups with PatchOp, clusters, SQL warehouses, jobs incl. run-now → runs/get → runs/get-output, serving endpoints,
  the metastore summary, the Apps API). It records every call; mutating calls are also in ``mutations``. Errors are
  the SDK's own exception classes (``databricks.sdk.errors``), so the code under test sees what it would see live.
* ``setup(monkeypatch, local_lakebase)`` — installs the fake as the workspace client, loads the serving tables the
  workflow reads (ledger, privilege / provisioning events, uc_grants, sensitive_tables) into the local Postgres
  serving schema and resets the workflow caches.
Import from any workflow test dir with ``sys.path.insert(0, <tests/backend/remediation>)``.
"""
from __future__ import annotations

import copy
import datetime as dt
import json
import re
from types import SimpleNamespace
from typing import Any, Callable, Iterable
from urllib.parse import unquote

import psycopg
from databricks.sdk.errors import BadRequest, NotFound, PermissionDenied
from psycopg import sql

PG_TYPES = {"STRING": "text", "DOUBLE": "double precision", "DATE": "date", "TIMESTAMP": "timestamptz",
            "BOOLEAN": "boolean", "INT": "integer", "BIGINT": "bigint"}
KEY = "test-confirm-key-not-a-secret"
DEPLOYER = "deployer@example.com"
SEC = "sec.admin@example.com"
APPROVER = "second.approver@example.com"
AUDITOR = "auditor.user@example.com"
VIEWER = "viewer.user@example.com"
FIN = "fin.admin@example.com"
APP_SP = "00000000-0000-0000-0000-00000000a99a"

CAT, SBX = "test_catalog", "platform_cc_sandbox"
PII = f"{CAT}.{SBX}.patients_pii_demo"
LEDGER_TABLE = f"{CAT}.{SBX}.finance_ledger_demo"
ETL = ("11111111-1111-1111-1111-111111111111", "1001", "pcc-sandbox-etl-bot")
CONTRACTOR = ("22222222-2222-2222-2222-222222222222", "1002", "pcc-sandbox-contractor-bot")
REPORTING = ("33333333-3333-3333-3333-333333333333", "1003", "pcc-sandbox-reporting-bot")
REAL_SP = ("44444444-4444-4444-4444-444444444444", "1004", "prod-ingest-sp")
GROUP = ("5005", "pcc-sandbox-ops")
WAREHOUSE, JOB = "wh0sandbox0001", "777001"
NOW = dt.datetime.now(dt.timezone.utc)


def ledger_rows() -> list[dict]:
    t = NOW - dt.timedelta(days=1)
    rows = [{"resource_key": f"UC_SCHEMA:{CAT}.{SBX}", "resource_type": "UC_SCHEMA", "resource_id": f"{CAT}.{SBX}",
             "resource_name": f"{CAT}.{SBX}", "purpose": "sandbox schema"}]
    for tbl in (PII, LEDGER_TABLE):
        rows.append({"resource_key": f"UC_TABLE:{tbl}", "resource_type": "UC_TABLE", "resource_id": tbl, "resource_name": tbl,
                     "purpose": "SYNTHETIC demo table"})
    for app_id, scim, name in (ETL, CONTRACTOR, REPORTING):
        rows.append({"resource_key": f"SERVICE_PRINCIPAL:{app_id}", "resource_type": "SERVICE_PRINCIPAL", "resource_id": app_id,
                     "resource_name": name, "purpose": f"inert sandbox service principal (scim id {scim}); live identity actions via pcc-executor"})
    rows += [{"resource_key": f"WORKSPACE_GROUP:{GROUP[0]}", "resource_type": "WORKSPACE_GROUP", "resource_id": GROUP[0],
              "resource_name": GROUP[1], "purpose": "sandbox group"},
             {"resource_key": f"SQL_WAREHOUSE:{WAREHOUSE}", "resource_type": "SQL_WAREHOUSE", "resource_id": WAREHOUSE,
              "resource_name": "sandbox-wh", "purpose": "sandbox warehouse"},
             {"resource_key": f"JOB:{JOB}", "resource_type": "JOB", "resource_id": JOB, "resource_name": "pcc-sandbox-nightly",
              "purpose": "sandbox job"}]
    for r in rows:
        r.update(created_by=DEPLOYER, created_at=t, collected_at=t)
    return rows


def load_serving(handle: Any, table: str, rows: Iterable[dict]) -> int:
    from backend.core import catalog

    spec = catalog.spec(table)
    rows = list(rows)
    cols = list(spec.columns)
    with psycopg.connect(handle.conninfo, autocommit=True) as c:
        c.execute(sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(sql.Identifier(handle.serving_schema)))
        c.execute(sql.SQL("DROP TABLE IF EXISTS {}.{}").format(sql.Identifier(handle.serving_schema), sql.Identifier(table)))
        c.execute(sql.SQL("CREATE TABLE {}.{} ({})").format(
            sql.Identifier(handle.serving_schema), sql.Identifier(table),
            sql.SQL(", ").join(sql.SQL("{} " + PG_TYPES[spec.columns[col]]).format(sql.Identifier(col)) for col in cols)))
        if rows:
            stmt = sql.SQL("INSERT INTO {}.{} ({}) VALUES ({})").format(
                sql.Identifier(handle.serving_schema), sql.Identifier(table),
                sql.SQL(", ").join(sql.Identifier(col) for col in cols), sql.SQL(", ").join(sql.Placeholder() * len(cols)))
            with c.cursor() as cur:
                cur.executemany(stmt, [tuple(r.get(col) for col in cols) for r in rows])
    return len(rows)


def privilege_event(event_id: str, *, target: str, securable: str, privileges: list[str], change_kind: str = "GRANT",
                    actor: str = "attacker@example.com", event_time: dt.datetime | None = None, sensitive: bool = True,
                    securable_type: str = "TABLE", collected_at: dt.datetime | None = None, sandbox: bool = True,
                    status_code: int = 200) -> dict:
    t = event_time or NOW
    return {"event_id": event_id, "event_time": t, "workspace_id": "1234567890123456", "service_name": "unityCatalog",
            "action_name": "updatePermissions", "actor": actor, "actor_type": "USER", "target_principal": target,
            "securable_type": securable_type, "securable": securable, "privileges_added": json.dumps(privileges),
            "privileges_removed": "[]", "change_kind": change_kind, "is_sensitive": sensitive, "status_code": status_code,
            "source_ip": "10.0.0.1", "user_agent": "test", "request_params": "{}", "is_sandbox": sandbox,
            "collected_at": collected_at or NOW}


# ---------------------------------------------------------------------------------------------- the fake workspace

class FakeDatabricks:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.mutations: list[tuple[str, str, Any]] = []
        self.uc: dict[str, dict[str, set[str]]] = {
            PII: {CONTRACTOR[0]: {"SELECT"}},
            LEDGER_TABLE: {ETL[0]: {"SELECT", "MODIFY"}},
            f"{CAT}.{SBX}": {APP_SP: {"USE_SCHEMA", "MANAGE"}},
            CAT: {"account users": {"USE_CATALOG", "ALL_PRIVILEGES"}},
            "prod_catalog.sales.orders": {"analysts": {"SELECT"}},
        }
        self.owners: dict[str, str] = {PII: DEPLOYER, LEDGER_TABLE: DEPLOYER, f"{CAT}.{SBX}": DEPLOYER, CAT: DEPLOYER}
        self.columns: dict[str, list[str]] = {PII: ["patient_id", "name", "dob", "ssn_last4", "email"],
                                              LEDGER_TABLE: ["entry_id", "amount", "account"]}
        self.acls: dict[str, list[dict]] = {
            f"sql/warehouses/{WAREHOUSE}": [
                {"service_principal_name": CONTRACTOR[0], "level": "CAN_MANAGE"},
                {"service_principal_name": APP_SP, "level": "CAN_MANAGE"},
                {"user_name": DEPLOYER, "level": "IS_OWNER"},
                {"group_name": "admins", "level": "CAN_MANAGE", "inherited": True}],
            f"jobs/{JOB}": [{"service_principal_name": APP_SP, "level": "CAN_MANAGE"}, {"user_name": DEPLOYER, "level": "IS_OWNER"},
                            {"group_name": "admins", "level": "CAN_MANAGE", "inherited": True}],
            "clusters/0101-prod-cluster": [{"user_name": "owner@example.com", "level": "CAN_MANAGE"}],
        }
        self.sps: dict[str, dict] = {}
        for app_id, scim, name in (ETL, CONTRACTOR, REPORTING, REAL_SP):
            self.sps[scim] = {"id": scim, "applicationId": app_id, "displayName": name, "active": True,
                              "entitlements": ["workspace-access", "databricks-sql-access"]}
        self.users = {"2001": {"id": "2001", "userName": "alice@example.com", "active": True}}
        self.groups: dict[str, dict] = {
            GROUP[0]: {"id": GROUP[0], "displayName": GROUP[1], "members": {ETL[1]: ETL[2]}},
            "6006": {"id": "6006", "displayName": "admins", "members": {"2001": "alice@example.com"}},
        }
        self.clusters = {"0101-prod-cluster": {"cluster_id": "0101-prod-cluster", "cluster_name": "prod", "spark_version": "15.4.x",
                                               "node_type_id": "i3.xlarge", "num_workers": 8, "autotermination_minutes": 0,
                                               "state": "RUNNING"}}
        self.warehouses = {WAREHOUSE: {"id": WAREHOUSE, "name": "sandbox-wh", "cluster_size": "2X-Small", "min_num_clusters": 1,
                                       "max_num_clusters": 1, "auto_stop_mins": 30, "enable_serverless_compute": True,
                                       "warehouse_type": "PRO", "state": "STOPPED"},
                           "prodwh01": {"id": "prodwh01", "name": "prod-wh", "cluster_size": "Large", "auto_stop_mins": 120,
                                        "state": "RUNNING"}}
        self.jobs = {JOB: {"job_id": int(JOB), "settings": {"name": "pcc-sandbox-nightly", "schedule": {
            "quartz_cron_expression": "0 0 2 * * ?", "timezone_id": "UTC", "pause_status": "UNPAUSED"}}}}
        self.endpoints = {"llm-prod": {"name": "llm-prod", "config": {"served_entities": [
            {"name": "e1", "entity_name": "m", "entity_version": "1", "workload_size": "Small", "scale_to_zero_enabled": False}]}}}
        self.runs: dict[int, dict] = {}
        self.job_runner: Callable[[dict], dict] | None = None
        self.next_run = 5000
        self.deny_manage_grant = False
        self.fail_paths: dict[str, Exception] = {}
        # how the SCIM API treats a NON-ADMIN caller (the app SP): Groups API denied with the SDK's real exception,
        # and optionally the ServicePrincipals list without the `groups` attribute
        self.deny_groups = False
        self.groups_error: Exception | None = None
        self.redact_sp_groups = False

    # -- helpers
    def _acl_view(self, key: str) -> dict:
        entries: dict[tuple[str, str], list[dict]] = {}
        for e in self.acls.get(key, []):
            fld = next(f for f in ("user_name", "group_name", "service_principal_name") if e.get(f))
            entries.setdefault((fld, e[fld]), []).append(
                {"permission_level": e["level"], "inherited": bool(e.get("inherited")),
                 **({"inherited_from_object": [f"/{key.rsplit('/', 1)[0]}/"]} if e.get("inherited") else {})})
        return {"object_id": f"/{key}", "access_control_list": [{f: n, "all_permissions": perms} for (f, n), perms in entries.items()]}

    def _scim_sp(self, sp: dict) -> dict:
        out = {**sp, "entitlements": [{"value": e} for e in sp["entitlements"]]}
        if not self.redact_sp_groups:
            out["groups"] = [{"value": g["id"], "display": g["displayName"], "type": "direct", "$ref": f"Groups/{g['id']}"}
                             for g in self.groups.values() if sp["id"] in g["members"]]
        return out

    @staticmethod
    def _filter_value(flt: str) -> tuple[str, str]:
        m = re.match(r'(\w+) eq "(.*)"', flt or "")
        if not m:
            raise BadRequest(f"unsupported filter {flt!r}")
        return m.group(1), m.group(2)

    def _patch_sp(self, sp: dict, body: dict) -> None:
        for op in body.get("Operations") or []:
            if op["op"] == "replace" and op.get("path") == "active":
                sp["active"] = bool(op["value"])
            elif op["op"] == "add" and op.get("path") == "entitlements":
                for v in op["value"]:
                    if v["value"] not in sp["entitlements"]:
                        sp["entitlements"].append(v["value"])
            elif op["op"] == "remove" and str(op.get("path", "")).startswith("entitlements[value eq"):
                ent = re.search(r'"(.*)"', op["path"]).group(1)
                sp["entitlements"] = [e for e in sp["entitlements"] if e != ent]
            else:
                raise BadRequest(f"unsupported SCIM op {op}")

    # -- the API surface
    def do(self, method: str, path: str = "", body: Any = None, query: Any = None, headers: Any = None, **_: Any):
        self.calls.append((method, path, body if body is not None else query))
        if method != "GET":
            self.mutations.append((method, path, copy.deepcopy(body)))
        if path in self.fail_paths:
            raise self.fail_paths[path]
        q = query or {}
        m = re.match(r"^/api/2\.1/unity-catalog/permissions/([a-z_]+)/(.+)$", path)
        if m:
            name = unquote(m.group(2))
            grants = self.uc.setdefault(name, {})
            if method == "PATCH":
                for ch in body.get("changes") or []:
                    p = ch["principal"]
                    if self.deny_manage_grant and "MANAGE" in (ch.get("add") or []):
                        raise PermissionDenied("User does not have MANAGE on Table")
                    grants.setdefault(p, set()).update(ch.get("add") or [])
                    grants[p] -= set(ch.get("remove") or [])
                    if not grants[p]:
                        grants.pop(p)
            return {"privilege_assignments": [{"principal": p, "privileges": sorted(v)} for p, v in grants.items()]}
        if path == "/api/2.1/unity-catalog/metastore_summary":
            return {"metastore_id": "ms-1", "owner": "metastore_admins"}
        m = re.match(r"^/api/2\.1/unity-catalog/tables/(.+)$", path)
        if m:
            name = unquote(m.group(1))
            if name not in self.columns and name not in self.owners:
                raise NotFound(f"Table '{name}' does not exist.")
            if method == "PATCH":
                self.owners[name] = body["owner"]
            return {"full_name": name, "owner": self.owners.get(name), "columns": [{"name": c} for c in self.columns.get(name, [])]}
        m = re.match(r"^/api/2\.1/unity-catalog/(catalogs|schemas)/(.+)$", path)
        if m:
            name = unquote(m.group(2))
            if method == "PATCH":
                self.owners[name] = body["owner"]
            return {"full_name": name, "owner": self.owners.get(name)}
        m = re.match(r"^/api/2\.0/permissions/(.+)$", path)
        if m:
            key = m.group(1)
            if key not in self.acls:
                raise NotFound(f"{key} does not exist")
            if method in ("PATCH", "PUT"):
                inherited = [e for e in self.acls[key] if e.get("inherited")]
                direct = [] if method == "PUT" else [e for e in self.acls[key] if not e.get("inherited")]
                for e in body.get("access_control_list") or []:
                    fld = next(f for f in ("user_name", "group_name", "service_principal_name") if e.get(f))
                    direct = [d for d in direct if d.get(fld) != e[fld]] if method == "PATCH" else direct
                    direct.append({fld: e[fld], "level": e["permission_level"]})
                if key.startswith("jobs/") and not any(d["level"] == "IS_OWNER" for d in direct):
                    raise BadRequest("The job must have exactly one owner.")
                self.acls[key] = direct + inherited
            return self._acl_view(key)
        if path.startswith("/api/2.0/preview/scim/v2/"):
            return self._scim(method, path[len("/api/2.0/preview/scim/v2/"):], body, q)
        if path == "/api/2.1/clusters/get":
            c = self.clusters.get(q.get("cluster_id"))
            if not c:
                raise NotFound("cluster does not exist")
            return copy.deepcopy(c)
        if path in ("/api/2.1/clusters/edit", "/api/2.1/clusters/resize", "/api/2.1/clusters/delete", "/api/2.1/clusters/start"):
            c = self.clusters[body["cluster_id"]]
            c.update({k: v for k, v in body.items() if k != "cluster_id"})
            return {}
        m = re.match(r"^/api/2\.0/sql/warehouses/([^/]+)(/(edit|stop|start))?$", path)
        if m:
            w = self.warehouses.get(m.group(1))
            if not w:
                raise NotFound("warehouse does not exist")
            if m.group(3) == "edit":
                w.update(body)
            elif m.group(3) == "stop":
                w["state"] = "STOPPED"
            elif m.group(3) == "start":
                w["state"] = "RUNNING"
            return copy.deepcopy(w) if method == "GET" else {}
        if path == "/api/2.2/jobs/get":
            j = self.jobs.get(str(q.get("job_id")))
            if not j:
                raise NotFound("job does not exist")
            return copy.deepcopy(j)
        if path == "/api/2.2/jobs/update":
            self.jobs[str(body["job_id"])]["settings"].update(body["new_settings"])
            return {}
        m = re.match(r"^/api/2\.0/serving-endpoints/([^/]+)(/config)?$", path)
        if m:
            e = self.endpoints.get(m.group(1))
            if not e:
                raise NotFound("endpoint does not exist")
            if m.group(2):
                e["config"]["served_entities"] = body["served_entities"]
            return copy.deepcopy(e)
        if path == "/api/2.2/jobs/run-now":
            self.next_run += 1
            rid = self.next_run
            out = self.job_runner(body["job_parameters"]) if self.job_runner else {"ok": False, "error": "no job runner"}
            self.runs[rid] = {"params": body["job_parameters"], "output": out, "task_run_id": rid + 100000}
            return {"run_id": rid, "number_in_job": 1}
        if path == "/api/2.2/jobs/runs/get":
            r = self.runs[int(q["run_id"])]
            return {"run_id": int(q["run_id"]), "state": {"life_cycle_state": "TERMINATED",
                                                         "result_state": "SUCCESS" if r["output"].get("ok") else "FAILED"},
                    "tasks": [{"run_id": r["task_run_id"]}], "run_page_url": f"https://example/run/{q['run_id']}"}
        if path == "/api/2.2/jobs/runs/get-output":
            r = next(v for v in self.runs.values() if v["task_run_id"] == int(q["run_id"]))
            return {"notebook_output": {"result": json.dumps(r["output"], default=str)}}
        m = re.match(r"^/api/2\.0/apps/(.+)$", path)
        if m:
            return {"name": m.group(1), "service_principal_client_id": APP_SP}
        raise NotFound(f"offline fake: no route for {method} {path}")

    def _scim(self, method: str, rest: str, body: Any, q: dict) -> Any:
        parts = rest.split("/")
        coll, rid = parts[0], (parts[1] if len(parts) > 1 else None)
        if coll == "ServicePrincipals":
            if rid is None:
                items = list(self.sps.values())
                if q.get("filter"):
                    attr, val = self._filter_value(q["filter"])
                    items = [s for s in items if str(s.get(attr)) == val]
                start, count = int(q.get("startIndex") or 1), int(q.get("count") or 100)
                page = items[start - 1:start - 1 + count]
                return {"totalResults": len(items), "startIndex": start, "Resources": [self._scim_sp(s) for s in page]}
            sp = self.sps.get(rid)
            if sp is None:
                raise NotFound(f"ServicePrincipal {rid} not found")
            if method == "PATCH":
                self._patch_sp(sp, body)
            return self._scim_sp(sp)
        if coll == "Users":
            if rid is None:
                if str(q.get("filter", "")).startswith("groups"):
                    raise BadRequest("Attribute urn:ietf:params:scim:schemas:core:2.0:User:groups.value is not supported.")
                attr, val = self._filter_value(q.get("filter", ""))
                items = [u for u in self.users.values() if str(u.get(attr)).lower() == val.lower()]
                return {"totalResults": len(items), "Resources": items}
            return self.users[rid]
        if coll == "Groups":
            if self.groups_error is not None:
                raise self.groups_error
            if self.deny_groups:
                raise PermissionDenied("unable to parse response")
            if rid is None:
                items = list(self.groups.values())
                if q.get("filter"):
                    attr, val = self._filter_value(q["filter"])
                    items = [g for g in items if str(g.get(attr)) == val]
                return {"totalResults": len(items), "Resources": [self._group_view(g) for g in items]}
            g = self.groups.get(rid)
            if g is None:
                raise NotFound(f"Group {rid} not found")
            if method == "PATCH":
                for op in body.get("Operations") or []:
                    if op["op"] == "add":
                        for mbr in op["value"]["members"]:
                            g["members"][mbr["value"]] = mbr["value"]
                    elif op["op"] == "remove":
                        sid = re.search(r'"(.*)"', op["path"]).group(1)
                        g["members"].pop(sid, None)
            return self._group_view(g)
        raise NotFound(f"no SCIM collection {coll}")

    @staticmethod
    def _group_view(g: dict) -> dict:
        return {"id": g["id"], "displayName": g["displayName"],
                "members": [{"value": k, "display": v} for k, v in g["members"].items()]}


class FakeWorkspaceClient:
    def __init__(self, fake: FakeDatabricks, me: str = DEPLOYER) -> None:
        self.api_client = fake
        self.config = SimpleNamespace(host="https://example.cloud.databricks.com")
        self.current_user = SimpleNamespace(me=lambda: SimpleNamespace(user_name=me))

    def get_workspace_id(self) -> int:
        return 1234567890123456


# ---------------------------------------------------------------------------------------------- setup

def setup(monkeypatch: Any, handle: Any, *, events: list[dict] | None = None, provisioning: list[dict] | None = None,
          grants: list[dict] | None = None, sensitive: list[dict] | None = None, ledger: list[dict] | None = None) -> FakeDatabricks:
    from backend.alerts import sensitivity
    from backend.alerts.poller import POLLER
    from backend.core import config, reader
    from backend.remediation import context, service

    fake = FakeDatabricks()
    client = FakeWorkspaceClient(fake)
    monkeypatch.setattr(config, "workspace_client", lambda: client)
    monkeypatch.setattr(service, "BACKGROUND_FINALIZE", False)
    load_serving(handle, "sandbox_resources", ledger_rows() if ledger is None else ledger)
    load_serving(handle, "privilege_events", events or [])
    load_serving(handle, "provisioning_events", provisioning or [])
    load_serving(handle, "uc_grants", grants or [])
    load_serving(handle, "sensitive_tables", sensitive or [])
    reader.invalidate()
    context.refresh()
    sensitivity.reset()
    POLLER._names.clear()       # noqa: SLF001 — per-test name cache
    POLLER._release()           # noqa: SLF001
    return fake


def grant(handle: Any, email: str, role: str) -> None:
    from backend.core import roles

    handle.query(sql.SQL("INSERT INTO {}.app_role_grant (email, role, granted_by, reason) VALUES (%s, %s, 'test', 'test grant')")
                 .format(sql.Identifier(handle.app_schema)), (email, role))
    roles.invalidate()


def audit_rows(handle: Any, action: str | None = None) -> list[tuple]:
    rows = handle.query(sql.SQL("SELECT action, subject_type, subject_id, actor, detail FROM {}.audit_log ORDER BY seq")
                        .format(sql.Identifier(handle.app_schema)))
    return [r for r in rows if action is None or r[0] == action]


def app_rows(handle: Any, query: str, params: Any = None) -> list[tuple]:
    return handle.query(sql.SQL(query).format(app=sql.Identifier(handle.app_schema)), params)


def h(email: str) -> dict:
    return {"X-Forwarded-Email": email}
