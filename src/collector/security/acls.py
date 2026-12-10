"""Workspace object ACLs via the Permissions API (READ-ONLY: list + GET permissions, never a write).

`collect_workspace_acls(api, ...)` enumerates the object types of contracts/data_contract.md → workspace_acls, then
GETs each object's ACL on a bounded thread pool (≤ 8) with retry/backoff on 429/5xx. One failing object never fails
the run — failures are counted per object type and returned for the `coverage` row.

`api(method, path, query=None) -> dict` is injected (WorkspaceClient.api_client.do in the job, a fake in tests).
"""
from __future__ import annotations

import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Iterable, Optional

from .model import GROUP, SP, USER, Directory, group_key, sha1, sp_key, user_key

Api = Callable[..., dict]

# object_type (contract) → Permissions API path segment
PERMISSION_PATHS = {
    "cluster": "clusters", "sql_warehouse": "warehouses", "job": "jobs", "pipeline": "pipelines",
    "serving_endpoint": "serving-endpoints", "app": "apps", "instance_pool": "instance-pools",
    "cluster_policy": "cluster-policies", "directory": "directories", "repo": "repos", "dashboard": "dashboards",
    "genie_space": "genie", "lakebase_project": "database-projects",
}
SENSITIVE_LEVELS = frozenset({"CAN_MANAGE", "IS_OWNER", "MANAGE"})
ALWAYS_SENSITIVE_TYPES = frozenset({"tokens", "passwords"})
_NOT_APPLICABLE = re.compile(r"disabled or not available|FEATURE_DISABLED", re.IGNORECASE)
_NOT_RETRYABLE = re.compile(r"(PERMISSION_DENIED|RESOURCE_DOES_NOT_EXIST|NOT_FOUND|INVALID_PARAMETER_VALUE|"
                            r"FEATURE_DISABLED|BAD_REQUEST|disabled or not available|does not exist|\b40[034]\b)",
                            re.IGNORECASE)
_RETRYABLE = re.compile(r"(429|Too Many Requests|RESOURCE_EXHAUSTED|REQUEST_LIMIT_EXCEEDED|TEMPORARILY_UNAVAILABLE|"
                        r"\b50[0234]\b|Internal ?Error|Service Unavailable|timed? ?out|Connection)", re.IGNORECASE)


def is_retryable(exc: BaseException) -> bool:
    code = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(code, int):
        return code == 429 or code >= 500
    msg = f"{type(exc).__name__}: {exc}"
    if _NOT_RETRYABLE.search(msg):
        return False
    return bool(_RETRYABLE.search(msg))


def call_with_retry(fn: Callable[[], Any], *, attempts: int = 5, base_delay: float = 1.0,
                    sleep: Callable[[float], None] = time.sleep) -> Any:
    """Run fn(); retry 429/5xx with exponential backoff + jitter. Non-retryable errors raise immediately."""
    delay = base_delay
    for i in range(1, attempts + 1):
        try:
            return fn()
        except Exception as e:  # noqa: BLE001
            if i >= attempts or not is_retryable(e):
                raise
            sleep(delay + random.random() * delay)
            delay = min(delay * 2, 30.0)
    raise RuntimeError("unreachable")


# ───────────────────────────────────────────────────────────────── pure parsing ──
def acl_principal(entry: dict, d: Directory) -> tuple[str, str, str]:
    """ACL entry → (principal_key, principal_type, principal_name)."""
    if entry.get("user_name"):
        name = str(entry["user_name"]).lower()
        return user_key(name), USER, name
    if entry.get("service_principal_name"):
        name = str(entry["service_principal_name"]).lower()
        return sp_key(name), SP, name
    if entry.get("group_name"):
        name = str(entry["group_name"])
        return group_key(name), GROUP, name
    key, ptype, _ = d.resolve(entry.get("principal"))
    return key, ptype, str(entry.get("principal") or "")


def is_sensitive_acl(object_type: str, level: str, principal_key: str, run_as_key: Optional[str]) -> bool:
    lvl = str(level or "").upper()
    if object_type in ALWAYS_SENSITIVE_TYPES:
        return True
    if lvl in SENSITIVE_LEVELS:
        return True
    # CAN_MANAGE_RUN on a job that runs as someone else lets the holder run code as that identity
    return object_type == "job" and lvl == "CAN_MANAGE_RUN" and bool(run_as_key) and run_as_key != principal_key


def parse_permissions(resp: dict, obj: dict, d: Directory) -> list[dict]:
    """Permissions API response → workspace_acls rows (without is_broad_grantee / is_sandbox / collected_at)."""
    rows: list[dict] = []
    owner = None
    entries = resp.get("access_control_list") or []
    for e in entries:
        for p in e.get("all_permissions") or []:
            if p.get("permission_level") == "IS_OWNER" and not p.get("inherited"):
                owner = acl_principal(e, d)[2]
    for e in entries:
        pkey, ptype, pname = acl_principal(e, d)
        for p in e.get("all_permissions") or []:
            level = p.get("permission_level")
            inherited = bool(p.get("inherited"))
            inh_from = ",".join(p.get("inherited_from_object") or []) or None
            rows.append({
                "acl_key": sha1(obj["object_type"], obj["object_id"], pkey, level, inherited, inh_from),
                "object_type": obj["object_type"], "object_id": str(obj["object_id"]),
                "object_name": obj.get("object_name"), "object_owner": owner or obj.get("owner"),
                "principal_key": pkey, "principal_type": ptype, "principal_name": pname,
                "permission_level": level, "inherited": inherited, "inherited_from_object": inh_from,
                "is_sensitive": is_sensitive_acl(obj["object_type"], level, pkey, obj.get("run_as_key")),
            })
    return rows


def parse_secret_acls(resp: dict, obj: dict, d: Directory) -> list[dict]:
    """secrets/acls/list response → workspace_acls rows (object_type secret_scope; levels READ/WRITE/MANAGE)."""
    rows = []
    for item in resp.get("items") or []:
        pkey, ptype, _ = d.resolve(item.get("principal"))
        pname = str(item.get("principal") or "")
        pname = pname.lower() if ptype in (USER, SP) else pname
        level = item.get("permission")
        rows.append({
            "acl_key": sha1("secret_scope", obj["object_id"], pkey, level, False, None),
            "object_type": "secret_scope", "object_id": obj["object_id"], "object_name": obj["object_id"],
            "object_owner": None, "principal_key": pkey, "principal_type": ptype, "principal_name": pname,
            "permission_level": level, "inherited": False, "inherited_from_object": None,
            "is_sensitive": str(level).upper() == "MANAGE",
        })
    return rows


# ───────────────────────────────────────────────────────────────── enumeration ──
def _paged(api: Api, path: str, list_key: str, *, query: Optional[dict] = None, token_param: str = "page_token",
           token_key: str = "next_page_token", max_pages: int = 1000) -> list[dict]:
    out: list[dict] = []
    q = dict(query or {})
    for _ in range(max_pages):
        resp = call_with_retry(lambda: api("GET", path, query=q)) or {}
        out.extend(resp.get(list_key) or [])
        tok = resp.get(token_key)
        if not tok:
            break
        q[token_param] = tok
    return out


def _run_as_key(settings_run_as: Optional[dict]) -> Optional[str]:
    if not settings_run_as:
        return None
    if settings_run_as.get("service_principal_name"):
        return sp_key(settings_run_as["service_principal_name"])
    if settings_run_as.get("user_name"):
        return user_key(settings_run_as["user_name"])
    return None


def enumerate_objects(api: Api, errors: dict[str, list[str]]) -> dict[str, list[dict]]:
    """object_type → [{object_type, object_id, object_name, owner?, run_as_key?}] — read-only list calls."""
    objs: dict[str, list[dict]] = {}

    def guard(otype: str, fn: Callable[[], list[dict]]) -> None:
        try:
            objs[otype] = fn()
        except Exception as e:  # noqa: BLE001
            objs[otype] = []
            errors.setdefault(otype, []).append(f"list failed: {type(e).__name__}: {str(e)[:200]}")

    guard("cluster", lambda: [
        {"object_type": "cluster", "object_id": c["cluster_id"], "object_name": c.get("cluster_name"),
         "owner": c.get("creator_user_name")}
        for c in _paged(api, "/api/2.1/clusters/list", "clusters", query={"page_size": 100})])
    guard("sql_warehouse", lambda: [
        {"object_type": "sql_warehouse", "object_id": x["id"], "object_name": x.get("name"),
         "owner": x.get("creator_name")}
        for x in (call_with_retry(lambda: api("GET", "/api/2.0/sql/warehouses")) or {}).get("warehouses") or []])

    def jobs() -> list[dict]:
        out = []
        for j in _paged(api, "/api/2.2/jobs/list", "jobs", query={"limit": 100}):
            s = j.get("settings") or {}
            out.append({"object_type": "job", "object_id": str(j["job_id"]), "object_name": s.get("name"),
                        "owner": j.get("creator_user_name"),
                        "run_as_key": _run_as_key(s.get("run_as")) or (
                            user_key(j["run_as_user_name"]) if j.get("run_as_user_name") and "@" in j["run_as_user_name"]
                            else sp_key(j["run_as_user_name"]) if j.get("run_as_user_name") else None)})
        return out

    guard("job", jobs)
    guard("pipeline", lambda: [
        {"object_type": "pipeline", "object_id": p["pipeline_id"], "object_name": p.get("name"),
         "owner": p.get("creator_user_name")}
        for p in _paged(api, "/api/2.0/pipelines", "statuses", query={"max_results": 100})])
    guard("serving_endpoint", lambda: [
        {"object_type": "serving_endpoint", "object_id": e["id"], "object_name": e.get("name"),
         "owner": e.get("creator")}
        for e in (call_with_retry(lambda: api("GET", "/api/2.0/serving-endpoints")) or {}).get("endpoints") or []
        if e.get("id")])
    guard("app", lambda: [
        {"object_type": "app", "object_id": a["name"], "object_name": a.get("name"), "owner": a.get("creator")}
        for a in _paged(api, "/api/2.0/apps", "apps", query={"page_size": 100})])
    guard("instance_pool", lambda: [
        {"object_type": "instance_pool", "object_id": p["instance_pool_id"], "object_name": p.get("instance_pool_name")}
        for p in (call_with_retry(lambda: api("GET", "/api/2.0/instance-pools/list")) or {}).get("instance_pools") or []])
    guard("cluster_policy", lambda: [
        {"object_type": "cluster_policy", "object_id": p["policy_id"], "object_name": p.get("name"),
         "owner": p.get("creator_user_name")}
        for p in (call_with_retry(lambda: api("GET", "/api/2.0/policies/clusters/list")) or {}).get("policies") or []])
    guard("secret_scope", lambda: [
        {"object_type": "secret_scope", "object_id": s["name"], "object_name": s["name"]}
        for s in (call_with_retry(lambda: api("GET", "/api/2.0/secrets/scopes/list")) or {}).get("scopes") or []])

    def tree(root: str) -> list[dict]:
        out = []
        st = call_with_retry(lambda: api("GET", "/api/2.0/workspace/get-status", query={"path": root})) or {}
        if st.get("object_id") is not None:
            out.append({"object_type": "directory", "object_id": str(st["object_id"]), "object_name": root})
        listing = call_with_retry(lambda: api("GET", "/api/2.0/workspace/list", query={"path": root})) or {}
        for o in listing.get("objects") or []:
            kind = o.get("object_type")
            if kind == "DIRECTORY":
                out.append({"object_type": "directory", "object_id": str(o["object_id"]), "object_name": o.get("path")})
            elif kind == "REPO":
                out.append({"object_type": "repo", "object_id": str(o["object_id"]),
                            "object_name": o.get("path")})
        return out

    guard("directory", lambda: tree("/Shared") + tree("/Repos"))
    guard("dashboard", lambda: [
        {"object_type": "dashboard", "object_id": x["dashboard_id"], "object_name": x.get("display_name")}
        for x in _paged(api, "/api/2.0/lakeview/dashboards", "dashboards", query={"page_size": 100})])
    guard("genie_space", lambda: [
        {"object_type": "genie_space", "object_id": x["space_id"], "object_name": x.get("title")}
        for x in _paged(api, "/api/2.0/genie/spaces", "spaces", query={"page_size": 100})])
    guard("lakebase_project", lambda: [
        {"object_type": "lakebase_project", "object_id": x.get("project_id") or str(x.get("name", "")).split("/")[-1],
         "object_name": (x.get("status") or {}).get("display_name") or x.get("project_id"),
         "owner": (x.get("status") or {}).get("owner")}
        for x in _paged(api, "/api/2.0/postgres/projects", "projects", query={"page_size": 100})])
    objs["tokens"] = [{"object_type": "tokens", "object_id": "tokens", "object_name": "authorization/tokens"}]
    objs["passwords"] = [{"object_type": "passwords", "object_id": "passwords", "object_name": "authorization/passwords"}]
    return objs


def fetch_acl(api: Api, obj: dict, d: Directory) -> list[dict]:
    otype = obj["object_type"]
    if otype == "secret_scope":
        resp = call_with_retry(lambda: api("GET", "/api/2.0/secrets/acls/list", query={"scope": obj["object_id"]}))
        return parse_secret_acls(resp or {}, obj, d)
    if otype in ("tokens", "passwords"):
        path = f"/api/2.0/permissions/authorization/{otype}"
    else:
        path = f"/api/2.0/permissions/{PERMISSION_PATHS[otype]}/{obj['object_id']}"
    resp = call_with_retry(lambda: api("GET", path))
    return parse_permissions(resp or {}, obj, d)


def collect_workspace_acls(api: Api, d: Directory, *, max_workers: int = 8,
                           objects: Optional[dict[str, list[dict]]] = None) -> tuple[list[dict], dict]:
    """→ (rows, stats). stats = {object_type: {objects, ok, failed, rows, errors[:5]}}."""
    errors: dict[str, list[str]] = {}
    objs = objects if objects is not None else enumerate_objects(api, errors)
    flat = [o for v in objs.values() for o in v]
    stats: dict[str, dict] = {}
    for t in list(objs) + [o["object_type"] for o in flat]:
        stats.setdefault(t, {"objects": 0, "ok": 0, "failed": 0, "rows": 0, "errors": list(errors.get(t, []))[:5]})
    for o in flat:
        stats[o["object_type"]]["objects"] += 1
    for t, errs in errors.items():
        stats.setdefault(t, {"objects": 0, "ok": 0, "failed": 0, "rows": 0, "errors": errs[:5]})
        stats[t]["list_failed"] = True
    lock = threading.Lock()
    rows: list[dict] = []

    def work(o: dict) -> None:
        try:
            r = fetch_acl(api, o, d)
            with lock:
                rows.extend(r)
                stats[o["object_type"]]["ok"] += 1
                stats[o["object_type"]]["rows"] += len(r)
        except Exception as e:  # noqa: BLE001
            with lock:
                s = stats[o["object_type"]]
                # "ACLs for passwords are disabled or not available in this tier" = feature off, not a failure
                key = "not_applicable" if _NOT_APPLICABLE.search(str(e)) else "failed"
                s[key] = s.get(key, 0) + 1
                if len(s["errors"]) < 5:
                    s["errors"].append(f"{o['object_id']}: {type(e).__name__}: {str(e)[:160]}")

    with ThreadPoolExecutor(max_workers=max(1, min(8, max_workers))) as pool:
        list(pool.map(work, flat))
    # de-duplicate (an object can appear twice, e.g. /Repos listed as directory and repo)
    seen: set[str] = set()
    uniq = []
    for r in rows:
        if r["acl_key"] not in seen:
            seen.add(r["acl_key"])
            uniq.append(r)
    return uniq, stats


def flag_rows(rows: Iterable[dict], broad_keys: set[str], sandbox_objects: set[tuple[str, str]]) -> list[dict]:
    """Add is_broad_grantee + is_sandbox. sandbox_objects = {(object_type, object_id)} from the ledger."""
    out = []
    for r in rows:
        r = dict(r)
        r["is_broad_grantee"] = r["principal_key"] in broad_keys
        r["is_sandbox"] = (r["object_type"], str(r["object_id"])) in sandbox_objects
        out.append(r)
    return out


# ledger resource_type → workspace_acls object_type
LEDGER_OBJECT_TYPES = {"SQL_WAREHOUSE": "sql_warehouse", "JOB": "job", "CLUSTER": "cluster"}


def sandbox_object_set(ledger: Iterable[dict]) -> set[tuple[str, str]]:
    out = set()
    for r in ledger:
        ot = LEDGER_OBJECT_TYPES.get(str(r.get("resource_type") or "").upper())
        if ot and r.get("resource_id"):
            out.add((ot, str(r["resource_id"])))
    return out
