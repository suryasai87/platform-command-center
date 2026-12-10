"""Pure parsers: one `system.access.audit` row → a privilege_events / provisioning_events row (contract columns).

Input `ev` is a plain dict (built by audit_events.py from the Spark row):
    event_id, event_time (datetime), workspace_id (str, raw), service_name, action_name, actor (user_identity.email),
    request_params (dict[str, str]), status_code (int|None), result (response.result str|None), source_ip, user_agent
No Spark, no network — unit-tested in tests/collector/security/test_audit_events*.py.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from . import policy

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
MAX_PARAMS_CHARS = 4096
MAX_VALUE_CHARS = 1500

ACL_RESOURCE_TYPES = {
    "genie": "GENIE_SPACE", "directories": "DIRECTORY", "notebooks": "NOTEBOOK", "files": "FILE",
    "dashboards": "DASHBOARD", "queries": "QUERY", "alerts": "ALERT", "repos": "REPO", "endpoints": "SQL_WAREHOUSE",
    "warehouses": "SQL_WAREHOUSE", "pipelines": "PIPELINE", "jobs": "JOB", "clusters": "CLUSTER",
    "instance-pools": "INSTANCE_POOL", "cluster-policies": "CLUSTER_POLICY", "experiments": "EXPERIMENT",
    "registered-models": "REGISTERED_MODEL", "serving-endpoints": "SERVING_ENDPOINT", "apps": "APP",
    "database-projects": "LAKEBASE_PROJECT", "authorization": "TOKENS", "lakeview": "DASHBOARD",
}
SERVICE_ACL_TYPES = {
    "jobs": "JOB", "clusters": "CLUSTER", "clusterPolicies": "CLUSTER_POLICY", "instancePools": "INSTANCE_POOL",
    "databrickssql": "SQL_WAREHOUSE", "deltaPipelines": "PIPELINE", "apps": "APP", "secrets": "SECRET_SCOPE",
    "postgres": "LAKEBASE_PROJECT", "repos": "REPO", "dashboards": "DASHBOARD", "notebook": "NOTEBOOK",
}


@dataclass
class ParseContext:
    """Lookups the parsers need (all optional; built by audit_events.py)."""
    catalog: str = ""
    sandbox_schema: str = ""
    sandbox_ids: set = field(default_factory=set)        # ledger resource_ids + resource_names (lower-case)
    scim_names: dict = field(default_factory=dict)       # scim id → principal name (userName / displayName / appId)
    clusters: dict = field(default_factory=dict)         # cluster_id → {cluster_name, worker_node_type, driver_node_type,
                                                         #   worker_count, min_autoscale_workers, max_autoscale_workers, cluster_source}
    warehouses: dict = field(default_factory=dict)       # warehouse_id → {warehouse_name, warehouse_size, warehouse_type,
                                                         #   min_clusters, max_clusters}
    node_rates: dict = field(default_factory=dict)       # (node_type, kind JOBS|ALL_PURPOSE|DLT) → list $ per node-hour
    sql_prices: dict = field(default_factory=dict)       # SERVERLESS|PRO|CLASSIC → list $ per DBU
    gpu_node_types: set = field(default_factory=set)     # node types with gpu_count > 0 (system.compute.node_types)

    def sandbox_prefix(self) -> str:
        return f"{self.catalog}.{self.sandbox_schema}".lower() if self.catalog and self.sandbox_schema else ""


# ───────────────────────────────────────────────────────────── small helpers ──
def loads(value: Any) -> Any:
    """JSON-decode a request_params value (they are JSON-encoded strings); returns None when not JSON."""
    if value is None or isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return None


def actor_type(actor: Optional[str]) -> str:
    a = (actor or "").strip()
    if "@" in a:
        return "USER"
    if UUID_RE.match(a):
        return "SERVICE_PRINCIPAL"
    return "SYSTEM"


def principal_kind(name: Optional[str]) -> str:
    n = (name or "").strip()
    if "@" in n:
        return "USER"
    if UUID_RE.match(n):
        return "SERVICE_PRINCIPAL"
    return "GROUP" if n else "UNKNOWN"


def resolved_workspace_id(ev: dict) -> str:
    rp = ev.get("request_params") or {}
    return str(rp.get("workspace_id") or ev.get("workspace_id") or "0")


def trim_params(rp: Optional[dict]) -> str:
    """request_params as JSON, ≤ 4 KB and always valid JSON (long values cut, then the largest keys dropped)."""
    rp = dict(rp or {})
    out = {}
    for k, v in sorted(rp.items()):
        s = "" if v is None else str(v)
        out[k] = s if len(s) <= MAX_VALUE_CHARS else s[:MAX_VALUE_CHARS] + "…(truncated)"
    text = json.dumps(out, sort_keys=True, ensure_ascii=False)
    dropped = []
    while len(text) > MAX_PARAMS_CHARS and out:
        biggest = max(out, key=lambda k: len(out[k]))
        dropped.append(biggest)
        out.pop(biggest)
        out["_trimmed_keys"] = ",".join(dropped)
        text = json.dumps(out, sort_keys=True, ensure_ascii=False)
    return text


def _norm_list(values: Iterable[Any]) -> list[str]:
    out = []
    for v in values or []:
        p = policy.normalize_privilege(v)
        if p and p not in out:
            out.append(p)
    return out


def _jsonlist(values: Iterable[str]) -> str:
    return json.dumps(list(values))


def _is_sandbox(ctx: ParseContext, *candidates: Optional[str]) -> bool:
    prefix = ctx.sandbox_prefix()
    for c in candidates:
        if not c:
            continue
        lc = str(c).strip().lower().replace("`", "")
        if prefix and (lc == prefix or lc.startswith(prefix + ".")):
            return True
        if lc in ctx.sandbox_ids:
            return True
    return False


def _name_for_scim(ctx: ParseContext, scim_id: Optional[str]) -> Optional[str]:
    if not scim_id:
        return None
    return ctx.scim_names.get(str(scim_id)) or f"scim:{scim_id}"


def _base(ev: dict) -> dict:
    return {
        "event_id": ev.get("event_id"),
        "event_time": ev.get("event_time"),
        "workspace_id": resolved_workspace_id(ev),
        "service_name": ev.get("service_name"),
        "action_name": ev.get("action_name"),
        "actor": ev.get("actor"),
        "actor_type": actor_type(ev.get("actor")),
        "status_code": ev.get("status_code"),
        "source_ip": ev.get("source_ip"),
        "user_agent": ev.get("user_agent"),
        "request_params": trim_params(ev.get("request_params")),
    }


def _row(ev: dict, ctx: ParseContext, *, change_kind: str, target: Optional[str], securable_type: Optional[str],
         securable: Optional[str], added: Iterable[str] = (), removed: Iterable[str] = (),
         sensitive: bool = False, sandbox_extra: Iterable[Optional[str]] = ()) -> dict:
    row = _base(ev)
    row.update({
        "target_principal": target,
        "securable_type": securable_type,
        "securable": securable,
        "privileges_added": _jsonlist(added),
        "privileges_removed": _jsonlist(removed),
        "change_kind": change_kind,
        "is_sensitive": bool(sensitive),
        "is_sandbox": _is_sandbox(ctx, securable, target, *sandbox_extra),
    })
    return row


# ───────────────────────────────────────────────────────────── privilege events ──
def parse_uc_changes(changes_json: Any) -> list[dict]:
    """UC `changes` param → [{"principal", "add": [...], "remove": [...]}] (privileges normalised)."""
    changes = loads(changes_json)
    if isinstance(changes, dict):
        changes = changes.get("changes") or [changes]
    out = []
    for c in changes or []:
        if not isinstance(c, dict):
            continue
        out.append({"principal": c.get("principal"), "add": _norm_list(c.get("add") or []),
                    "remove": _norm_list(c.get("remove") or [])})
    return out


def _uc_permissions(ev: dict, ctx: ParseContext) -> Optional[dict]:
    rp = ev.get("request_params") or {}
    changes = parse_uc_changes(rp.get("changes"))
    stype = (rp.get("securable_type") or ("SHARE" if ev.get("action_name") == "updateSharePermissions" else "")).upper() or None
    securable = rp.get("securable_full_name") or rp.get("full_name_arg") or rp.get("name") or rp.get("name_arg")
    principals = sorted({c["principal"] for c in changes if c.get("principal")})
    added = sorted({p for c in changes for p in c["add"]})
    removed = sorted({p for c in changes for p in c["remove"]})
    kind = "GRANT" if added else ("REVOKE" if removed else "OTHER")
    sensitive = any(policy.is_sensitive_uc_privilege(p, stype) for p in added)
    return _row(ev, ctx, change_kind=kind, target=",".join(principals) or None, securable_type=stype,
                securable=securable, added=added, removed=removed, sensitive=sensitive, sandbox_extra=principals)


def is_system_catalog(securable: Optional[str]) -> bool:
    """True for the Databricks-managed `system` catalog and anything inside it."""
    s = (securable or "").strip().lower().replace("`", "")
    return s == "system" or s.startswith("system.")


def _uc_owner(ev: dict, ctx: ParseContext) -> Optional[dict]:
    rp = ev.get("request_params") or {}
    if not rp.get("owner"):
        return None
    stype = policy.UC_OWNER_ACTIONS[ev["action_name"]]
    securable = (rp.get("full_name_arg") or rp.get("name_arg") or rp.get("full_name") or rp.get("name")
                 or rp.get("id") or rp.get("metastore_id"))
    if is_system_catalog(securable) and stype != "METASTORE":
        return None  # Databricks-managed system catalog ownership churn (see audit_events.action_filter_sql)
    return _row(ev, ctx, change_kind="OWNER_CHANGE", target=rp.get("owner"), securable_type=stype,
                securable=securable, added=["OWNER"], sensitive=True)


def _accounts(ev: dict, ctx: ParseContext) -> Optional[dict]:
    a = ev.get("action_name")
    rp = ev.get("request_params") or {}
    target = rp.get("targetUserName") or rp.get("targetDisplayName") or _name_for_scim(ctx, rp.get("targetUserId"))
    group = rp.get("targetGroupName")
    if a in ("setAdmin", "removeAdmin"):
        return _row(ev, ctx, change_kind="ADMIN_ADD" if a == "setAdmin" else "ADMIN_REMOVE", target=target,
                    securable_type="WORKSPACE", securable=resolved_workspace_id(ev),
                    added=["WORKSPACE_ADMIN"] if a == "setAdmin" else [],
                    removed=["WORKSPACE_ADMIN"] if a == "removeAdmin" else [], sensitive=a == "setAdmin")
    if a in ("setAccountAdmin", "removeAccountAdmin"):
        add = a == "setAccountAdmin"
        return _row(ev, ctx, change_kind="ADMIN_ADD" if add else "ADMIN_REMOVE", target=target,
                    securable_type="ACCOUNT", securable="account", added=["ACCOUNT_ADMIN"] if add else [],
                    removed=[] if add else ["ACCOUNT_ADMIN"], sensitive=add)
    if a in ("addPrincipalToGroup", "addPrincipalsToGroup", "removePrincipalFromGroup", "removePrincipalsFromGroup"):
        add = a.startswith("add")
        is_admins = (group or "").strip().lower() == "admins"
        kind = ("ADMIN_ADD" if add else "ADMIN_REMOVE") if is_admins else ("GROUP_ADD" if add else "GROUP_REMOVE")
        member = ["MEMBER"] if not is_admins else ["WORKSPACE_ADMIN"]
        return _row(ev, ctx, change_kind=kind, target=target, securable_type="GROUP", securable=group,
                    added=member if add else [], removed=[] if add else member, sensitive=add and is_admins,
                    sandbox_extra=[rp.get("targetGroupId")])
    if a == "createGroup":
        return _row(ev, ctx, change_kind="IDENTITY_CREATE", target=group, securable_type="GROUP", securable=group,
                    sandbox_extra=[rp.get("targetGroupId")])
    if a == "removeGroup":
        return _row(ev, ctx, change_kind="IDENTITY_DEACTIVATE", target=group, securable_type="GROUP",
                    securable=group, sandbox_extra=[rp.get("targetGroupId")])
    if a in ("add", "activateUser"):
        return _row(ev, ctx, change_kind="IDENTITY_CREATE", target=rp.get("targetUserName") or target,
                    securable_type=principal_kind(rp.get("targetUserName")), securable=rp.get("targetUserName"),
                    sandbox_extra=[rp.get("targetDisplayName")])
    if a in ("deactivateUser", "delete"):
        return _row(ev, ctx, change_kind="IDENTITY_DEACTIVATE", target=rp.get("targetUserName") or target,
                    securable_type=principal_kind(rp.get("targetUserName")), securable=rp.get("targetUserName"),
                    sandbox_extra=[rp.get("targetDisplayName")])
    if a == "generateDbToken":
        owner = _name_for_scim(ctx, rp.get("tokenCreatedBy") or rp.get("userId")) or ev.get("actor")
        return _row(ev, ctx, change_kind="TOKEN_CREATE", target=owner, securable_type="TOKEN",
                    securable=(rp.get("tokenHash") or "")[:16] or None)
    return None


def _acl_entries(acl: Any) -> list[tuple[str, str]]:
    """access_control_list JSON → [(principal, LEVEL)]."""
    out = []
    for e in loads(acl) or []:
        if not isinstance(e, dict):
            continue
        p = e.get("user_name") or e.get("group_name") or e.get("service_principal_name")
        lvl = e.get("permission_level") or ""
        if p:
            out.append((p, policy.normalize_privilege(lvl)))
    return out


def _acl(ev: dict, ctx: ParseContext) -> Optional[dict]:
    svc, a = ev.get("service_name") or "", ev.get("action_name") or ""
    rp = ev.get("request_params") or {}
    actor = (ev.get("actor") or "").lower()
    # 1) object-ACL style with the effective permission set ("View,Run,Manage,Owner") for one target principal
    if "aclPermissionSet" in rp or "aclChangeResourceName" in rp:
        res_name = rp.get("aclChangeResourceName") or ""
        prefix = res_name.split("/", 1)[0] if "/" in res_name else ""
        stype = ACL_RESOURCE_TYPES.get(prefix) or SERVICE_ACL_TYPES.get(svc) or (prefix.upper() or None)
        perms = _norm_list([p for p in (rp.get("aclPermissionSet") or "").split(",") if p.strip()])
        target = _name_for_scim(ctx, rp.get("targetUserId"))
        sensitive = any(policy.is_sensitive_acl_level(p) for p in perms) and (target or "").lower() != actor
        return _row(ev, ctx, change_kind="ACL_CHANGE", target=target, securable_type=stype,
                    securable=rp.get("resourceId") or res_name or None, added=perms, sensitive=sensitive,
                    sandbox_extra=[rp.get("targetUserId")])
    # 2) Permissions-API style body with a full access_control_list
    if "access_control_list" in rp:
        entries = _acl_entries(rp.get("access_control_list"))
        stype = (ACL_RESOURCE_TYPES.get(rp.get("request_object_type") or "") or SERVICE_ACL_TYPES.get(svc)
                 or ("SERVING_ENDPOINT" if policy.is_serving_service(svc) else None))
        principals = sorted({p for p, _ in entries})
        levels = sorted({lvl for _, lvl in entries if lvl})
        sensitive = any(policy.is_sensitive_acl_level(lvl) and p.lower() != actor and p.lower() != "admins"
                        for p, lvl in entries)
        return _row(ev, ctx, change_kind="ACL_CHANGE", target=",".join(principals) or None, securable_type=stype,
                    securable=rp.get("request_object_id") or rp.get("name") or rp.get("id"), added=levels,
                    sensitive=sensitive, sandbox_extra=principals)
    # 3) secret scope ACLs
    if svc == "secrets":
        perm = policy.normalize_privilege(rp.get("permission") or "") if rp.get("permission") else None
        principal = rp.get("principal")
        put = a == "putAcl"
        return _row(ev, ctx, change_kind="ACL_CHANGE", target=principal, securable_type="SECRET_SCOPE",
                    securable=rp.get("scope"), added=[perm] if put and perm else [],
                    removed=[perm] if (not put and perm) else [],
                    sensitive=put and perm == "MANAGE" and (principal or "").lower() != actor)
    # 4) workspace permission assignment (account principal → workspace USER / ADMIN)
    if svc == "workspace" and a in ("updatePermissionAssignment", "deletePermissionAssignment"):
        perms = loads(rp.get("permissions")) or [p for p in (rp.get("permissions") or "").split(",") if p]
        perms = _norm_list(perms if isinstance(perms, list) else [perms])
        target = rp.get("principal_name") or _name_for_scim(ctx, rp.get("principal_id")) or rp.get("principal_id")
        if a == "deletePermissionAssignment":
            return _row(ev, ctx, change_kind="ACL_CHANGE", target=target, securable_type="WORKSPACE",
                        securable=resolved_workspace_id(ev), removed=perms or ["WORKSPACE_ACCESS"])
        kind = "ADMIN_ADD" if "ADMIN" in perms else "ACL_CHANGE"
        return _row(ev, ctx, change_kind=kind, target=target, securable_type="WORKSPACE",
                    securable=resolved_workspace_id(ev), added=perms, sensitive=kind == "ADMIN_ADD")
    # 5) Lakebase roles / database grants
    if svc == "postgres" and a in ("createRole", "deleteRole"):
        role = loads(rp.get("role")) or {}
        spec = role.get("spec") or {}
        target = spec.get("postgres_role") or rp.get("role_id")
        members = _norm_list(spec.get("membership_roles") or [])
        if a == "deleteRole":
            return _row(ev, ctx, change_kind="REVOKE", target=target or rp.get("name"),
                        securable_type="LAKEBASE_BRANCH", securable=rp.get("parent") or rp.get("name"),
                        removed=["LOGIN"])
        return _row(ev, ctx, change_kind="GRANT", target=target, securable_type="LAKEBASE_BRANCH",
                    securable=rp.get("parent"), added=["LOGIN"] + members,
                    sensitive="DATABRICKS_SUPERUSER" in members)
    if svc == "postgres" and a == "updateDatabaseGrantsForRole":
        added = [p for p, k in (("CONNECT", "can_connect"), ("CREATE", "can_create")) if str(rp.get(k)).lower() == "true"]
        removed = [p for p, k in (("CONNECT", "can_connect"), ("CREATE", "can_create")) if str(rp.get(k)).lower() == "false"]
        return _row(ev, ctx, change_kind="GRANT" if added else "REVOKE", target=rp.get("role_id"),
                    securable_type="LAKEBASE_DATABASE", securable=rp.get("database"), added=added, removed=removed)
    return None


def is_privilege_action(service: str, action: str) -> bool:
    if service == "unityCatalog":
        return action in policy.UC_PERMISSION_ACTIONS or action in policy.UC_OWNER_ACTIONS
    if service == "accounts":
        return action in policy.ACCOUNTS_ACTIONS
    if (service, action) in policy.ACL_ACTIONS:
        return True
    return policy.is_serving_service(service) and "acl" in action.lower()


def parse_privilege_event(ev: dict, ctx: ParseContext) -> Optional[dict]:
    """privilege_events row (without collected_at) or None when the event is not privilege-relevant."""
    svc, a = ev.get("service_name") or "", ev.get("action_name") or ""
    if not is_privilege_action(svc, a):
        return None
    if svc == "unityCatalog":
        return _uc_permissions(ev, ctx) if a in policy.UC_PERMISSION_ACTIONS else _uc_owner(ev, ctx)
    if svc == "accounts":
        return _accounts(ev, ctx)
    return _acl(ev, ctx)


# ───────────────────────────────────────────────────────────── provisioning events ──
def _int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip()) if v not in (None, "") else None
    except ValueError:
        return None


def is_gpu_node(node_type: Optional[str], ctx: Optional[ParseContext] = None) -> bool:
    if not node_type:
        return False
    if ctx is not None and node_type in ctx.gpu_node_types:
        return True
    return bool(policy.GPU_NODE_RE.search(node_type))


def _result_field(ev: dict, key: str) -> Optional[str]:
    res = loads(ev.get("result"))
    if isinstance(res, dict) and res.get(key):
        return str(res[key])
    return None


def _cluster(ev: dict, ctx: ParseContext) -> dict:
    a = ev["action_name"]
    rp = ev.get("request_params") or {}
    cid = rp.get("cluster_id") or _result_field(ev, "cluster_id")
    known = ctx.clusters.get(cid or "", {})
    autoscale = loads(rp.get("autoscale")) if rp.get("autoscale") else None
    worker = rp.get("node_type_id") or known.get("worker_node_type")
    driver = rp.get("driver_node_type_id") or known.get("driver_node_type") or worker
    if a in ("create", "edit") and (rp.get("node_type_id") or rp.get("num_workers") or autoscale):
        min_w = _int((autoscale or {}).get("min_workers")) if autoscale else _int(rp.get("num_workers"))
        max_w = _int((autoscale or {}).get("max_workers")) if autoscale else min_w
    else:
        min_w = known.get("min_autoscale_workers") if known.get("max_autoscale_workers") else known.get("worker_count")
        max_w = known.get("max_autoscale_workers") or known.get("worker_count")
    name = rp.get("cluster_name") or known.get("cluster_name")
    source = (rp.get("cluster_source") or known.get("cluster_source") or "").upper()
    kind = rp.get("kind") or ""
    nephos = rp.get("nephos_virtual_worker_size")
    if worker:
        workers = (f"{min_w}" if min_w == max_w else f"{min_w}-{max_w}") if min_w is not None else "?"
        size = f"{worker} × {workers} workers" + (f" (driver {driver})" if driver and driver != worker else "")
    elif nephos:
        size = f"serverless pipeline compute ({nephos})"
    elif kind:
        size = kind
    elif rp.get("instance_pool_id"):
        size = f"instance pool {rp.get('instance_pool_id')}"
    else:
        size = None
    gpu = is_gpu_node(worker, ctx) or is_gpu_node(driver, ctx)
    est = None
    if worker and max_w is not None:
        rate_kind = "JOBS" if source == "JOB" or (name or "").startswith("job-") else (
            "DLT" if source == "PIPELINE" or (name or "").startswith("dlt-") else "ALL_PURPOSE")
        w_rate = ctx.node_rates.get((worker, rate_kind)) or ctx.node_rates.get((worker, "ANY"))
        d_rate = ctx.node_rates.get((driver, rate_kind)) or ctx.node_rates.get((driver, "ANY")) or w_rate
        if w_rate is not None and d_rate is not None:
            est = round(max_w * w_rate + d_rate, 4)
    return {"resource_type": "CLUSTER", "resource_id": cid, "resource_name": name, "size_label": size,
            "is_gpu": gpu, "est_hourly_cost": est, "_max_workers": max_w}


def _warehouse(ev: dict, ctx: ParseContext) -> dict:
    rp = ev.get("request_params") or {}
    wid = rp.get("id") or _result_field(ev, "id")
    known = ctx.warehouses.get(wid or "", {})
    size = rp.get("cluster_size") or known.get("warehouse_size")
    name = rp.get("name") or known.get("warehouse_name")
    serverless = str(rp.get("enable_serverless_compute", "")).lower() == "true" or \
        (known.get("warehouse_type") or "").upper() == "SERVERLESS"
    wtype = "SERVERLESS" if serverless else ((rp.get("warehouse_type") or known.get("warehouse_type") or "CLASSIC").upper())
    min_c = _int(rp.get("min_num_clusters")) or known.get("min_clusters") or 1
    max_c = _int(rp.get("max_num_clusters")) or known.get("max_clusters") or min_c
    dbu = policy.WAREHOUSE_SIZE_DBU.get(size or "")
    price = ctx.sql_prices.get(wtype)
    est = round(dbu * min_c * price, 4) if dbu and price else None
    label = f"{size} {wtype.lower()}" + (f" × {min_c}-{max_c} clusters" if max_c and max_c != min_c else "") if size else None
    return {"resource_type": "SQL_WAREHOUSE", "resource_id": wid, "resource_name": name, "size_label": label,
            "is_gpu": False, "est_hourly_cost": est, "_size": size}


def _serving(ev: dict) -> dict:
    rp = ev.get("request_params") or {}
    cfg = loads(rp.get("config")) or {}
    entities = (cfg.get("served_entities") or cfg.get("served_models") or []) if isinstance(cfg, dict) else []
    sizes = sorted({f"{e.get('workload_type') or 'CPU'}/{e.get('workload_size') or '?'}" for e in entities
                    if isinstance(e, dict)})
    gpu = any("GPU" in s.upper() for s in sizes)
    return {"resource_type": "SERVING_ENDPOINT", "resource_id": rp.get("name"), "resource_name": rp.get("name"),
            "size_label": ", ".join(sizes) or None, "is_gpu": gpu, "est_hourly_cost": None}


def is_managed_serverless_cluster(rp: dict) -> bool:
    """Databricks-managed serverless VMs (kind SERVERLESS_*) and serverless pipeline (nephos) clusters."""
    return str(rp.get("kind") or "").upper().startswith("SERVERLESS") or bool(rp.get("nephos_virtual_worker_size"))


def is_provisioning_action(service: str, action: str) -> bool:
    if (service, action) in policy.PROVISIONING_ACTIONS:
        return True
    return policy.is_serving_service(service) and bool(policy.SERVING_CREATE_RE.match(action)) \
        and "acl" not in action.lower() and "token" not in action.lower()


def parse_provisioning_event(ev: dict, ctx: ParseContext) -> Optional[dict]:
    """provisioning_events row (is_unusual for 'new actor' is applied later by the caller) or None."""
    svc, a = ev.get("service_name") or "", ev.get("action_name") or ""
    if not is_provisioning_action(svc, a):
        return None
    rp = ev.get("request_params") or {}
    if svc == "clusters" and is_managed_serverless_cluster(rp):
        return None
    if svc == "clusters":
        info = _cluster(ev, ctx)
    elif svc == "databrickssql":
        info = _warehouse(ev, ctx)
    elif svc == "apps":
        app = loads(rp.get("app")) or {}
        name = app.get("name") or rp.get("name")
        info = {"resource_type": "APP", "resource_id": name, "resource_name": name,
                "size_label": app.get("compute_size") or None, "is_gpu": False, "est_hourly_cost": None}
    elif svc == "postgres":
        proj = loads(rp.get("project")) or {}
        settings = ((proj.get("spec") or {}).get("default_endpoint_settings") or {})
        lo, hi = settings.get("autoscaling_limit_min_cu"), settings.get("autoscaling_limit_max_cu")
        info = {"resource_type": "LAKEBASE_PROJECT", "resource_id": rp.get("project_id"),
                "resource_name": rp.get("project_id"),
                "size_label": f"{lo}-{hi} CU" if lo is not None or hi is not None else None, "is_gpu": False,
                "est_hourly_cost": None}
    else:
        info = _serving(ev)
    max_w = info.pop("_max_workers", None)
    size = info.pop("_size", None)
    unusual = bool(info.get("is_gpu")) or (max_w is not None and max_w > policy.UNUSUAL_MAX_WORKERS) or \
        (size in policy.LARGE_WAREHOUSE_SIZES)
    row = {
        "event_id": ev.get("event_id"),
        "event_time": ev.get("event_time"),
        "workspace_id": resolved_workspace_id(ev),
        "actor": ev.get("actor"),
        "action_name": a,
        **info,
        "is_unusual": unusual,
        "is_sandbox": _is_sandbox(ctx, info.get("resource_id"), info.get("resource_name")),
    }
    return row


def mark_new_actors(rows: list[dict], known_actors: set) -> int:
    """Set is_unusual for an actor's first provisioning event when the actor never provisioned before.

    `known_actors` (lower-case) is updated in place. Returns how many rows were flagged by this rule."""
    flagged = 0
    for r in sorted(rows, key=lambda x: (x.get("event_time") is None, x.get("event_time"))):
        actor = (r.get("actor") or "").lower()
        if not actor or actor_type(actor) == "SYSTEM":
            continue
        if actor not in known_actors:
            known_actors.add(actor)
            if not r.get("is_unusual"):
                r["is_unusual"] = True
                flagged += 1
    return flagged
