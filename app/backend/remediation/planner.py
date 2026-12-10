"""THE canonical plan function: ``plan(action_type, params, *, actor, ctx)`` (contracts/actions.md).

One function backs the preview the UI shows, the request's stored plan, the execute-time re-plan (drift check) and
the executor notebook's re-plan — there is no second code path. Pure: live state is read through ``ctx.api_get``
(read-only GETs; ``None`` in tests / when unavailable), blast radius through ``ctx.facts`` (serving tables; optional).

Output::

    {action_type, params, target_key, target, executor, mode, scope_reason, denied,
     calls: [{method, path, body}], rollback: [{method, path, body}], rollback_action: {action_type, params} | null,
     cli: [str], blast_radius: {principals, objects, summary, …}, risk, risk_reason, notes: [str], plan_hash}

``plan_hash`` = sha256 over the execution-relevant part only (action, normalised params, target key, executor, mode,
calls, rollback) — never over blast radius, notes or risk text, which may legitimately change between preview and
execution. A different hash at execute time = drift → the request is marked stale (409).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

from backend.core.jsonutil import canonical_json
from backend.remediation import catalogue as cat
from backend.remediation.scope import ScopeContext, Target, Verdict, scope_check

SCIM = "/api/2.0/preview/scim/v2"
PATCH_OP = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
CLUSTER_EDITABLE = ("cluster_name", "spark_version", "node_type_id", "driver_node_type_id", "num_workers", "autoscale",
                    "autotermination_minutes", "spark_conf", "spark_env_vars", "custom_tags", "aws_attributes",
                    "azure_attributes", "gcp_attributes", "init_scripts", "cluster_log_conf", "enable_elastic_disk",
                    "instance_pool_id", "driver_instance_pool_id", "policy_id", "data_security_mode", "single_user_name",
                    "runtime_engine", "ssh_public_keys", "docker_image", "enable_local_disk_encryption", "kind",
                    "use_ml_runtime", "is_single_node", "workload_type")
WAREHOUSE_EDITABLE = ("name", "cluster_size", "min_num_clusters", "max_num_clusters", "auto_stop_mins", "enable_photon",
                      "enable_serverless_compute", "warehouse_type", "spot_instance_policy", "channel", "tags")
SERVED_ENTITY_EDITABLE = ("name", "entity_name", "entity_version", "workload_size", "workload_type",
                          "scale_to_zero_enabled", "environment_vars", "instance_profile_arn", "min_provisioned_throughput",
                          "max_provisioned_throughput", "external_model")


class PlanError(ValueError):
    """The change cannot be planned (target missing / state unreadable for a live change). ``status``: 400 or 503."""

    def __init__(self, message: str, status: int = 400, code: str = "plan_failed") -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class Facts(Protocol):          # blast-radius facts from the serving tables (app side: backend.remediation.facts)
    def uc_access(self, securable: str, principal: str) -> dict | None: ...
    def group_size(self, group: str) -> int | None: ...
    def objects_under(self, securable_type: str, name: str) -> int | None: ...


@dataclass
class PlanContext:
    scope: ScopeContext
    api_get: Callable[..., Any] | None = None        # api_get(path, query=None) -> dict (read-only)
    facts: Facts | None = None
    rollback_of: dict | None = None                  # the original request when planning a rollback
    broad_grantees: frozenset[str] = frozenset({"account users", "users"})
    group_member_threshold: int = 500


@dataclass
class _Built:
    target: Target
    target_key: str
    calls: list[dict]
    rollback: list[dict] = field(default_factory=list)
    rollback_action: dict | None = None
    notes: list[str] = field(default_factory=list)
    blast: dict = field(default_factory=dict)
    risk: str | None = None
    risk_reason: str | None = None


def _call(method: str, path: str, body: Any = None, query: dict | None = None) -> dict:
    c: dict = {"method": method, "path": path, "body": body}
    if query:
        c["query"] = query
    return c


class _State:
    """Read-only live-state lookups. For a LIVE plan an unreadable state is fatal; for a dry-run it becomes a note."""

    def __init__(self, ctx: PlanContext, verdict: Verdict, notes: list[str]) -> None:
        self.ctx, self.verdict, self.notes = ctx, verdict, notes

    def get(self, path: str, query: dict | None = None, *, what: str) -> Any:
        if self.ctx.api_get is None:
            if self.verdict.mode == "live":
                raise PlanError(f"cannot read {what} (no workspace client) — a live change needs the current state",
                                status=503, code="state_unavailable")
            self.notes.append(f"{what} not read (offline) — the recorded call uses the requested values only")
            return None
        try:
            return self.ctx.api_get(path, query) if query else self.ctx.api_get(path)
        except PlanError:
            raise
        except Exception as exc:  # noqa: BLE001
            msg = f"{type(exc).__name__}: {' '.join(str(exc).split())[:200]}"
            lowered = msg.lower()
            if "does not exist" in lowered or "not found" in lowered or "404" in lowered:
                raise PlanError(f"{what}: target not found ({msg})", status=400, code="target_not_found") from exc
            if self.verdict.mode == "live":
                raise PlanError(f"cannot read {what}: {msg}", status=503, code="state_unavailable") from exc
            self.notes.append(f"{what} could not be read ({msg}) — the dry-run records the requested change only")
            return None


# ---------------------------------------------------------------------------------------------- targets

def _uc_target(p: dict) -> Target:
    return Target("uc", securable_type=p["securable_type"], securable=p["securable_full_name"],
                  principals=(p["principal"],), label=f"{p['securable_type']} {p['securable_full_name']}")


def _ws_target(p: dict) -> Target:
    return Target("ws", object_type=p["object_type"], object_id=str(p["object_id"]), principals=(p["principal"],),
                  label=f"{p['object_type']}/{p['object_id']}")


def _identity_name(principal_key: str) -> str:
    kind, rest = cat.principal_key_parts(principal_key)
    return rest


def target_of(action_type: str, p: dict) -> Target:
    kind = cat.spec(action_type).target_kind
    if kind == "uc":
        return _uc_target(p)
    if kind == "uc_owner":
        return Target("uc", securable_type=p["securable_type"], securable=p["securable_full_name"],
                      principals=(p["new_owner"],), label=f"{p['securable_type']} {p['securable_full_name']}")
    if kind == "ws_acl":
        return _ws_target(p)
    if kind == "identity":
        return Target("identity", principals=(_identity_name(p["principal_key"]),), label=p["principal_key"])
    if kind == "group":
        return Target("group", group=p["group"], principals=(_identity_name(p["principal_key"]),),
                      label=f"group {p['group']}")
    if kind == "cluster":
        return Target("cluster", object_type="clusters", object_id=p["cluster_id"], label=f"cluster {p['cluster_id']}")
    if kind == "warehouse":
        return Target("warehouse", object_type="sql/warehouses", object_id=p["warehouse_id"],
                      label=f"warehouse {p['warehouse_id']}")
    if kind == "job":
        return Target("job", object_type="jobs", object_id=p["job_id"], label=f"job {p['job_id']}")
    if kind == "serving":
        return Target("serving", object_type="serving-endpoints", object_id=p["endpoint_name"],
                      label=f"serving endpoint {p['endpoint_name']}")
    return Target("none", label=f"review of {p.get('subject')}")


def target_key(action_type: str, p: dict) -> str:
    """The key of the one-active-request partial UNIQUE index (with action_type)."""
    kind = cat.spec(action_type).target_kind
    if kind in ("uc", "uc_owner"):
        who = p.get("principal") or ""
        return f"uc:{p['securable_type'].lower()}:{p['securable_full_name']}" + (f":{who.lower()}" if who else "")
    if kind == "ws_acl":
        return f"ws:{p['object_type']}:{p['object_id']}:{p['principal'].lower()}"
    if kind == "identity":
        return f"identity:{p['principal_key'].lower()}" + (f":{p['entitlement']}" if p.get("entitlement") else "")
    if kind == "group":
        return f"group:{p['group'].lower()}:{p['principal_key'].lower()}"
    if kind == "cluster":
        return f"cluster:{p['cluster_id']}"
    if kind == "warehouse":
        return f"warehouse:{p['warehouse_id']}"
    if kind == "job":
        return f"job:{p['job_id']}"
    if kind == "serving":
        return f"serving:{p['endpoint_name']}"
    return f"review:{p.get('subject_type') or 'subject'}:{p.get('subject')}"


# ---------------------------------------------------------------------------------------------- helpers

def _acl_principal_field(principal: str) -> str:
    t = cat.principal_type_of(principal)
    return {"SERVICE_PRINCIPAL": "service_principal_name", "USER": "user_name"}.get(t, "group_name")


def _acl_entries(acl: Any) -> list[dict]:
    """Direct (non-inherited) entries of a Permissions API response → [{field, principal, level}]."""
    out = []
    for e in (acl or {}).get("access_control_list") or []:
        fld = next((f for f in ("user_name", "group_name", "service_principal_name") if e.get(f)), None)
        if not fld:
            continue
        for perm in e.get("all_permissions") or []:
            if not perm.get("inherited"):
                out.append({"field": fld, "principal": e[fld], "level": perm.get("permission_level")})
    return out


def _acl_inherited(acl: Any, principal: str, level: str) -> list[str]:
    for e in (acl or {}).get("access_control_list") or []:
        name = e.get("user_name") or e.get("group_name") or e.get("service_principal_name")
        if (name or "").lower() != principal.lower():
            continue
        return [", ".join(perm.get("inherited_from_object") or []) or "a parent object"
                for perm in e.get("all_permissions") or []
                if perm.get("inherited") and perm.get("permission_level") == level]
    return []


def _scim_ref(ctx: PlanContext, state: _State, principal_key: str) -> tuple[str, str, str]:
    """→ (scim collection, scim id, display) for SP:<application id> / USER:<email>."""
    kind, name = cat.principal_key_parts(principal_key)
    if kind == "SERVICE_PRINCIPAL":
        led = ctx.scope.ledger.sp(name)
        if led and led.get("scim_id"):
            return "ServicePrincipals", str(led["scim_id"]), str(led.get("name") or name)
        res = state.get(f"{SCIM}/ServicePrincipals", {"filter": f'applicationId eq "{name}"',
                                                     "attributes": "id,applicationId,displayName"},
                        what=f"SCIM id of service principal {name}")
        items = (res or {}).get("Resources") or []
        if res is not None and not items:
            raise PlanError(f"service principal {name} was not found in this workspace", code="target_not_found")
        if items:
            return "ServicePrincipals", str(items[0]["id"]), str(items[0].get("displayName") or name)
        return "ServicePrincipals", "{scim_id}", name
    if kind == "USER":
        res = state.get(f"{SCIM}/Users", {"filter": f'userName eq "{name}"', "attributes": "id,userName"},
                        what=f"SCIM id of user {name}")
        items = (res or {}).get("Resources") or []
        if res is not None and not items:
            raise PlanError(f"user {name} was not found in this workspace", code="target_not_found")
        if items:
            return "Users", str(items[0]["id"]), name
        return "Users", "{scim_id}", name
    raise PlanError(f"principal_key must be SP:<application id> or USER:<email> (got {principal_key!r})")


def _group_ref(ctx: PlanContext, state: _State, group: str) -> tuple[str, str]:
    led = ctx.scope.ledger.group(group)
    if led:
        return str(led["scim_id"]), str(led["name"])
    res = state.get(f"{SCIM}/Groups", {"filter": f'displayName eq "{group}"', "attributes": "id,displayName"},
                    what=f"SCIM id of group {group}")
    items = (res or {}).get("Resources") or []
    if res is not None and not items:
        raise PlanError(f"workspace group {group!r} was not found", code="target_not_found")
    if items:
        return str(items[0]["id"]), str(items[0].get("displayName") or group)
    return "{group_scim_id}", group


def _patch(*ops: dict) -> dict:
    return {"schemas": [PATCH_OP], "Operations": list(ops)}


def _is_group(ctx: PlanContext, principal: str) -> bool:
    return cat.principal_type_of(principal) == "GROUP"


def _blast_uc(ctx: PlanContext, p: dict, removing: bool) -> dict:
    principal, securable, stype = p["principal"], p["securable_full_name"], p["securable_type"]
    privs = ", ".join(p["privileges"])
    out: dict = {"principals": None, "objects": None, "basis": "not available", "summary": ""}
    is_group = _is_group(ctx, principal)
    broad = principal.lower() in ctx.broad_grantees
    size = None
    if ctx.facts is not None and is_group and not broad:
        size = ctx.facts.group_size(principal)
    out["principals"] = (None if broad else (size if is_group else 1))
    objects = 1 if stype in ("TABLE", "VOLUME", "FUNCTION") else (
        ctx.facts.objects_under(stype, securable) if ctx.facts is not None else None)
    out["objects"] = objects
    display = ctx.scope.ledger.name_of(principal)
    who = (f"every account principal ({principal})" if broad else
           (f"group {principal} ({size if size is not None else 'unknown number of'} members)" if is_group else
            (f"{display} ({principal})" if display else principal)))
    verb = "loses" if removing else "gains"
    scope = "" if objects == 1 else (f" and the {objects} objects under it" if objects else " and every object under it")
    out["summary"] = f"{who} {verb} {privs} on {stype.lower()} {securable}{scope}"
    if ctx.facts is not None:
        access = ctx.facts.uc_access(securable, principal)
        if access is not None:
            out["basis"] = access.get("basis") or "serving tables (uc_grants)"
            others = access.get("residual") or []
            out["current_direct"] = access.get("direct") or []
            out["residual_access"] = others
            if removing and others:
                shown = "; ".join(f"{r['privilege']} via {r['via']}" for r in others[:4])
                out["summary"] += f". Effective access remains: {shown}"
            elif removing:
                out["summary"] += ". No other path to these privileges was found in the latest snapshot"
    return out


# ---------------------------------------------------------------------------------------------- builders

def _b_uc(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    seg = cat.UC_PERMISSION_SEGMENT[p["securable_type"]]
    path = f"/api/2.1/unity-catalog/permissions/{seg}/{p['securable_full_name']}"
    removing = action_type == "uc_revoke"
    op, inv = ("remove", "add") if removing else ("add", "remove")
    calls = [_call("PATCH", path, {"changes": [{"principal": p["principal"], op: list(p["privileges"])}]})]
    rollback = [_call("PATCH", path, {"changes": [{"principal": p["principal"], inv: list(p["privileges"])}]})]
    b = _Built(target_of(action_type, p), target_key(action_type, p), calls, rollback,
               {"action_type": "uc_grant" if removing else "uc_revoke", "params": dict(p)})
    if removing and st.verdict.mode == "live":
        cur = st.get(path, what=f"current grants on {p['securable_full_name']}")
        held = set()
        for a in (cur or {}).get("privilege_assignments") or []:
            if str(a.get("principal") or "").lower() == p["principal"].lower():
                held |= set(a.get("privileges") or [])
        missing = [x for x in p["privileges"] if x not in held]
        if cur is not None and missing:
            b.notes.append(f"{p['principal']} does not currently hold {', '.join(missing)} directly on "
                           f"{p['securable_full_name']} — removing it is a no-op (it may be inherited from a parent)")
    if with_blast:
        b.blast = _blast_uc(ctx, p, removing)
    grant_mgmt = set(p["privileges"]) & cat.GRANT_MANAGEMENT_PRIVILEGES
    principal = p["principal"]
    broad = principal.lower() in ctx.broad_grantees
    if not removing:
        if grant_mgmt:
            b.risk, b.risk_reason = "critical", f"grants {', '.join(sorted(grant_mgmt))} (grant-management privilege)"
        elif broad:
            b.risk, b.risk_reason = "critical", f"grants to a broad grantee ({principal})"
    else:
        if broad and p["securable_type"] in ("CATALOG", "METASTORE"):
            b.risk, b.risk_reason = "critical", f"revokes from {principal} at {p['securable_type'].lower()} level — affects every account principal"
        elif broad or _is_group(ctx, principal):
            size = b.blast.get("principals") if b.blast else None
            b.risk, b.risk_reason = "high", (f"revokes from group {principal}" + (f" ({size} members)" if size else ""))
        elif p["securable_type"] in ("TABLE", "VOLUME", "FUNCTION"):
            b.risk, b.risk_reason = "medium", "removes access of ONE identity on ONE object (limited disruption, rollback available)"
    return b


def _b_owner(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    coll = cat.UC_OBJECT_COLLECTION[p["securable_type"]]
    path = f"/api/2.1/unity-catalog/{coll}/{p['securable_full_name']}"
    cur = st.get(path, what=f"current owner of {p['securable_full_name']}")
    old = (cur or {}).get("owner")
    if cur is not None and old and old.lower() == p["new_owner"].lower():
        raise PlanError(f"{p['new_owner']} already owns {p['securable_full_name']}", code="no_change")
    b = _Built(target_of(action_type, p), target_key(action_type, {**p, "principal": ""}),
               [_call("PATCH", path, {"owner": p["new_owner"]})])
    if old:
        b.rollback = [_call("PATCH", path, {"owner": old})]
        b.rollback_action = {"action_type": "uc_transfer_owner",
                             "params": {"securable_type": p["securable_type"], "securable_full_name": p["securable_full_name"],
                                        "new_owner": old}}
        if st.verdict.mode == "live" and old.lower() not in ctx.scope.ledger.principal_names():
            b.notes.append(f"the current owner {old} loses ownership — the rollback (transfer back) needs a privilege "
                           "the new owner may not grant back automatically")
    else:
        b.notes.append("current owner unknown — rollback must name the previous owner explicitly")
    if with_blast:
        b.blast = {"principals": 2, "objects": 1, "basis": "Unity Catalog API",
                   "summary": f"ownership of {p['securable_full_name']} moves from {old or 'the current owner'} to {p['new_owner']}"}
    b.risk, b.risk_reason = "critical", "ownership transfer (the owner holds every privilege and can grant them)"
    return b


def _b_ws_acl(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    path = f"/api/2.0/permissions/{p['object_type']}/{p['object_id']}"
    fld = _acl_principal_field(p["principal"])
    entry = {fld: p["principal"], "permission_level": p["permission_level"]}
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    cur = st.get(path, what=f"current permissions of {p['object_type']}/{p['object_id']}")
    direct = _acl_entries(cur) if cur is not None else None
    if action_type == "ws_acl_add":
        b.calls = [_call("PATCH", path, {"access_control_list": [entry]})]
        if direct is not None:
            restore = [{e["field"]: e["principal"], "permission_level": e["level"]} for e in direct]
            b.rollback = [_call("PUT", path, {"access_control_list": restore})]
        else:
            b.rollback = [_call("PUT", path, {"access_control_list": "<the direct ACL before this change>"})]
        b.rollback_action = {"action_type": "ws_acl_remove", "params": dict(p)}
        if p["permission_level"] in cat.SENSITIVE_WS_LEVELS:
            b.risk, b.risk_reason = "high", f"adds {p['permission_level']} (manage-level permission)"
    else:
        if direct is not None:
            match = [e for e in direct if e["principal"].lower() == p["principal"].lower()
                     and e["level"] == p["permission_level"]]
            if not match:
                inh = _acl_inherited(cur, p["principal"], p["permission_level"])
                if inh:
                    raise PlanError(f"{p['principal']} holds {p['permission_level']} only by inheritance from {inh[0]} — "
                                    "remove it on that parent object", code="inherited_only")
                raise PlanError(f"{p['principal']} does not hold {p['permission_level']} directly on "
                                f"{p['object_type']}/{p['object_id']} — nothing to remove", code="no_change")
            remaining = [{e["field"]: e["principal"], "permission_level": e["level"]} for e in direct
                         if not (e["principal"].lower() == p["principal"].lower() and e["level"] == p["permission_level"])]
            b.calls = [_call("PUT", path, {"access_control_list": remaining})]
        else:
            b.calls = [_call("PUT", path, {"access_control_list": f"<current direct ACL without {p['principal']} "
                                                                  f"{p['permission_level']}>"})]
        b.rollback = [_call("PATCH", path, {"access_control_list": [entry]})]
        b.rollback_action = {"action_type": "ws_acl_add", "params": dict(p)}
        if _is_group(ctx, p["principal"]):
            b.risk, b.risk_reason = "high", f"removes a permission from group {p['principal']}"
        else:
            b.risk, b.risk_reason = "medium", "removes one permission of ONE identity on ONE object (rollback available)"
    if with_blast:
        size = ctx.facts.group_size(p["principal"]) if (ctx.facts is not None and _is_group(ctx, p["principal"])) else None
        verb = "gains" if action_type == "ws_acl_add" else "loses"
        b.blast = {"principals": size if _is_group(ctx, p["principal"]) else 1, "objects": 1,
                   "basis": "Permissions API (current ACL)" if direct is not None else "not available",
                   "summary": f"{p['principal']} {verb} {p['permission_level']} on {p['object_type']}/{p['object_id']}",
                   "current_direct": direct or []}
    return b


def _b_identity(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    coll, sid, display = _scim_ref(ctx, st, p["principal_key"])
    path = f"{SCIM}/{coll}/{sid}"
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    if action_type in ("identity_suspend", "identity_reactivate"):
        active = action_type == "identity_reactivate"
        b.calls = [_call("PATCH", path, _patch({"op": "replace", "path": "active", "value": active}))]
        b.rollback = [_call("PATCH", path, _patch({"op": "replace", "path": "active", "value": not active}))]
        b.rollback_action = {"action_type": "identity_suspend" if active else "identity_reactivate", "params": dict(p)}
        summary = f"{display} is {'reactivated' if active else 'suspended (cannot authenticate; nothing is deleted)'}"
        if action_type == "identity_suspend":
            b.risk, b.risk_reason = "critical", "suspends an identity (every job / token of it stops working)"
    else:
        ent = p["entitlement"]
        add = action_type == "entitlement_add"
        op_add = {"op": "add", "path": "entitlements", "value": [{"value": ent}]}
        op_remove = {"op": "remove", "path": f'entitlements[value eq "{ent}"]'}
        b.calls = [_call("PATCH", path, _patch(op_add if add else op_remove))]
        b.rollback = [_call("PATCH", path, _patch(op_remove if add else op_add))]
        b.rollback_action = {"action_type": "entitlement_remove" if add else "entitlement_add", "params": dict(p)}
        summary = f"{display} {'gains' if add else 'loses'} the {ent} entitlement"
        if not add:
            b.risk, b.risk_reason = "medium", "removes one entitlement of ONE identity (rollback available)"
    if with_blast:
        b.blast = {"principals": 1, "objects": 0, "basis": "SCIM", "summary": summary, "scim_id": sid}
    return b


def _b_group(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    gid, gname = _group_ref(ctx, st, p["group"])
    _coll, sid, display = _scim_ref(ctx, st, p["principal_key"])
    path = f"{SCIM}/Groups/{gid}"
    op_add = {"op": "add", "value": {"members": [{"value": sid}]}}
    op_remove = {"op": "remove", "path": f'members[value eq "{sid}"]'}
    add = action_type == "group_member_add"
    b = _Built(target_of(action_type, p), target_key(action_type, p),
               [_call("PATCH", path, _patch(op_add if add else op_remove))],
               [_call("PATCH", path, _patch(op_remove if add else op_add))],
               {"action_type": "group_member_remove" if add else "group_member_add", "params": dict(p)})
    if not add:
        b.risk, b.risk_reason = "medium", "removes ONE identity from ONE group (rollback available)"
    if with_blast:
        b.blast = {"principals": 1, "objects": None, "basis": "SCIM",
                   "summary": f"{display} {'joins' if add else 'leaves'} group {gname} and "
                              f"{'gains' if add else 'loses'} every grant / ACL / entitlement held through it"}
    return b


def _b_cluster(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    cid = p["cluster_id"]
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    if action_type == "cluster_terminate":
        b.calls = [_call("POST", "/api/2.1/clusters/delete", {"cluster_id": cid})]
        b.rollback = [_call("POST", "/api/2.1/clusters/start", {"cluster_id": cid})]
        b.rollback_action = {"action_type": "cluster_start", "params": {"cluster_id": cid}}
        b.notes.append("terminate (not a permanent delete): the cluster definition stays and can be restarted")
    elif action_type == "cluster_start":
        b.calls = [_call("POST", "/api/2.1/clusters/start", {"cluster_id": cid})]
        b.rollback = [_call("POST", "/api/2.1/clusters/delete", {"cluster_id": cid})]
        b.rollback_action = {"action_type": "cluster_terminate", "params": {"cluster_id": cid}}
    else:
        cur = st.get("/api/2.1/clusters/get", {"cluster_id": cid}, what=f"configuration of cluster {cid}")
        if action_type == "cluster_set_autotermination":
            if cur is not None:
                spec = {k: cur[k] for k in CLUSTER_EDITABLE if k in cur}
                prev = cur.get("autotermination_minutes")
                b.calls = [_call("POST", "/api/2.1/clusters/edit", {**spec, "cluster_id": cid,
                                                                    "autotermination_minutes": p["minutes"]})]
                b.rollback = [_call("POST", "/api/2.1/clusters/edit", {**spec, "cluster_id": cid,
                                                                       "autotermination_minutes": prev})]
                b.rollback_action = {"action_type": "cluster_set_autotermination",
                                     "params": {"cluster_id": cid, "minutes": int(prev or 0)}}
                if str(cur.get("state") or "").upper() in ("RUNNING", "RESIZING", "PENDING"):
                    b.notes.append("the cluster is RUNNING — clusters/edit restarts it (running work is interrupted)")
            else:
                b.calls = [_call("POST", "/api/2.1/clusters/edit", {"cluster_id": cid, "autotermination_minutes": p["minutes"],
                                                                    "<rest of spec>": "the current cluster spec"})]
        else:
            body = {"cluster_id": cid, **({"num_workers": p["num_workers"]} if "num_workers" in p else {"autoscale": p["autoscale"]})}
            b.calls = [_call("POST", "/api/2.1/clusters/resize", body)]
            if cur is not None:
                prev = {"num_workers": cur["num_workers"]} if cur.get("autoscale") is None and "num_workers" in cur else \
                    {"autoscale": {"min_workers": (cur.get("autoscale") or {}).get("min_workers", 0),
                                   "max_workers": (cur.get("autoscale") or {}).get("max_workers", 1)}}
                b.rollback = [_call("POST", "/api/2.1/clusters/resize", {"cluster_id": cid, **prev})]
                b.rollback_action = {"action_type": "cluster_resize", "params": {"cluster_id": cid, **prev}}
    if with_blast:
        b.blast = {"principals": None, "objects": 1, "basis": "Clusters API",
                   "summary": f"cluster {cid}: {cat.spec(action_type).label.lower()}"}
    return b


def _b_warehouse(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    wid = p["warehouse_id"]
    base = f"/api/2.0/sql/warehouses/{wid}"
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    if action_type in ("warehouse_stop", "warehouse_start"):
        stop = action_type == "warehouse_stop"
        b.calls = [_call("POST", f"{base}/{'stop' if stop else 'start'}", {})]
        b.rollback = [_call("POST", f"{base}/{'start' if stop else 'stop'}", {})]
        b.rollback_action = {"action_type": "warehouse_start" if stop else "warehouse_stop", "params": {"warehouse_id": wid}}
    else:
        cur = st.get(base, what=f"configuration of warehouse {wid}")
        field_name, value = ("cluster_size", p["cluster_size"]) if action_type == "warehouse_resize" else \
            ("auto_stop_mins", p["auto_stop_mins"])
        if cur is not None:
            spec = {k: cur[k] for k in WAREHOUSE_EDITABLE if k in cur}
            prev = cur.get(field_name)
            if prev == value:
                raise PlanError(f"warehouse {wid} already has {field_name} = {value}", code="no_change")
            b.calls = [_call("POST", f"{base}/edit", {**spec, field_name: value})]
            b.rollback = [_call("POST", f"{base}/edit", {**spec, field_name: prev})]
            b.rollback_action = {"action_type": action_type, "params": {"warehouse_id": wid, field_name: prev}}
            b.notes.append(f"{field_name}: {prev} → {value}")
        else:
            b.calls = [_call("POST", f"{base}/edit", {field_name: value, "<rest of config>": "the current warehouse config"})]
    if with_blast:
        b.blast = {"principals": None, "objects": 1, "basis": "SQL Warehouses API",
                   "summary": f"warehouse {wid}: {cat.spec(action_type).label.lower()} — running queries "
                              f"{'are cancelled' if action_type == 'warehouse_stop' else 'continue'}"}
    return b


def _b_job(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    jid = p["job_id"]
    want = p.get("pause_status") or "PAUSED"
    cur = st.get("/api/2.2/jobs/get", {"job_id": jid}, what=f"settings of job {jid}")
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    if cur is not None:
        settings = cur.get("settings") or {}
        key = next((k for k in ("schedule", "trigger", "continuous") if settings.get(k)), None)
        if key is None:
            raise PlanError(f"job {jid} has no schedule, trigger or continuous setting to pause", code="no_change")
        block = dict(settings[key])
        prev = block.get("pause_status") or "UNPAUSED"
        if prev == want:
            raise PlanError(f"job {jid} is already {want}", code="no_change")
        b.calls = [_call("POST", "/api/2.2/jobs/update", {"job_id": int(jid), "new_settings": {key: {**block, "pause_status": want}}})]
        b.rollback = [_call("POST", "/api/2.2/jobs/update", {"job_id": int(jid), "new_settings": {key: {**block, "pause_status": prev}}})]
        b.rollback_action = {"action_type": "job_pause_schedule", "params": {"job_id": jid, "pause_status": prev}}
    else:
        b.calls = [_call("POST", "/api/2.2/jobs/update", {"job_id": int(jid), "new_settings": {"schedule": {"pause_status": want,
                                                                                                         "<rest>": "the current schedule"}}})]
    if with_blast:
        b.blast = {"principals": None, "objects": 1, "basis": "Jobs API",
                   "summary": f"job {jid}: schedule {want.lower()} (running runs are not cancelled)"}
    return b


def _b_serving(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    name = p["endpoint_name"]
    want = bool(p.get("scale_to_zero_enabled", True))
    cur = st.get(f"/api/2.0/serving-endpoints/{name}", what=f"configuration of serving endpoint {name}")
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    path = f"/api/2.0/serving-endpoints/{name}/config"
    if cur is not None:
        cfg = cur.get("config") or {}
        ents = cfg.get("served_entities") or cfg.get("served_models") or []
        if not ents:
            raise PlanError(f"serving endpoint {name} has no served entities to change", code="no_change")
        new = [{**{k: e[k] for k in SERVED_ENTITY_EDITABLE if k in e}, "scale_to_zero_enabled": want} for e in ents]
        old = [{k: e[k] for k in SERVED_ENTITY_EDITABLE if k in e} for e in ents]
        body = {"served_entities": new, **({"traffic_config": cfg["traffic_config"]} if cfg.get("traffic_config") else {})}
        b.calls = [_call("PUT", path, body)]
        b.rollback = [_call("PUT", path, {**body, "served_entities": old})]
        prevs = {bool(e.get("scale_to_zero_enabled")) for e in ents}
        b.rollback_action = {"action_type": "serving_scale_to_zero",
                             "params": {"endpoint_name": name, "scale_to_zero_enabled": prevs.pop() if len(prevs) == 1 else (not want)}}
    else:
        b.calls = [_call("PUT", path, {"served_entities": [{"scale_to_zero_enabled": want, "<rest>": "each current served entity"}]})]
    if with_blast:
        b.blast = {"principals": None, "objects": 1, "basis": "Serving Endpoints API",
                   "summary": f"serving endpoint {name}: scale-to-zero {'on (cold starts after idle)' if want else 'off'}"}
    return b


def _b_review(action_type: str, p: dict, ctx: PlanContext, st: _State, with_blast: bool) -> _Built:
    b = _Built(target_of(action_type, p), target_key(action_type, p), [])
    b.notes.append("no platform change — opens a review item in the security / FinOps queue")
    if with_blast:
        b.blast = {"principals": 0, "objects": 0, "basis": "n/a", "summary": "no change requested"}
    return b


BUILDERS: dict[str, Callable[..., _Built]] = {
    "uc_revoke": _b_uc, "uc_grant": _b_uc, "uc_transfer_owner": _b_owner,
    "ws_acl_remove": _b_ws_acl, "ws_acl_add": _b_ws_acl,
    "identity_suspend": _b_identity, "identity_reactivate": _b_identity,
    "entitlement_remove": _b_identity, "entitlement_add": _b_identity,
    "group_member_remove": _b_group, "group_member_add": _b_group,
    "cluster_terminate": _b_cluster, "cluster_start": _b_cluster, "cluster_set_autotermination": _b_cluster,
    "cluster_resize": _b_cluster,
    "warehouse_stop": _b_warehouse, "warehouse_start": _b_warehouse, "warehouse_resize": _b_warehouse,
    "warehouse_set_autostop": _b_warehouse,
    "job_pause_schedule": _b_job, "serving_scale_to_zero": _b_serving, "submit_for_review": _b_review,
}
assert set(BUILDERS) == set(cat.ACTIONS), "every catalogue action needs a plan builder"


# ---------------------------------------------------------------------------------------------- CLI + hash

def _sh_quote(text: str) -> str:
    return "'" + text.replace("'", "'\"'\"'") + "'"


def cli_for(call: dict) -> str:
    method = call["method"].lower()
    path = call["path"]
    if call.get("query"):
        from urllib.parse import urlencode

        path = f"{path}?{urlencode(call['query'])}"
    body = call.get("body")
    if body is None or method == "get":
        return f"databricks api {method} {_sh_quote(path) if '?' in path or ' ' in path else path}"
    return f"databricks api {method} {path} --json {_sh_quote(json.dumps(body, sort_keys=True, separators=(',', ':')))}"


def plan_hash(plan: dict) -> str:
    core = {"v": 1, "action_type": plan["action_type"], "params": plan["params"], "target_key": plan["target_key"],
            "executor": plan["executor"], "mode": plan["mode"], "calls": plan["calls"], "rollback": plan["rollback"],
            "rollback_action": plan.get("rollback_action")}
    return hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()


def plan(action_type: str, params: Any, *, actor: str | None = None, ctx: PlanContext,
         with_blast: bool = True) -> dict:
    """The canonical plan. Raises ``cat.ParamError`` (400) or ``PlanError`` (400 / 503)."""
    s = cat.spec(action_type)
    p = cat.validate_params(action_type, params)
    target = target_of(action_type, p)
    verdict = scope_check(target, ctx.scope)
    notes: list[str] = []
    st = _State(ctx, verdict, notes)
    b = BUILDERS[action_type](action_type, p, ctx, st, with_blast)
    risk, reason = (b.risk or s.default_risk), (b.risk_reason or f"default risk of {action_type}")
    orig = ctx.rollback_of
    if orig and actor and str(orig.get("executed_by") or orig.get("requested_by") or "").lower() == actor.lower():
        risk, reason = "low", "rollback of a change this user executed"
    executor = s.executor if verdict.mode == "live" else ("none" if s.executor == "none" else "dry_run")
    out = {
        "action_type": action_type, "domain": s.domain, "params": p, "target_key": b.target_key,
        "target": {"kind": target.kind, "label": target.label, "securable_type": target.securable_type,
                   "securable": target.securable, "object_type": target.object_type, "object_id": target.object_id,
                   "principals": list(target.principals), "group": target.group},
        "executor": executor, "intended_executor": s.executor, "mode": verdict.mode, "scope_reason": verdict.reason,
        "denied": verdict.denied, "calls": b.calls, "rollback": b.rollback, "rollback_action": b.rollback_action,
        "cli": [cli_for(c) for c in b.calls], "rollback_cli": [cli_for(c) for c in b.rollback],
        "blast_radius": b.blast or {"principals": None, "objects": None, "basis": "not computed", "summary": ""},
        "risk": risk, "risk_reason": reason, "notes": [*b.notes, *notes],
    }
    out["plan_hash"] = plan_hash(out)
    return out
