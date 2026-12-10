"""Admin / operations effort from workspace audit logs (estimate input for the app's labour cost).

Method: every admin/ops management action (permissions, cluster / warehouse / job / pipeline / serving / app /
Lakebase management, SCIM identity changes) by a HUMAN user marks its 15-minute bucket as worked; active_hours per
principal per month = distinct buckets × 0.25 h. Service principals (automation) and internal service calls
(user agent `armeria/…`, e.g. job clusters created on behalf of a job owner) and automatic warehouse starts are
excluded. This measures hands-on
console/API time only — ticket / support effort is not in any log (`coverage` row `itsm` = not_available).
The SQL filter and the Python reference implementation below are generated from the same LABOR_ACTIONS table.
"""
from __future__ import annotations

import datetime as dt
from collections import defaultdict
from typing import Iterable, Mapping, Optional

BUCKET_SECONDS = 900
HOURS_PER_BUCKET = 0.25

# service_name → management actions that count as admin/ops effort
LABOR_ACTIONS: dict[str, frozenset] = {
    "clusters": frozenset({"create", "edit", "delete", "permanentDelete", "resize", "start", "restart", "update",
                           "changeClusterAcl", "pin", "unpin"}),
    "clusterPolicies": frozenset({"create", "edit", "delete", "changeClusterPolicyAcl"}),
    "instancePools": frozenset({"create", "edit", "delete", "changeInstancePoolAcl"}),
    # warehouse START is excluded: SDK / BI clients issue startWarehouse automatically when a query arrives
    "databrickssql": frozenset({"createWarehouse", "editWarehouse", "deleteWarehouse", "stopWarehouse",
                                "createEndpoint", "editEndpoint", "deleteEndpoint", "stopEndpoint",
                                "changeEndpointAcls", "changeWarehouseAcls", "transferObjectOwnership"}),
    "jobs": frozenset({"create", "update", "reset", "delete", "changeJobAcl", "resetJobAcl"}),
    "deltaPipelines": frozenset({"create", "edit", "delete", "changePipelineAcls"}),
    "accounts": frozenset({"add", "delete", "updateUser", "createGroup", "removeGroup", "updateGroup",
                           "addPrincipalToGroup", "removePrincipalFromGroup", "addPrincipalsToGroup",
                           "removePrincipalsFromGroup", "setAdmin", "removeAdmin", "activateUser",
                           "deactivateUser", "createServicePrincipal", "deleteServicePrincipal"}),
    "workspace": frozenset({"changeWorkspaceAcl", "updatePermissionAssignment", "deletePermissionAssignment",
                            "workspaceConfEdit"}),
    "secrets": frozenset({"putAcl", "deleteAcl", "createScope", "deleteScope"}),
    "serverlessRealTimeInference": frozenset({"createServingEndpoint", "updateServingEndpoint",
                                              "deleteServingEndpoint", "changeInferenceEndpointAcl"}),
    "apps": frozenset({"createApp", "deleteApp", "updateApp", "startApp", "stopApp", "changeAppsAcl"}),
    "postgres": frozenset({"createProject", "deleteProject", "updateProject", "changeProjectAcl", "createRole",
                           "deleteRole", "updateDatabaseGrantsForRole"}),
}
# privilege_events.change_kind values that are hands-on admin work (UC grants are account-level audit rows — read
# from the security track's privilege_events table instead of re-scanning workspace '0')
LABOR_CHANGE_KINDS = frozenset({"GRANT", "REVOKE", "OWNER_CHANGE", "ACL_CHANGE", "ADMIN_ADD", "ADMIN_REMOVE",
                                "GROUP_ADD", "GROUP_REMOVE", "IDENTITY_CREATE", "IDENTITY_DEACTIVATE"})
EXCLUDED_USER_AGENT_PREFIXES = ("armeria/",)
ROLES = ("workspace_admin", "metastore_admin", "operator")


def is_labor_action(service_name: Optional[str], action_name: Optional[str]) -> bool:
    return action_name in LABOR_ACTIONS.get(service_name or "", frozenset())


def is_human(actor: Optional[str], user_agent: Optional[str]) -> bool:
    if not actor or "@" not in actor:
        return False
    ua = (user_agent or "").lower()
    return not any(ua.startswith(p) for p in EXCLUDED_USER_AGENT_PREFIXES)


def bucket_of(ts: dt.datetime) -> int:
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=dt.timezone.utc)
    return int(ts.timestamp()) // BUCKET_SECONDS


def month_of(ts: dt.datetime) -> str:
    return ts.strftime("%Y-%m")


def aggregate(events: Iterable[Mapping]) -> list[dict]:
    """events: {actor, event_time, service_name, action_name, user_agent} → per (month, actor) active hours.

    Reference implementation of the Spark aggregation in collect.py (same filter, same bucket arithmetic)."""
    buckets: dict[tuple[str, str], set] = defaultdict(set)
    counts: dict[tuple[str, str], int] = defaultdict(int)
    for e in events:
        if not is_labor_action(e.get("service_name"), e.get("action_name")):
            continue
        if not is_human(e.get("actor"), e.get("user_agent")):
            continue
        key = (month_of(e["event_time"]), e["actor"].lower())
        buckets[key].add(bucket_of(e["event_time"]))
        counts[key] += 1
    return [{"month": m, "principal_name": a, "principal_key": f"USER:{a}",
             "active_hours": len(b) * HOURS_PER_BUCKET, "action_count": counts[(m, a)]}
            for (m, a), b in sorted(buckets.items())]


def role_for(is_workspace_admin: Optional[bool], is_metastore_admin: Optional[bool]) -> str:
    if is_metastore_admin:
        return "metastore_admin"
    if is_workspace_admin:
        return "workspace_admin"
    return "operator"


def action_filter_sql(service_col: str = "service_name", action_col: str = "action_name") -> str:
    parts = []
    for svc, actions in sorted(LABOR_ACTIONS.items()):
        acts = ", ".join("'" + a + "'" for a in sorted(actions))
        parts.append(f"({service_col} = '{svc}' AND {action_col} IN ({acts}))")
    return "(" + " OR ".join(parts) + ")"


def human_filter_sql(actor_col: str = "user_identity.email", ua_col: str = "user_agent") -> str:
    ua = " AND ".join(f"lower(coalesce({ua_col}, '')) NOT LIKE '{p}%'" for p in EXCLUDED_USER_AGENT_PREFIXES)
    return f"({actor_col} LIKE '%@%' AND {ua})"
