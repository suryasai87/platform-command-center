"""Collector policy constants (the app's default `pcc.policy` mirrors these; contracts/data_contract.md).

Single place for: sensitive UC privileges, sensitive workspace-ACL levels, broad grantees, the audit actions that
feed privilege_events / provisioning_events, and the public SQL-warehouse DBU sizes used for estimates.
"""
from __future__ import annotations

import re

# ── UC privileges ─────────────────────────────────────────────────────────────────────────────────────────────
# Sensitive on any securable. MODIFY is sensitive only on METASTORE / CATALOG (see is_sensitive_uc_privilege).
SENSITIVE_PRIVILEGES = frozenset({
    "OWNER", "MANAGE", "ALL_PRIVILEGES", "CREATE_CATALOG", "CREATE_EXTERNAL_LOCATION", "CREATE_STORAGE_CREDENTIAL",
    "CREATE_CONNECTION", "EXTERNAL_USE_SCHEMA", "EXTERNAL_USE_LOCATION", "WRITE_FILES", "CREATE_SHARE",
    "CREATE_RECIPIENT", "CREATE_PROVIDER", "SET_SHARE_PERMISSION",
})
MODIFY_SENSITIVE_ON = frozenset({"METASTORE", "CATALOG"})
# Explicitly NOT sensitive (listed in the contract with "(no)").
NOT_SENSITIVE = frozenset({"USE_MARKETPLACE_ASSETS"})

BROAD_GRANTEES = frozenset({"account users", "users"})
BROAD_GROUP_MIN_MEMBERS = 500
SYSTEM_GROUPS = frozenset({"account users", "users", "admins"})


def normalize_privilege(p: str) -> str:
    """'ALL PRIVILEGES' / 'all-privileges' / 'Select' → 'ALL_PRIVILEGES' / 'SELECT'."""
    return re.sub(r"[\s\-]+", "_", str(p).strip()).upper()


def is_sensitive_uc_privilege(privilege: str, securable_type: str | None = None) -> bool:
    p = normalize_privilege(privilege)
    if p in NOT_SENSITIVE:
        return False
    if p in SENSITIVE_PRIVILEGES:
        return True
    return p == "MODIFY" and (securable_type or "").upper() in MODIFY_SENSITIVE_ON


# ── workspace ACL levels ──────────────────────────────────────────────────────────────────────────────────────
# Permissions API levels and the audit `aclPermissionSet` words (View,Run,Manage,Owner …).
SENSITIVE_ACL_LEVELS = frozenset({"CAN_MANAGE", "IS_OWNER", "MANAGE", "OWNER"})


def is_sensitive_acl_level(level: str) -> bool:
    return normalize_privilege(level) in SENSITIVE_ACL_LEVELS


# ── audit actions ─────────────────────────────────────────────────────────────────────────────────────────────
# service_name → actions (privilege_events). UC owner changes are update* actions carrying an `owner` param.
UC_OWNER_ACTIONS = {
    "updateMetastore": "METASTORE", "updateCatalog": "CATALOG", "updateSchema": "SCHEMA", "updateTables": "TABLE",
    "updateTable": "TABLE", "updateVolume": "VOLUME", "updateExternalLocation": "EXTERNAL_LOCATION",
    "updateStorageCredential": "STORAGE_CREDENTIAL", "updateCredential": "CREDENTIAL",
    "updateConnection": "CONNECTION", "updateFunction": "FUNCTION", "updateRegisteredModel": "REGISTERED_MODEL",
    "updateShare": "SHARE", "updateRecipient": "RECIPIENT", "updateProvider": "PROVIDER",
}
UC_PERMISSION_ACTIONS = frozenset({"updatePermissions", "updateSharePermissions"})
ACCOUNTS_ACTIONS = frozenset({
    "setAdmin", "removeAdmin", "setAccountAdmin", "removeAccountAdmin", "addPrincipalToGroup",
    "addPrincipalsToGroup", "removePrincipalFromGroup", "removePrincipalsFromGroup", "createGroup", "removeGroup",
    "add", "activateUser", "deactivateUser", "delete", "generateDbToken",
})
# (service, action) pairs for workspace ACL changes; serving* services are matched by prefix.
ACL_ACTIONS = frozenset({
    ("workspace", "changeWorkspaceAcl"), ("workspace", "updatePermissionAssignment"),
    ("workspace", "deletePermissionAssignment"),
    ("jobs", "changeJobAcl"), ("clusters", "changeClusterAcl"), ("clusterPolicies", "changeClusterPolicyAcl"),
    ("instancePools", "changeInstancePoolAcl"), ("databrickssql", "changeEndpointAcls"),
    ("databrickssql", "changeWarehouseAcls"), ("deltaPipelines", "changePipelineAcls"), ("apps", "changeAppsAcl"),
    ("secrets", "putAcl"), ("secrets", "deleteAcl"), ("postgres", "changeProjectAcl"),
    ("postgres", "createRole"), ("postgres", "deleteRole"), ("postgres", "updateDatabaseGrantsForRole"),
    ("repos", "changeRepoAcl"), ("dashboards", "changeDashboardAcl"), ("notebook", "changeNotebookAcl"),
})
SERVING_SERVICE_PREFIX = "serving"
# Model Serving audit rows use service "serverlessRealTimeInference" (seen live: createServingEndpoint)
SERVING_SERVICES = ("serverlessRealTimeInference",)


def is_serving_service(service: str) -> bool:
    return bool(service) and (service.startswith(SERVING_SERVICE_PREFIX) or service in SERVING_SERVICES)

# provisioning_events
PROVISIONING_ACTIONS = frozenset({
    ("clusters", "create"), ("clusters", "edit"), ("clusters", "start"),
    ("databrickssql", "createEndpoint"), ("databrickssql", "editEndpoint"), ("databrickssql", "startEndpoint"),
    ("databrickssql", "createWarehouse"), ("databrickssql", "editWarehouse"), ("databrickssql", "startWarehouse"),
    ("apps", "create"), ("apps", "createApp"), ("postgres", "createProject"),
})
SERVING_CREATE_RE = re.compile(r"^create", re.IGNORECASE)

# Public DBU/hour per SQL warehouse cluster (identical for classic, pro and serverless sizing; docs "SQL warehouse
# sizing"). Used only for provisioning est_hourly_cost — always labelled an estimate.
WAREHOUSE_SIZE_DBU = {
    "2X-Small": 4, "X-Small": 6, "Small": 12, "Medium": 24, "Large": 40, "X-Large": 80, "2X-Large": 144,
    "3X-Large": 272, "4X-Large": 528,
}
LARGE_WAREHOUSE_SIZES = frozenset({"Large", "X-Large", "2X-Large", "3X-Large", "4X-Large"})
UNUSUAL_MAX_WORKERS = 8
GPU_NODE_RE = re.compile(r"(^|[._-])(g\d|p\d|gpu|a10|a100|h100|l4|t4|v100|nc\d|nd\d|nv\d)", re.IGNORECASE)

PRIVILEGE_EVENTS_RETAIN_DAYS = 90
PROVISIONING_EVENTS_RETAIN_DAYS = 30
