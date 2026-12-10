"""The remediation action catalogue (``contracts/actions.md``) — every action, its params JSON schema, default risk,
executor and rollback action. Pure (stdlib only): the executor notebook imports it.

``validate_params(action_type, params)`` checks the params against the action's schema (a small JSON-schema subset:
type, required, additionalProperties=false, enum, minLength/maxLength, pattern, minimum/maximum, minItems/maxItems,
items) and returns the NORMALISED params (privileges upper-cased + de-duplicated + sorted, securable types
upper-cased, object types mapped to the Permissions API path, principal keys stripped of their ``USER:``/``SP:``/
``GROUP:`` prefix where the API wants the bare name). ``ParamError`` → 400.

Rollback-only actions (``cluster_start``, ``warehouse_start``) exist so every rollback is itself an ordinary governed
request; the UI does not offer them as first actions (``rollback_only``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

RISKS = ("low", "medium", "high", "critical")
RISK_RANK = {r: i for i, r in enumerate(RISKS)}

UC_SECURABLE_TYPES = ("METASTORE", "CATALOG", "SCHEMA", "TABLE", "VOLUME", "FUNCTION", "EXTERNAL_LOCATION",
                      "STORAGE_CREDENTIAL", "CONNECTION")
# securable type → Permissions API segment / object API collection (PATCH /api/2.1/unity-catalog/{collection}/{name})
UC_PERMISSION_SEGMENT = {t: t.lower() for t in UC_SECURABLE_TYPES}
UC_OBJECT_COLLECTION = {"METASTORE": "metastores", "CATALOG": "catalogs", "SCHEMA": "schemas", "TABLE": "tables",
                        "VOLUME": "volumes", "FUNCTION": "functions", "EXTERNAL_LOCATION": "external-locations",
                        "STORAGE_CREDENTIAL": "storage-credentials", "CONNECTION": "connections"}
UC_CLI_NOUN = {"METASTORE": "metastore", "CATALOG": "catalog", "SCHEMA": "schema", "TABLE": "table",
               "VOLUME": "volume", "FUNCTION": "function", "EXTERNAL_LOCATION": "external_location",
               "STORAGE_CREDENTIAL": "storage_credential", "CONNECTION": "connection"}
UC_PRIVILEGES = ("ALL_PRIVILEGES", "APPLY_TAG", "BROWSE", "CREATE_CATALOG", "CREATE_CONNECTION", "CREATE_EXTERNAL_LOCATION",
                 "CREATE_EXTERNAL_TABLE", "CREATE_EXTERNAL_VOLUME", "CREATE_FOREIGN_CATALOG", "CREATE_FOREIGN_SECURABLE",
                 "CREATE_FUNCTION", "CREATE_MANAGED_STORAGE", "CREATE_MATERIALIZED_VIEW", "CREATE_MODEL",
                 "CREATE_MODEL_VERSION", "CREATE_PROVIDER", "CREATE_RECIPIENT", "CREATE_SCHEMA", "CREATE_SERVICE_CREDENTIAL",
                 "CREATE_SHARE", "CREATE_STORAGE_CREDENTIAL", "CREATE_TABLE", "CREATE_VOLUME", "EXECUTE",
                 "EXTERNAL_USE_LOCATION", "EXTERNAL_USE_SCHEMA", "MANAGE", "MANAGE_ALLOWLIST", "MODIFY", "READ_FILES",
                 "READ_VOLUME", "REFRESH", "SELECT", "SET_SHARE_PERMISSION", "USE_CATALOG", "USE_CONNECTION",
                 "USE_MARKETPLACE_ASSETS", "USE_PROVIDER", "USE_RECIPIENT", "USE_SCHEMA", "USE_SHARE", "WRITE_FILES",
                 "WRITE_VOLUME", "ACCESS", "CREATE")
GRANT_MANAGEMENT_PRIVILEGES = frozenset({"MANAGE", "ALL_PRIVILEGES", "OWNER"})

# workspace object types (data contract names + Permissions API path segments) → API path segment
WS_OBJECT_TYPES = {
    "cluster": "clusters", "clusters": "clusters",
    "sql_warehouse": "sql/warehouses", "warehouse": "sql/warehouses", "warehouses": "sql/warehouses",
    "sql/warehouses": "sql/warehouses",
    "job": "jobs", "jobs": "jobs",
    "pipeline": "pipelines", "pipelines": "pipelines",
    "serving_endpoint": "serving-endpoints", "serving-endpoints": "serving-endpoints",
    "app": "apps", "apps": "apps",
    "instance_pool": "instance-pools", "instance-pools": "instance-pools",
    "cluster_policy": "cluster-policies", "cluster-policies": "cluster-policies",
    "directory": "directories", "directories": "directories",
    "notebook": "notebooks", "notebooks": "notebooks",
    "repo": "repos", "repos": "repos",
    "dashboard": "dashboards", "dashboards": "dashboards",
    "genie_space": "genie", "genie": "genie",
    "experiment": "experiments", "experiments": "experiments",
    "registered_model": "registered-models", "registered-models": "registered-models",
    "tokens": "authorization/tokens", "authorization/tokens": "authorization/tokens",
    "passwords": "authorization/passwords", "authorization/passwords": "authorization/passwords",
}
WS_PERMISSION_LEVELS = ("CAN_MANAGE", "IS_OWNER", "CAN_RUN", "CAN_USE", "CAN_ATTACH_TO", "CAN_RESTART", "CAN_VIEW",
                        "CAN_QUERY", "CAN_EDIT", "CAN_READ", "CAN_MANAGE_RUN", "CAN_MONITOR", "CAN_BIND",
                        "CAN_MANAGE_PRODUCTION_VERSIONS", "CAN_MANAGE_STAGING_VERSIONS", "CAN_CREATE", "MANAGE",
                        "WRITE", "READ", "CAN_VIEW_METADATA")
SENSITIVE_WS_LEVELS = frozenset({"CAN_MANAGE", "IS_OWNER", "MANAGE"})
ENTITLEMENTS = ("workspace-access", "databricks-sql-access", "allow-cluster-create", "allow-instance-pool-create",
                "workspace-consume")
WAREHOUSE_SIZES = ("2X-Small", "X-Small", "Small", "Medium", "Large", "X-Large", "2X-Large", "3X-Large", "4X-Large")

_ID = {"type": "string", "minLength": 1, "maxLength": 200, "pattern": r"^[A-Za-z0-9._\-]+$"}
_NAME = {"type": "string", "minLength": 1, "maxLength": 500}
_PRINCIPAL = {"type": "string", "minLength": 1, "maxLength": 300,
              "description": "UC principal as UC reports it: user email, group name or service principal application id "
                             "(a principal_key such as SP:<application id> is accepted)"}
_PRINCIPAL_KEY = {"type": "string", "minLength": 3, "maxLength": 300, "pattern": r"^(USER|SP|SERVICE_PRINCIPAL):.+$",
                  "description": "USER:<email> or SP:<application id>"}
_UC_PARAMS = {
    "type": "object", "additionalProperties": False,
    "required": ["securable_type", "securable_full_name", "principal", "privileges"],
    "properties": {
        "securable_type": {"type": "string", "enum": list(UC_SECURABLE_TYPES)},
        "securable_full_name": _NAME,
        "principal": _PRINCIPAL,
        "privileges": {"type": "array", "minItems": 1, "maxItems": 20,
                       "items": {"type": "string", "enum": list(UC_PRIVILEGES)}},
    },
}
_WS_ACL_PARAMS = {
    "type": "object", "additionalProperties": False,
    "required": ["object_type", "object_id", "principal", "permission_level"],
    "properties": {
        "object_type": {"type": "string", "enum": sorted(WS_OBJECT_TYPES)},
        "object_id": {"type": "string", "minLength": 1, "maxLength": 300},
        "principal": _PRINCIPAL,
        "permission_level": {"type": "string", "enum": list(WS_PERMISSION_LEVELS)},
    },
}
_IDENTITY = {"type": "object", "additionalProperties": False, "required": ["principal_key"],
             "properties": {"principal_key": _PRINCIPAL_KEY}}
_ENTITLEMENT = {"type": "object", "additionalProperties": False, "required": ["principal_key", "entitlement"],
                "properties": {"principal_key": _PRINCIPAL_KEY,
                               "entitlement": {"type": "string", "enum": list(ENTITLEMENTS)}}}
_GROUP_MEMBER = {"type": "object", "additionalProperties": False, "required": ["group", "principal_key"],
                 "properties": {"group": {"type": "string", "minLength": 1, "maxLength": 300,
                                          "description": "workspace group display name (or GROUP:<name>)"},
                                "principal_key": _PRINCIPAL_KEY}}
_CLUSTER = {"type": "object", "additionalProperties": False, "required": ["cluster_id"],
            "properties": {"cluster_id": _ID}}
_WAREHOUSE = {"type": "object", "additionalProperties": False, "required": ["warehouse_id"],
              "properties": {"warehouse_id": _ID}}


@dataclass(frozen=True)
class ActionSpec:
    action_type: str
    domain: str                     # security | cost | both
    label: str
    params_schema: dict
    default_risk: str
    executor: str                   # app_sp | privileged_job | none
    rollback_action: str | None
    target_kind: str                # uc | uc_owner | ws_acl | identity | group | cluster | warehouse | job | serving | review
    live_ledger_types: tuple[str, ...] = ()   # ledger resource types that can make this action LIVE
    rollback_only: bool = False
    notes: tuple[str, ...] = field(default_factory=tuple)

    def public(self, live_types_present: set[str] | None = None) -> dict:
        live = bool(self.live_ledger_types) and (
            live_types_present is None or bool(set(self.live_ledger_types) & live_types_present))
        return {"action_type": self.action_type, "domain": self.domain, "label": self.label,
                "params_schema": self.params_schema, "default_risk": self.default_risk, "executor": self.executor,
                "live_capable": live, "rollback_action": self.rollback_action, "rollback_only": self.rollback_only,
                "notes": list(self.notes)}


_SANDBOX_UC = ("UC_TABLE", "UC_SCHEMA")
_SANDBOX_IDENTITY = ("SERVICE_PRINCIPAL",)

ACTIONS: dict[str, ActionSpec] = {a.action_type: a for a in [
    ActionSpec("uc_revoke", "security", "Revoke Unity Catalog privilege(s)", _UC_PARAMS, "high", "app_sp", "uc_grant",
               "uc", _SANDBOX_UC),
    ActionSpec("uc_grant", "security", "Grant Unity Catalog privilege(s)", _UC_PARAMS, "high", "app_sp", "uc_revoke",
               "uc", _SANDBOX_UC, notes=("MANAGE / ALL_PRIVILEGES / OWNER grants are critical risk",)),
    ActionSpec("uc_transfer_owner", "security", "Transfer Unity Catalog ownership",
               {"type": "object", "additionalProperties": False,
                "required": ["securable_type", "securable_full_name", "new_owner"],
                "properties": {"securable_type": {"type": "string", "enum": list(UC_SECURABLE_TYPES)},
                               "securable_full_name": _NAME, "new_owner": _PRINCIPAL}},
               "critical", "app_sp", "uc_transfer_owner", "uc_owner", _SANDBOX_UC),
    ActionSpec("ws_acl_remove", "security", "Remove a workspace object permission", _WS_ACL_PARAMS, "high", "app_sp",
               "ws_acl_add", "ws_acl", ("SQL_WAREHOUSE", "JOB", "CLUSTER"),
               notes=("PUT of the remaining direct ACL (inherited entries are never touched)",)),
    ActionSpec("ws_acl_add", "security", "Add a workspace object permission", _WS_ACL_PARAMS, "medium", "app_sp",
               "ws_acl_remove", "ws_acl", ("SQL_WAREHOUSE", "JOB", "CLUSTER")),
    ActionSpec("identity_suspend", "security", "Suspend an identity (SCIM active=false)", _IDENTITY, "critical",
               "privileged_job", "identity_reactivate", "identity", _SANDBOX_IDENTITY),
    ActionSpec("identity_reactivate", "security", "Reactivate an identity (SCIM active=true)", _IDENTITY, "medium",
               "privileged_job", "identity_suspend", "identity", _SANDBOX_IDENTITY),
    ActionSpec("entitlement_remove", "security", "Remove a workspace entitlement", _ENTITLEMENT, "high",
               "privileged_job", "entitlement_add", "identity", _SANDBOX_IDENTITY),
    ActionSpec("entitlement_add", "security", "Add a workspace entitlement", _ENTITLEMENT, "high", "privileged_job",
               "entitlement_remove", "identity", _SANDBOX_IDENTITY),
    ActionSpec("group_member_remove", "security", "Remove a member from a workspace group", _GROUP_MEMBER, "high",
               "privileged_job", "group_member_add", "group", ("WORKSPACE_GROUP",)),
    ActionSpec("group_member_add", "security", "Add a member to a workspace group", _GROUP_MEMBER, "high",
               "privileged_job", "group_member_remove", "group", ("WORKSPACE_GROUP",)),
    ActionSpec("cluster_terminate", "cost", "Terminate a cluster (not a permanent delete)", _CLUSTER, "medium",
               "app_sp", "cluster_start", "cluster", ("CLUSTER",)),
    ActionSpec("cluster_start", "cost", "Start a cluster (rollback of a terminate)", _CLUSTER, "low", "app_sp",
               "cluster_terminate", "cluster", ("CLUSTER",), rollback_only=True),
    ActionSpec("cluster_set_autotermination", "cost", "Set cluster auto-termination",
               {"type": "object", "additionalProperties": False, "required": ["cluster_id", "minutes"],
                "properties": {"cluster_id": _ID, "minutes": {"type": "integer", "minimum": 0, "maximum": 43200}}},
               "low", "app_sp", "cluster_set_autotermination", "cluster", ("CLUSTER",),
               notes=("clusters/edit restarts a RUNNING cluster — the plan says so",)),
    ActionSpec("cluster_resize", "cost", "Resize a cluster",
               {"type": "object", "additionalProperties": False, "required": ["cluster_id"],
                "properties": {"cluster_id": _ID, "num_workers": {"type": "integer", "minimum": 0, "maximum": 1000},
                               "autoscale": {"type": "object", "additionalProperties": False,
                                             "required": ["min_workers", "max_workers"],
                                             "properties": {"min_workers": {"type": "integer", "minimum": 0, "maximum": 1000},
                                                            "max_workers": {"type": "integer", "minimum": 1, "maximum": 1000}}}}},
               "medium", "app_sp", "cluster_resize", "cluster", ("CLUSTER",)),
    ActionSpec("warehouse_stop", "cost", "Stop a SQL warehouse", _WAREHOUSE, "low", "app_sp", "warehouse_start",
               "warehouse", ("SQL_WAREHOUSE",)),
    ActionSpec("warehouse_start", "cost", "Start a SQL warehouse (rollback of a stop)", _WAREHOUSE, "low", "app_sp",
               "warehouse_stop", "warehouse", ("SQL_WAREHOUSE",), rollback_only=True),
    ActionSpec("warehouse_resize", "cost", "Resize a SQL warehouse",
               {"type": "object", "additionalProperties": False, "required": ["warehouse_id", "cluster_size"],
                "properties": {"warehouse_id": _ID, "cluster_size": {"type": "string", "enum": list(WAREHOUSE_SIZES)}}},
               "medium", "app_sp", "warehouse_resize", "warehouse", ("SQL_WAREHOUSE",)),
    ActionSpec("warehouse_set_autostop", "cost", "Set SQL warehouse auto-stop",
               {"type": "object", "additionalProperties": False, "required": ["warehouse_id", "auto_stop_mins"],
                "properties": {"warehouse_id": _ID, "auto_stop_mins": {"type": "integer", "minimum": 0, "maximum": 10080}}},
               "low", "app_sp", "warehouse_set_autostop", "warehouse", ("SQL_WAREHOUSE",)),
    ActionSpec("job_pause_schedule", "cost", "Pause (or resume) a job schedule",
               {"type": "object", "additionalProperties": False, "required": ["job_id"],
                "properties": {"job_id": {"type": "string", "minLength": 1, "maxLength": 30, "pattern": r"^[0-9]+$"},
                               "pause_status": {"type": "string", "enum": ["PAUSED", "UNPAUSED"]}}},
               "low", "app_sp", "job_pause_schedule", "job", ("JOB",),
               notes=("rollback = the same action with pause_status UNPAUSED",)),
    ActionSpec("serving_scale_to_zero", "cost", "Enable (or disable) serving endpoint scale-to-zero",
               {"type": "object", "additionalProperties": False, "required": ["endpoint_name"],
                "properties": {"endpoint_name": {"type": "string", "minLength": 1, "maxLength": 200,
                                                 "pattern": r"^[A-Za-z0-9_\-]+$"},
                               "scale_to_zero_enabled": {"type": "boolean"}}},
               "medium", "app_sp", "serving_scale_to_zero", "serving", (),
               notes=("rollback = the same action restoring each served entity's previous setting",)),
    ActionSpec("submit_for_review", "both", "Submit for review (no change requested)",
               {"type": "object", "additionalProperties": False, "required": ["subject"],
                "properties": {"subject": {"type": "string", "minLength": 1, "maxLength": 300,
                                           "description": "finding / alert / recommendation id, or "
                                                          "cost_anomaly:<id> / provisioning_event:<id>"},
                               "subject_type": {"type": "string", "enum": ["finding", "alert", "recommendation", "request",
                                                                           "cost_anomaly", "provisioning_event", "budget",
                                                                           "other"]},
                               "queue": {"type": "string", "enum": ["security", "finops"]},
                               "note": {"type": "string", "maxLength": 4000}}},
               "low", "none", None, "review"),
]}


class ParamError(ValueError):
    """Params do not match the action's schema (→ 400)."""


def spec(action_type: str) -> ActionSpec:
    try:
        return ACTIONS[action_type]
    except KeyError:
        raise ParamError(f"unknown action_type {action_type!r} (one of {', '.join(sorted(ACTIONS))})") from None


def _check(schema: dict, value: Any, path: str) -> None:
    t = schema.get("type")
    where = path or "params"
    if t == "object":
        if not isinstance(value, dict):
            raise ParamError(f"{where} must be an object")
        props = schema.get("properties", {})
        for req in schema.get("required", []):
            if value.get(req) in (None, "", []):
                raise ParamError(f"{where}.{req} is required")
        if schema.get("additionalProperties") is False:
            extra = sorted(set(value) - set(props))
            if extra:
                raise ParamError(f"{where} has unknown field(s): {', '.join(extra)}")
        for k, v in value.items():
            if k in props and v is not None:
                _check(props[k], v, f"{where}.{k}")
        return
    if t == "array":
        if not isinstance(value, list):
            raise ParamError(f"{where} must be a list")
        if len(value) < schema.get("minItems", 0):
            raise ParamError(f"{where} needs at least {schema['minItems']} item(s)")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            raise ParamError(f"{where} allows at most {schema['maxItems']} items")
        for i, v in enumerate(value):
            _check(schema.get("items", {}), v, f"{where}[{i}]")
        return
    if t == "string":
        if not isinstance(value, str):
            raise ParamError(f"{where} must be a string")
        if len(value) < schema.get("minLength", 0):
            raise ParamError(f"{where} must not be empty")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            raise ParamError(f"{where} is too long (max {schema['maxLength']})")
        if "enum" in schema and value not in schema["enum"]:
            shown = ", ".join(schema["enum"][:12]) + (" …" if len(schema["enum"]) > 12 else "")
            raise ParamError(f"{where} must be one of {shown} (got {value!r})")
        if "pattern" in schema and not re.match(schema["pattern"], value):
            raise ParamError(f"{where} has an invalid format ({value!r})")
        return
    if t == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ParamError(f"{where} must be an integer")
        if "minimum" in schema and value < schema["minimum"]:
            raise ParamError(f"{where} must be ≥ {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            raise ParamError(f"{where} must be ≤ {schema['maximum']}")
        return
    if t == "boolean" and not isinstance(value, bool):
        raise ParamError(f"{where} must be true or false")


def _norm_priv(p: Any) -> Any:
    return re.sub(r"[\s\-]+", "_", p.strip()).upper() if isinstance(p, str) else p


def strip_principal(value: str) -> str:
    """``SP:abc`` / ``USER:a@b`` / ``GROUP:x`` / ``SERVICE_PRINCIPAL:abc`` → the bare name UC / ACL APIs use."""
    v = (value or "").strip()
    m = re.match(r"^(USER|SP|SERVICE_PRINCIPAL|GROUP|UNKNOWN):(.+)$", v)
    return m.group(2).strip() if m else v


def principal_key_parts(key: str) -> tuple[str, str]:
    """``SP:<appid>`` → ("SERVICE_PRINCIPAL", appid); ``USER:<email>`` → ("USER", email)."""
    kind, _, rest = (key or "").partition(":")
    kind = kind.strip().upper()
    if kind in ("SP", "SERVICE_PRINCIPAL"):
        return "SERVICE_PRINCIPAL", rest.strip()
    if kind == "USER":
        return "USER", rest.strip().lower()
    if kind == "GROUP":
        return "GROUP", rest.strip()
    return "UNKNOWN", key.strip()


def principal_type_of(name: str) -> str:
    """Best-effort type of a UC / ACL principal name (application ids are UUIDs, users are emails)."""
    n = strip_principal(name)
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", n):
        return "SERVICE_PRINCIPAL"
    if "@" in n:
        return "USER"
    return "GROUP"


def validate_params(action_type: str, params: Any) -> dict:
    """Validate + normalise. Raises ParamError (→ 400)."""
    s = spec(action_type)
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ParamError("params must be an object")
    p = {k: (v.strip() if isinstance(v, str) else v) for k, v in params.items() if v is not None}
    if "securable_type" in p and isinstance(p["securable_type"], str):
        p["securable_type"] = p["securable_type"].strip().upper().replace(" ", "_")
    if "privileges" in p and isinstance(p["privileges"], list):
        p["privileges"] = sorted({_norm_priv(x) for x in p["privileges"] if isinstance(x, str) and x.strip()}) or p["privileges"]
    if "permission_level" in p and isinstance(p["permission_level"], str):
        p["permission_level"] = p["permission_level"].strip().upper()
    if "object_type" in p and isinstance(p["object_type"], str):
        p["object_type"] = p["object_type"].strip().lower()
    if "principal_key" in p and isinstance(p["principal_key"], str):
        kind, rest = principal_key_parts(p["principal_key"])
        if kind == "SERVICE_PRINCIPAL":
            p["principal_key"] = f"SP:{rest}"
        elif kind == "USER":
            p["principal_key"] = f"USER:{rest}"
    _check(s.params_schema, p, "")
    if "principal" in p:
        p["principal"] = strip_principal(p["principal"])
        if p["principal"] and "@" in p["principal"]:
            p["principal"] = p["principal"].lower()
    if "new_owner" in p:
        p["new_owner"] = strip_principal(p["new_owner"])
    if "object_type" in p:
        p["object_type"] = WS_OBJECT_TYPES[p["object_type"]]
    if "group" in p:
        p["group"] = strip_principal(p["group"])
    if "securable_full_name" in p:
        p["securable_full_name"] = p["securable_full_name"].strip()
        if p.get("securable_type") not in ("METASTORE", "EXTERNAL_LOCATION", "STORAGE_CREDENTIAL", "CONNECTION"):
            p["securable_full_name"] = p["securable_full_name"].lower()
    if action_type == "cluster_resize" and ("num_workers" in p) == ("autoscale" in p):
        raise ParamError("cluster_resize needs exactly one of num_workers or autoscale")
    if action_type == "cluster_resize" and "autoscale" in p and p["autoscale"]["min_workers"] > p["autoscale"]["max_workers"]:
        raise ParamError("autoscale.min_workers must be ≤ autoscale.max_workers")
    if action_type == "ws_acl_remove" and p.get("permission_level") == "IS_OWNER":
        raise ParamError("the owner (IS_OWNER) cannot be removed — transfer ownership instead")
    return p


def catalogue(live_types_present: set[str] | None = None) -> list[dict]:
    return [a.public(live_types_present) for a in ACTIONS.values()]


def max_risk(*risks: str) -> str:
    return max(risks, key=lambda r: RISK_RANK.get(r, 0))
