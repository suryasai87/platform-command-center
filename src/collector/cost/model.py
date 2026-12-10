"""Cost model rules — pure Python, mirrored 1:1 into Spark SQL by the *_sql() renderers below.

The rules are data (ordered tables), so the Python resolver that the tests exercise and the SQL CASE expression the
collector runs are generated from the same source and cannot drift apart.
"""
from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional, Sequence

# ---------------------------------------------------------------------------------------------------------------
# Tags
# ---------------------------------------------------------------------------------------------------------------
TAG_COLUMNS = ("business_unit", "department", "team", "environment", "project", "cost_center")

DEFAULT_TAG_KEYS: dict[str, list[str]] = {
    "business_unit": ["business_unit", "bu", "BusinessUnit"],
    "department": ["department", "dept"],
    "team": ["team", "owner_team"],
    "environment": ["env", "environment"],
    "project": ["project", "Project"],
    "cost_center": ["cost_center", "costcenter", "CostCenter"],
}


def parse_tag_keys(text: Optional[str]) -> dict[str, list[str]]:
    """`--tag-keys` JSON → {logical tag: [candidate custom_tags keys]} (defaults for logical tags not given).

    Unknown logical tags are ignored (the contract has exactly the six tag_* columns); candidate lists keep order and
    drop blanks/duplicates. Invalid JSON raises ValueError so a typo in a job parameter fails loudly.
    """
    out = {k: list(v) for k, v in DEFAULT_TAG_KEYS.items()}
    if not text or not text.strip():
        return out
    try:
        given = json.loads(text)
    except json.JSONDecodeError as e:  # pragma: no cover - message only
        raise ValueError(f"--tag-keys is not valid JSON: {e}") from e
    if not isinstance(given, dict):
        raise ValueError("--tag-keys must be a JSON object {logical_tag: [keys…]}")
    for logical, keys in given.items():
        if logical not in out:
            continue
        if isinstance(keys, str):
            keys = [keys]
        clean: list[str] = []
        for k in keys or []:
            k = str(k).strip()
            if k and k not in clean:
                clean.append(k)
        if clean:
            out[logical] = clean
    return out


def _blank(v) -> bool:
    return v is None or (isinstance(v, str) and v.strip() == "")


def resolve_tags(custom_tags: Optional[Mapping[str, str]], key_map: Mapping[str, Sequence[str]]) -> dict[str, Optional[str]]:
    """First candidate key (in order) whose value is non-blank, per logical tag. Exact key match (case-sensitive)."""
    tags = custom_tags or {}
    out: dict[str, Optional[str]] = {}
    for logical in TAG_COLUMNS:
        val = None
        for key in key_map.get(logical, []):
            v = tags.get(key)
            if not _blank(v):
                val = str(v).strip()
                break
        out[logical] = val
    return out


def _sql_str(s: str) -> str:
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def tags_sql(key_map: Mapping[str, Sequence[str]], tags_col: str = "custom_tags") -> list[str]:
    """Spark SQL select-expressions `… AS tag_<logical>` equivalent to resolve_tags()."""
    exprs = []
    for logical in TAG_COLUMNS:
        parts = [f"nullif(trim(try_element_at({tags_col}, {_sql_str(k)})), '')" for k in key_map.get(logical, [])]
        expr = f"coalesce({', '.join(parts)})" if len(parts) > 1 else (parts[0] if parts else "CAST(NULL AS STRING)")
        exprs.append(f"{expr} AS tag_{logical}")
    return exprs


# ---------------------------------------------------------------------------------------------------------------
# Resource resolution  (billing_origin_product + usage_metadata → resource_type / resource_id / resource_name)
# ---------------------------------------------------------------------------------------------------------------
RESOURCE_TYPES = ("CLUSTER", "SQL_WAREHOUSE", "JOB", "PIPELINE", "SERVING_ENDPOINT", "APP", "NOTEBOOK", "LAKEBASE",
                  "VECTOR_SEARCH", "AI_GATEWAY", "OTHER")

# flat metadata field → Spark expression over system.billing.usage aliased `u`
META_FIELDS: dict[str, str] = {
    "app_id": "u.usage_metadata.app_id",
    "app_name": "u.usage_metadata.app_name",
    "project_id": "u.usage_metadata.project_id",
    "database_instance_id": "u.usage_metadata.database_instance_id",
    "endpoint_name": "u.usage_metadata.endpoint_name",
    "endpoint_id": "u.usage_metadata.endpoint_id",
    "index_name": "u.usage_metadata.index_name",
    "ai_gateway_endpoint_name": "u.usage_metadata.ai_gateway.endpoint_name",
    "job_id": "u.usage_metadata.job_id",
    "job_run_id": "u.usage_metadata.job_run_id",
    "job_name": "u.usage_metadata.job_name",
    "run_name": "u.usage_metadata.run_name",
    "dlt_pipeline_id": "u.usage_metadata.dlt_pipeline_id",
    "warehouse_id": "u.usage_metadata.warehouse_id",
    "cluster_id": "u.usage_metadata.cluster_id",
    "instance_pool_id": "u.usage_metadata.instance_pool_id",
    "node_type": "u.usage_metadata.node_type",
    "notebook_id": "u.usage_metadata.notebook_id",
    "notebook_path": "u.usage_metadata.notebook_path",
}


@dataclass(frozen=True)
class ResourceRule:
    resource_type: str
    products: Optional[frozenset]      # None = any product (generic fall-back on the id field)
    id_fields: tuple                   # first non-blank is the resource_id; the rule only matches if one is set
    name_fields: tuple = ()            # first non-blank is the usage-provided name (SCD names override later)


def _r(t, products, ids, names=()):
    return ResourceRule(t, frozenset(products) if products is not None else None, tuple(ids), tuple(names))


# Ordered: first match wins. Product-specific rules first, then generic id fall-backs, then OTHER.
RESOURCE_RULES: tuple[ResourceRule, ...] = (
    _r("APP", {"APPS"}, ["app_id", "app_name"], ["app_name"]),
    _r("LAKEBASE", {"LAKEBASE", "DATABASE"}, ["project_id", "database_instance_id"]),
    _r("VECTOR_SEARCH", {"VECTOR_SEARCH"}, ["endpoint_name", "endpoint_id", "index_name"], ["endpoint_name", "index_name"]),
    _r("AI_GATEWAY", {"AI_GATEWAY"}, ["ai_gateway_endpoint_name", "endpoint_name"], ["ai_gateway_endpoint_name", "endpoint_name"]),
    _r("SERVING_ENDPOINT", {"MODEL_SERVING", "AI_FUNCTIONS", "FOUNDATION_MODEL_TRAINING", "AGENT_EVALUATION"},
       ["endpoint_name", "endpoint_id"], ["endpoint_name"]),
    _r("JOB", {"JOBS"}, ["job_id"], ["job_name", "run_name"]),
    _r("PIPELINE", {"DLT", "LAKEFLOW_CONNECT"}, ["dlt_pipeline_id"]),
    _r("SQL_WAREHOUSE", {"SQL", "LAKEHOUSE_REAL_TIME"}, ["warehouse_id"]),
    _r("PIPELINE", {"SQL"}, ["dlt_pipeline_id"]),
    _r("CLUSTER", {"ALL_PURPOSE"}, ["cluster_id"]),
    _r("NOTEBOOK", {"INTERACTIVE"}, ["notebook_id", "notebook_path"], ["notebook_path"]),
    # generic fall-backs (any product) on the id that is present
    _r("JOB", None, ["job_id"], ["job_name", "run_name"]),
    _r("PIPELINE", None, ["dlt_pipeline_id"]),
    _r("SQL_WAREHOUSE", None, ["warehouse_id"]),
    _r("CLUSTER", None, ["cluster_id"]),
    _r("SERVING_ENDPOINT", None, ["endpoint_name"], ["endpoint_name"]),
    _r("APP", None, ["app_id"], ["app_name"]),
    _r("NOTEBOOK", None, ["notebook_id"], ["notebook_path"]),
    _r("LAKEBASE", None, ["project_id", "database_instance_id"]),
)


def resolve_resource(product: Optional[str], meta: Mapping[str, Optional[str]]) -> tuple[str, Optional[str], Optional[str]]:
    """(resource_type, resource_id, usage_name) for one usage row. `meta` uses the META_FIELDS flat names."""
    for rule in RESOURCE_RULES:
        if rule.products is not None and product not in rule.products:
            continue
        rid = next((str(meta.get(f)).strip() for f in rule.id_fields if not _blank(meta.get(f))), None)
        if rid is None:
            continue
        name = next((str(meta.get(f)).strip() for f in rule.name_fields if not _blank(meta.get(f))), None)
        return rule.resource_type, rid, name
    return "OTHER", None, None


def _nz(field: str) -> str:
    return f"nullif(trim(m_{field}), '')"


def _rule_cond(rule: ResourceRule, product_col: str) -> str:
    ids = " OR ".join(f"{_nz(f)} IS NOT NULL" for f in rule.id_fields)
    if rule.products is None:
        return f"({ids})"
    prods = ", ".join(_sql_str(p) for p in sorted(rule.products))
    return f"({product_col} IN ({prods}) AND ({ids}))"


def _coalesce(fields: Iterable[str]) -> str:
    parts = [_nz(f) for f in fields]
    if not parts:
        return "CAST(NULL AS STRING)"
    return parts[0] if len(parts) == 1 else f"coalesce({', '.join(parts)})"


def resource_sql(product_col: str = "billing_origin_product") -> tuple[str, str, str]:
    """(resource_type_expr, resource_id_expr, usage_name_expr) over flat `m_<field>` columns (see meta_select_sql)."""
    t = ["CASE"]
    i = ["CASE"]
    n = ["CASE"]
    for rule in RESOURCE_RULES:
        cond = _rule_cond(rule, product_col)
        t.append(f"WHEN {cond} THEN {_sql_str(rule.resource_type)}")
        i.append(f"WHEN {cond} THEN {_coalesce(rule.id_fields)}")
        n.append(f"WHEN {cond} THEN {_coalesce(rule.name_fields)}")
    t.append("ELSE 'OTHER' END")
    i.append("ELSE CAST(NULL AS STRING) END")
    n.append("ELSE CAST(NULL AS STRING) END")
    return " ".join(t), " ".join(i), " ".join(n)


def meta_select_sql() -> list[str]:
    """`u.usage_metadata.x AS m_x` projections for every META_FIELDS entry."""
    return [f"{expr} AS m_{name}" for name, expr in META_FIELDS.items()]


# ---------------------------------------------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------------------------------------------
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
UUID_SQL = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"


def resolve_identity(run_as: Optional[str], owned_by: Optional[str], created_by: Optional[str]) -> tuple[Optional[str], Optional[str]]:
    """identity = run_as → owned_by → created_by; type USER (email) / SERVICE_PRINCIPAL (application id) / UNKNOWN."""
    ident = next((str(v).strip() for v in (run_as, owned_by, created_by) if not _blank(v)), None)
    return ident, identity_type(ident)


def identity_type(ident: Optional[str]) -> Optional[str]:
    if ident is None:
        return None
    if UUID_RE.match(ident):
        return "SERVICE_PRINCIPAL"
    if "@" in ident:
        return "USER"
    return "UNKNOWN"


def identity_sql(run_as: str, owned_by: str, created_by: str) -> tuple[str, str]:
    ident = f"coalesce(nullif(trim({run_as}), ''), nullif(trim({owned_by}), ''), nullif(trim({created_by}), ''))"
    typ = (f"CASE WHEN {ident} IS NULL THEN CAST(NULL AS STRING) WHEN {ident} RLIKE '{UUID_SQL}' THEN 'SERVICE_PRINCIPAL' "
           f"WHEN {ident} LIKE '%@%' THEN 'USER' ELSE 'UNKNOWN' END")
    return ident, typ


def principal_key(ident: Optional[str], ident_type: Optional[str]) -> Optional[str]:
    """principals.principal_key convention (contracts/data_contract.md)."""
    if not ident:
        return None
    if ident_type == "SERVICE_PRINCIPAL":
        return f"SP:{ident}"
    if ident_type == "USER":
        return f"USER:{ident.lower()}"
    return f"UNKNOWN:{ident}"


# ---------------------------------------------------------------------------------------------------------------
# Serverless / compute kind
# ---------------------------------------------------------------------------------------------------------------
def is_serverless(product_is_serverless: Optional[bool], sku_name: Optional[str]) -> bool:
    if product_is_serverless is not None:
        return bool(product_is_serverless)
    return "SERVERLESS" in (sku_name or "").upper()


def compute_kind(product: Optional[str], serverless: bool) -> str:
    """job_cost.compute_kind of one usage row."""
    if serverless:
        return "serverless"
    if product == "ALL_PURPOSE":
        return "all_purpose"
    return "job_cluster"


# ---------------------------------------------------------------------------------------------------------------
# SQL warehouse sizes (DBU per hour per cluster — Databricks SQL warehouse sizing table, Pro/Serverless)
# ---------------------------------------------------------------------------------------------------------------
WAREHOUSE_SIZES = ("2X-Small", "X-Small", "Small", "Medium", "Large", "X-Large", "2X-Large", "3X-Large", "4X-Large")
WAREHOUSE_DBU_PER_HOUR = {"2X-Small": 4, "X-Small": 6, "Small": 12, "Medium": 24, "Large": 40, "X-Large": 80,
                          "2X-Large": 144, "3X-Large": 272, "4X-Large": 528}


def warehouse_dbu_per_hour(size: Optional[str]) -> Optional[float]:
    return float(WAREHOUSE_DBU_PER_HOUR[size]) if size in WAREHOUSE_DBU_PER_HOUR else None


def smaller_warehouse_size(size: Optional[str]) -> Optional[str]:
    if size not in WAREHOUSE_SIZES:
        return None
    i = WAREHOUSE_SIZES.index(size)
    return WAREHOUSE_SIZES[i - 1] if i > 0 else None


def size_at_least(size: Optional[str], floor: str) -> bool:
    return size in WAREHOUSE_SIZES and WAREHOUSE_SIZES.index(size) >= WAREHOUSE_SIZES.index(floor)


def realised_rate(billed: Optional[float], quantity: Optional[float]) -> Optional[float]:
    """$ per unit actually billed (effective_cost / usage_quantity); None when not computable."""
    if billed is None or quantity is None or quantity <= 0 or billed < 0:
        return None
    return float(billed) / float(quantity)


def dbr_major(dbr_version: Optional[str]) -> Optional[int]:
    """'13.3.x-scala2.12' → 13; '17.3.x-photon-scala2.13' → 17; 'custom:…' / None → None."""
    if not dbr_version:
        return None
    m = re.match(r"^(\d+)\.", dbr_version.strip())
    return int(m.group(1)) if m else None


def safe_float(v, default: Optional[float] = None) -> Optional[float]:
    if v is None:
        return default
    try:
        f = float(v)
    except (TypeError, ValueError):
        return default
    return default if math.isnan(f) else f
