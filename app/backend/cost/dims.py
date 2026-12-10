"""Cost dimensions over ``cost_daily`` — ONE definition rendered three ways (Postgres SQL, Databricks SQL, Python).

Every explorer ``group_by``, filter, budget scope and chargeback dimension resolves through ``Dim``:

* plain dimensions read a column (``workspace`` → ``workspace_id``, ``product`` → ``billing_origin_product`` …);
* ``resource`` keys are ``"<resource_type>:<resource_id>"`` (unique across types; a filter may also pass a bare id);
* tag dimensions (``business_unit``, ``department``, ``team``, ``environment``, ``project``, ``cost_center``) read
  the collector's ``tag_*`` column, then apply the app's ``pcc.cost_mapping`` overlay:

  - ``tag_alias`` — ``key`` = ``"<dimension>:<raw value>"`` (or a bare ``"<raw value>"`` for every tag dimension),
    ``value`` = the canonical label; matched case-insensitively (``Data-Eng`` and ``data-eng`` → ``Data Engineering``);
  - ``workspace_bu`` / ``workspace_env`` — ``key`` = workspace id, ``value`` = business unit / environment; it fills
    ``business_unit`` / ``environment`` only where the resource carries no such tag (the tag is more specific).

  Empty tag values count as missing. A NULL key is **unattributed** spend.

The SQL tiers aggregate in the database (never pull cost rows into Python); the synthetic tier evaluates the same
rules in Python over the fixture, so all three tiers agree (``tests/backend/cost`` checks Postgres vs Python).
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from backend.core.errors import BadRequest

NONE_TOKEN = "__none__"          # filter value meaning "unattributed" (key IS NULL)
OTHER_KEY = "__other__"          # series bucket for every key outside the top N
UNATTRIBUTED_KEY = "__unattributed__"
TAG_DIMS = ("business_unit", "department", "team", "environment", "project", "cost_center")
RESOURCE_TYPES = ("CLUSTER", "SQL_WAREHOUSE", "JOB", "PIPELINE", "SERVING_ENDPOINT", "APP", "NOTEBOOK", "LAKEBASE",
                  "VECTOR_SEARCH", "AI_GATEWAY", "OTHER")
# compute_inventory resource types → the cost_daily resource_type of the same object
RESOURCE_TYPE_ALIASES = {"LAKEBASE_PROJECT": "LAKEBASE"}


@dataclass(frozen=True)
class Dim:
    name: str
    title: str
    column: str | None = None              # key column (plain / tag dims)
    label_column: str | None = None        # max(label_column) labels the key
    extra_column: str | None = None        # max(extra_column) returned as `extra` (identity_type …)
    tag: bool = False
    workspace_mapping: str | None = None   # cost_mapping kind that fills a missing tag from the workspace


DIMENSIONS: dict[str, Dim] = {d.name: d for d in (
    Dim("workspace", "Workspace", "workspace_id", "workspace_name"),
    Dim("product", "Product", "billing_origin_product"),
    Dim("sku", "SKU", "sku_name", None, "usage_unit"),
    Dim("resource_type", "Resource type", "resource_type"),
    Dim("resource", "Resource", None, "resource_name", "resource_type"),
    Dim("identity", "Identity", "identity", None, "identity_type"),
    Dim("job", "Job", "job_id", "resource_name"),
    Dim("pipeline", "Pipeline", "pipeline_id", "resource_name"),
    Dim("warehouse", "SQL warehouse", "warehouse_id", "resource_name"),
    Dim("cluster", "Cluster", "cluster_id", "resource_name"),
    Dim("endpoint", "Serving endpoint", "endpoint_name"),
    Dim("app", "App", "app_name"),
    Dim("business_unit", "Business unit", "tag_business_unit", tag=True, workspace_mapping="workspace_bu"),
    Dim("department", "Department", "tag_department", tag=True),
    Dim("team", "Team", "tag_team", tag=True),
    Dim("environment", "Environment", "tag_environment", tag=True, workspace_mapping="workspace_env"),
    Dim("project", "Project", "tag_project", tag=True),
    Dim("cost_center", "Cost center", "tag_cost_center", tag=True),
)}


def dim(name: str) -> Dim:
    d = DIMENSIONS.get(name or "")
    if d is None:
        raise BadRequest(f"unknown cost dimension {name!r} — one of {', '.join(DIMENSIONS)}", code="bad_dimension")
    return d


# ---------------------------------------------------------------------------------------------- mappings

@dataclass(frozen=True)
class Mappings:
    """The ``pcc.cost_mapping`` overlay (empty when the app store is unreachable)."""

    workspace_bu: Mapping[str, str] = field(default_factory=dict)
    workspace_env: Mapping[str, str] = field(default_factory=dict)
    aliases: Mapping[str, Mapping[str, str]] = field(default_factory=dict)   # dim | "*" → {lower(raw): canonical}

    @classmethod
    def from_rows(cls, rows: Iterable[Mapping[str, Any]]) -> Mappings:
        bu: dict[str, str] = {}
        env: dict[str, str] = {}
        aliases: dict[str, dict[str, str]] = {}
        for r in rows:
            kind, key, value = r.get("kind"), str(r.get("key") or "").strip(), str(r.get("value") or "").strip()
            if not key or not value:
                continue
            if kind == "workspace_bu":
                bu[key] = value
            elif kind == "workspace_env":
                env[key] = value
            elif kind == "tag_alias":
                scope, raw = split_alias_key(key)
                aliases.setdefault(scope, {})[raw.lower()] = value
        return cls(bu, env, aliases)

    def alias_for(self, dim_name: str) -> dict[str, str]:
        out = dict(self.aliases.get("*", {}))
        out.update(self.aliases.get(dim_name, {}))
        return out

    def workspace_map(self, d: Dim) -> Mapping[str, str]:
        if d.workspace_mapping == "workspace_bu":
            return self.workspace_bu
        if d.workspace_mapping == "workspace_env":
            return self.workspace_env
        return {}

    @property
    def empty(self) -> bool:
        return not (self.workspace_bu or self.workspace_env or any(self.aliases.values()))

    def describe(self) -> str:
        n_alias = sum(len(v) for v in self.aliases.values())
        return (f"tags overlaid with pcc.cost_mapping ({len(self.workspace_bu)} workspace→business unit, "
                f"{len(self.workspace_env)} workspace→environment, {n_alias} tag aliases; a resource tag wins over "
                "the workspace mapping)")


def split_alias_key(key: str) -> tuple[str, str]:
    """``"team:data-eng"`` → ``("team", "data-eng")``; ``"data-eng"`` → ``("*", "data-eng")``."""
    head, sep, tail = key.partition(":")
    if sep and head in TAG_DIMS and tail:
        return head, tail
    return "*", key


# ---------------------------------------------------------------------------------------------- SQL rendering

class Dialect:
    """Renders identifiers, placeholders and table names for one SQL tier, collecting the bound parameters.

    Build the same statement once per dialect in the same order: the parameter names (``p0, p1 …``) then match,
    so one params dict serves both tiers (``reader.read_sql`` takes a single dict)."""

    def __init__(self, kind: str) -> None:
        if kind not in ("pg", "uc"):
            raise ValueError(kind)
        self.kind = kind
        self.params: dict[str, Any] = {}

    def p(self, value: Any) -> str:
        name = f"p{len(self.params)}"
        self.params[name] = value
        return f"%({name})s" if self.kind == "pg" else f":{name}"

    def col(self, name: str) -> str:
        return f'"{name}"' if self.kind == "pg" else f"`{name}`"

    def table(self, name: str) -> str:
        return ("{serving}." if self.kind == "pg" else "{uc}.") + self.col(name)

    def bucket(self, grain: str) -> str:
        """Start date of the day / ISO week (Monday) / month of ``usage_date`` — identical on both engines."""
        if grain == "day":
            return self.col("usage_date")
        return f"CAST(date_trunc('{grain}', CAST({self.col('usage_date')} AS TIMESTAMP)) AS DATE)"


def _case_map(d: Dialect, subject: str, mapping: Mapping[str, str], else_sql: str | None) -> str:
    whens = " ".join(f"WHEN {d.p(k)} THEN {d.p(v)}" for k, v in sorted(mapping.items()))
    return f"CASE {subject} {whens}" + (f" ELSE {else_sql}" if else_sql else "") + " END"


def key_sql(dm: Dim, d: Dialect, m: Mappings) -> str:
    """SQL expression of a dimension's key (NULL = unattributed)."""
    if dm.name == "resource":
        rid, rt = d.col("resource_id"), d.col("resource_type")
        return f"CASE WHEN {rid} IS NULL OR {rid} = '' THEN NULL ELSE COALESCE({rt}, 'OTHER') || ':' || {rid} END"
    c = d.col(dm.column)  # type: ignore[arg-type]
    if not dm.tag:
        return c
    expr = f"NULLIF({c}, '')"
    aliases = m.alias_for(dm.name)
    if aliases:
        expr = _case_map(d, f"lower({c})", aliases, f"NULLIF({c}, '')")
    ws = m.workspace_map(dm)
    if ws:
        expr = f"COALESCE({expr}, {_case_map(d, d.col('workspace_id'), ws, None)})"
    return expr


def label_sql(dm: Dim, d: Dialect) -> str | None:
    return d.col(dm.label_column) if dm.label_column else None


def resource_filter_parts(values: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split resource filter values into typed keys (``TYPE:id``) and bare resource ids."""
    typed, bare = [], []
    for v in values:
        head, sep, tail = v.partition(":")
        head = RESOURCE_TYPE_ALIASES.get(head, head)
        if sep and tail and head in RESOURCE_TYPES:
            typed.append(f"{head}:{tail}")
        else:
            bare.append(v)
    return typed, bare


def filters_sql(filters: Mapping[str, Sequence[str]], d: Dialect, m: Mappings) -> list[str]:
    """WHERE fragments (AND-ed by the caller) for ``{dimension: [values]}`` (``NONE_TOKEN`` = unattributed)."""
    parts: list[str] = []
    for name, values in filters.items():
        dm = dim(name)
        vals = [v for v in values if v != NONE_TOKEN]
        ors: list[str] = []
        if dm.name == "resource":
            typed, bare = resource_filter_parts(vals)
            if typed:
                ors.append(f"({key_sql(dm, d, m)}) IN ({', '.join(d.p(v) for v in typed)})")
            if bare:
                ors.append(f"{d.col('resource_id')} IN ({', '.join(d.p(v) for v in bare)})")
        elif vals:
            ors.append(f"({key_sql(dm, d, m)}) IN ({', '.join(d.p(v) for v in vals)})")
        if NONE_TOKEN in values:
            ors.append(f"({key_sql(dm, d, m)}) IS NULL")
        if ors:
            parts.append("(" + " OR ".join(ors) + ")")
    return parts


# ---------------------------------------------------------------------------------------------- Python rendering

def key_py(dm: Dim, row: Mapping[str, Any], m: Mappings) -> str | None:
    """The same key in Python (synthetic tier)."""
    if dm.name == "resource":
        rid = row.get("resource_id")
        if rid is None or rid == "":
            return None
        return f"{row.get('resource_type') or 'OTHER'}:{rid}"
    raw = row.get(dm.column)  # type: ignore[arg-type]
    if not dm.tag:
        return raw
    value = raw if raw not in (None, "") else None
    if value is not None:
        aliases = m.alias_for(dm.name)
        value = aliases.get(str(value).lower(), value)
    if value is None:
        value = m.workspace_map(dm).get(str(row.get("workspace_id") or "")) or None
    return value


def row_matches(filters: Mapping[str, Sequence[str]], row: Mapping[str, Any], m: Mappings) -> bool:
    for name, values in filters.items():
        dm = dim(name)
        key = key_py(dm, row, m)
        if key is None:
            if NONE_TOKEN not in values:
                return False
            continue
        vals = [v for v in values if v != NONE_TOKEN]
        if dm.name == "resource":
            typed, bare = resource_filter_parts(vals)
            if key not in typed and row.get("resource_id") not in bare:
                return False
        elif key not in vals:
            return False
    return True


def bucket_py(grain: str, day: str) -> str:
    d = dt.date.fromisoformat(day[:10])
    if grain == "week":
        d = d - dt.timedelta(days=d.weekday())
    elif grain == "month":
        d = d.replace(day=1)
    return d.isoformat()


# ---------------------------------------------------------------------------------------------- request parsing

def parse_filters(query: Mapping[str, Sequence[str]], exclude: Iterable[str] = ()) -> dict[str, list[str]]:
    """``?product=SQL&product=JOBS&workspace=123,456`` → ``{"product": ["SQL", "JOBS"], "workspace": [...]}``.

    Repeated parameters and comma-separated values are both accepted, so a tag value that itself contains a comma
    cannot be used as a filter value. ``__none__`` selects unattributed spend (key IS NULL)."""
    out: dict[str, list[str]] = {}
    skip = set(exclude)
    for name in DIMENSIONS:
        if name in skip:
            continue
        raw = query.get(name) or []
        vals: list[str] = []
        for item in raw:
            for part in str(item).split(","):
                part = part.strip()
                if part and part not in vals:
                    vals.append(part)
        if vals:
            if len(vals) > 200:
                raise BadRequest(f"too many values for filter {name!r} (max 200)", code="too_many_values")
            out[name] = vals
    return out
