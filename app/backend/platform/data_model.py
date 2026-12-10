"""``GET /api/data-model`` — the ER explorer payload (``er-data-model`` skill shape).

The model itself is generated from the contracts by ``scripts/build_data_model.py`` into ``data_model.json`` (a
drift test fails when the contracts change without regenerating). At serve time this module (1) maps the logical
schema names onto the deployment's configured ones (gold schema, Lakebase serving + app schemas, sandbox schema,
catalog) and (2) adds live row-count ESTIMATES for the Lakebase tables (``pg_class.reltuples``; gold counts stay
null). When Lakebase is unreachable the model is still served, labelled, with null counts.
"""
from __future__ import annotations

import copy
import functools
import json
from pathlib import Path
from typing import Any

from backend.core import reader
from backend.core.config import get_settings

MODEL_FILE = Path(__file__).resolve().parent / "data_model.json"


@functools.lru_cache(maxsize=1)
def _model() -> dict:
    return json.loads(MODEL_FILE.read_text(encoding="utf-8"))


def _mapping() -> dict[str, str]:
    s = get_settings()
    logical = _model().get("logical_schemas", {})
    return {logical.get("gold", "platform_cc"): s.schema, logical.get("serving", "pcc_serving"): s.serving_schema,
            logical.get("app", "pcc"): s.app_schema, logical.get("sandbox", "platform_cc_sandbox"): s.sandbox_schema}


def _map_id(value: str, mapping: dict[str, str]) -> str:
    head, sep, rest = str(value).partition(".")
    return f"{mapping.get(head, head)}{sep}{rest}" if sep else mapping.get(head, head)


def _counts() -> reader.ReadResult:
    s = get_settings()
    return reader.read_sql(
        "platform.data_model.counts",
        pg_sql="SELECT n.nspname AS schema_name, c.relname AS table_name, c.reltuples::bigint AS row_estimate "
               "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
               "WHERE c.relkind IN ('r', 'p') AND n.nspname IN (%(serving)s, %(app)s)",
        wh_sql=None, params={"serving": s.serving_schema, "app": s.app_schema}, fixture=[])


def data_model() -> tuple[dict, reader.ReadResult]:
    s = get_settings()
    m = copy.deepcopy(_model())
    mapping = _mapping()
    catalog = s.catalog or "<catalog>"
    counts_res = _counts()
    present: dict[tuple[str, str], int | None] = {}
    for r in counts_res.rows:
        est = r.get("row_estimate")
        present[(r["schema_name"], r["table_name"])] = int(est) if est is not None and int(est) >= 0 else None
    for sch in m["schemas"]:
        logical = sch["name"]
        sch["name"] = mapping.get(logical, logical)
        sch["logical_name"] = logical
        sch["full_name"] = f"{catalog}.{sch['name']}" if sch["store"] == "uc" else f"Lakebase · {sch['name']}"
        for t in sch["tables"]:
            t["table"] = _map_id(t["table"], mapping)
            t["schema"] = sch["name"]
            t["full_name"] = f"{catalog}.{sch['name']}.{t['name']}" if sch["store"] == "uc" else t["table"]
            if sch["store"] == "lakebase" and counts_res.source == "lakebase":
                key = (sch["name"], t["name"])
                t["present"] = key in present
                t["row_count"] = present.get(key)
                t["row_count_basis"] = "estimate (pg_class.reltuples)" if key in present else "table not loaded yet"
    for d in m["domains"]:
        d["tables"] = [_map_id(x, mapping) for x in d["tables"]]
    for rel in m["relationships"]:
        for k in ("from", "to", "from_table", "to_table"):
            rel[k] = _map_id(rel[k], mapping)
    m["primary_keys"] = {_map_id(k, mapping): v for k, v in m["primary_keys"].items()}
    for n in m["architecture"]["nodes"]:
        if n.get("targets"):
            n["targets"] = [_map_id(x, mapping) for x in n["targets"]]
        if n.get("schema"):
            n["schema"] = mapping.get(n["schema"], n["schema"])
    m["catalog"] = catalog
    m["lakebase"] = {"project": s.lakebase_project, "branch": s.lakebase_branch, "schemas": [s.serving_schema, s.app_schema],
                     "tables": []}
    m["footnote"] = ("Built from contracts/*.md — logical foreign keys are documented joins (Delta / Unity Catalog and "
                     "the Lakebase serving copy enforce none); Lakebase row counts are planner estimates.")
    if counts_res.source != "lakebase":
        res = reader.ReadResult([], "synthetic", None,
                                f"row counts unavailable ({counts_res.degraded_reason or 'Lakebase unreachable'}) — "
                                "the model below is the contract model", None, "lakebase")
        return m, res
    return m, reader.ReadResult([], "lakebase", counts_res.as_of, None, None, "lakebase")


def empty() -> dict:
    return {"schemas": [], "domains": [], "relationships": [], "architecture": {"nodes": [], "edges": []}}


def model_file() -> dict[str, Any]:
    """The raw generated model (tests)."""
    return copy.deepcopy(_model())
