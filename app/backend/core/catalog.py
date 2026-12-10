"""Table catalog — the column contract of every collector table the app reads (``contracts/data_contract.md``).

The reader uses it to (1) validate every column a caller selects / filters / orders by, (2) project every tier onto
the same columns and (3) coerce values to the same primitive types — so Lakebase, the warehouse and the synthetic
fixture answer with identical shapes. ``tests/backend/core/test_contract_coverage.py`` parses the contract file and
fails if a ``serve: yes`` table or column is missing here or in ``backend.data.fixtures``.

Types are Spark SQL names (``STRING``, ``BOOLEAN``, ``INT``, ``BIGINT``, ``DOUBLE``, ``DATE``, ``TIMESTAMP``). JSON
columns are ``STRING`` in the contract (JSON text) — decode them with ``jsonutil.loads``.

Change a table in the contract first, then here (and in the fixture).
"""
from __future__ import annotations

import functools
from dataclasses import dataclass

S, B, I, L, D, DT, TS = "STRING", "BOOLEAN", "INT", "BIGINT", "DOUBLE", "DATE", "TIMESTAMP"


@dataclass(frozen=True)
class TableSpec:
    name: str
    domain: str                      # security · cost · platform
    columns: dict[str, str]          # column → Spark SQL type (ordered)
    pk: tuple[str, ...]
    serve: bool                      # present in Lakebase ``pcc_serving``
    description: str = ""

    def has(self, column: str) -> bool:
        return column in self.columns


def _cols(spec: str) -> dict[str, str]:
    """``"a:STRING b:INT"`` → ordered dict (whitespace separated ``name:TYPE`` pairs)."""
    out: dict[str, str] = {}
    for part in spec.split():
        name, _, typ = part.partition(":")
        out[name] = typ
    return out


_UC_GRANTS = (f"grant_key:{S} securable_type:{S} securable_full_name:{S} catalog_name:{S} schema_name:{S} "
              f"object_name:{S} table_type:{S} grantee:{S} principal_key:{S} grantee_type:{S} privilege:{S} "
              f"is_ownership:{B} inherited_from:{S} grantor:{S} is_sensitive:{B} is_broad_grantee:{B} "
              f"data_sensitivity:{S} is_sandbox:{B} collected_at:{TS}")
_WS_ACLS = (f"acl_key:{S} object_type:{S} object_id:{S} object_name:{S} object_owner:{S} principal_key:{S} "
            f"principal_type:{S} principal_name:{S} permission_level:{S} inherited:{B} inherited_from_object:{S} "
            f"is_sensitive:{B} is_broad_grantee:{B} is_sandbox:{B} collected_at:{TS}")

_SPECS: list[tuple[str, str, str, tuple[str, ...], bool, str]] = [
    # ------------------------------------------------------------------ security
    ("principals", "security",
     f"principal_key:{S} principal_type:{S} scim_id:{S} name:{S} display_name:{S} application_id:{S} active:{B} "
     f"source:{S} entitlements:{S} is_workspace_admin:{B} is_metastore_admin:{B} is_account_admin:{B} group_count:{I} "
     f"direct_grant_count:{I} owned_object_count:{I} privilege_tier:{S} last_activity_at:{TS} dormant_days:{I} "
     f"risk_score:{I} collected_at:{TS}",
     ("principal_key",), True, "one row per identity known to the estate"),
    ("group_members", "security",
     f"group_key:{S} group_name:{S} member_key:{S} member_type:{S} member_name:{S} depth:{I} path:{S} collected_at:{TS}",
     ("group_key", "member_key"), True, "transitive closure of workspace groups"),
    ("uc_grants", "security", _UC_GRANTS, ("grant_key",), True, "every UC privilege row + ownership rows"),
    ("hist_uc_grants", "security", _UC_GRANTS + f" snapshot_id:{S}", ("snapshot_id", "grant_key"), False,
     "uc_grants per snapshot (90 days, warehouse only)"),
    ("workspace_acls", "security", _WS_ACLS, ("acl_key",), True, "workspace object permissions (Permissions API)"),
    ("hist_workspace_acls", "security", _WS_ACLS + f" snapshot_id:{S}", ("snapshot_id", "acl_key"), False,
     "workspace_acls per snapshot (90 days, warehouse only)"),
    ("privileged_identities", "security",
     f"priv_key:{S} principal_key:{S} principal_type:{S} principal_name:{S} privilege_kind:{S} target_type:{S} "
     f"target:{S} source:{S} path:{S} last_activity_at:{TS} dormant_days:{I} granted_at:{TS} granted_by:{S} "
     f"is_sandbox:{B} collected_at:{TS}",
     ("priv_key",), True, "who holds admin-grade power, and how"),
    ("risk_findings", "security",
     f"finding_id:{S} rule_id:{S} category:{S} severity:{S} title:{S} principal_key:{S} principal_type:{S} "
     f"principal_name:{S} securable_type:{S} securable:{S} privilege:{S} permission_path:{S} evidence:{S} "
     f"recommendation:{S} remediation_action:{S} remediation_params:{S} is_sandbox:{B} control_refs:{S} "
     f"first_seen_at:{TS} last_seen_at:{TS} collected_at:{TS}",
     ("finding_id",), True, "rule-based security findings"),
    ("principal_capabilities", "security",
     f"principal_key:{S} principal_type:{S} principal_name:{S} capability:{S} source:{S} collected_at:{TS}",
     ("principal_key", "capability"), True, "input to the app's SoD engine"),
    ("activity", "security",
     f"principal_key:{S} last_activity_at:{TS} last_action:{S} events_30d:{I} active_days_30d:{I} "
     f"last_login_at:{TS} last_query_at:{TS} collected_at:{TS}",
     ("principal_key",), True, "last-seen per principal"),
    ("privilege_events", "security",
     f"event_id:{S} event_time:{TS} workspace_id:{S} service_name:{S} action_name:{S} actor:{S} actor_type:{S} "
     f"target_principal:{S} securable_type:{S} securable:{S} privileges_added:{S} privileges_removed:{S} "
     f"change_kind:{S} is_sensitive:{B} status_code:{I} source_ip:{S} user_agent:{S} request_params:{S} "
     f"is_sandbox:{B} collected_at:{TS}",
     ("event_id",), True, "privilege-relevant audit events (90 days)"),
    ("perm_changes", "security",
     f"change_id:{S} detected_at:{TS} change_type:{S} domain:{S} principal_key:{S} principal_name:{S} "
     f"securable_type:{S} securable:{S} privilege:{S} from_snapshot:{S} to_snapshot:{S} actor:{S} event_time:{TS} "
     f"audit_event_id:{S} is_sensitive:{B} is_sandbox:{B} collected_at:{TS}",
     ("change_id",), True, "snapshot diffs"),
    ("perm_snapshots", "security",
     f"snapshot_id:{S} collected_at:{TS} finished_at:{TS} duration_s:{D} counts:{S} status:{S} notes:{S} "
     f"collected_by:{S}",
     ("snapshot_id",), True, "one row per collect snapshot"),
    ("unused_grants", "security",
     f"grant_key:{S} grantee:{S} principal_key:{S} securable_full_name:{S} privilege:{S} last_used_at:{TS} "
     f"days_unused:{I} collected_at:{TS}",
     ("grant_key",), True, "direct table grants unused for ≥ 90 days"),
    ("sensitive_tables", "security",
     f"table_full_name:{S} catalog_name:{S} schema_name:{S} table_name:{S} classes:{S} pii_columns:{I} "
     f"latest_detected_time:{TS} collected_at:{TS}",
     ("table_full_name",), True, "tables with data-classification hits"),
    # ------------------------------------------------------------------ cost
    ("cost_daily", "cost",
     f"usage_date:{DT} workspace_id:{S} workspace_name:{S} billing_origin_product:{S} sku_name:{S} usage_unit:{S} "
     f"is_serverless:{B} resource_type:{S} resource_id:{S} resource_name:{S} job_id:{S} pipeline_id:{S} "
     f"warehouse_id:{S} cluster_id:{S} endpoint_name:{S} app_name:{S} identity:{S} identity_type:{S} "
     f"tag_business_unit:{S} tag_department:{S} tag_team:{S} tag_environment:{S} tag_project:{S} "
     f"tag_cost_center:{S} usage_quantity:{D} list_cost:{D} billed_cost:{D} discount_cost:{D} collected_at:{TS}",
     ("usage_date", "workspace_id", "sku_name", "resource_id", "identity"), True,
     "90 days, day × workspace × sku × resource × identity"),
    ("cost_hourly", "cost",
     f"usage_hour:{TS} workspace_id:{S} billing_origin_product:{S} billed_cost:{D} list_cost:{D} collected_at:{TS}",
     ("usage_hour", "workspace_id", "billing_origin_product"), True,
     "last 72 h, hour × workspace × product (the contract's 'hour' is the collector's usage_hour column)"),
    ("cost_by_query", "cost",
     f"statement_id:{S} usage_date:{DT} workspace_id:{S} warehouse_id:{S} executed_by:{S} statement_type:{S} "
     f"query_preview:{S} duration_ms:{L} read_bytes:{L} attributed_list_cost:{D} query_tags:{S} collected_at:{TS}",
     ("statement_id",), True, "top statements by attributed (list) cost, 30 days"),
    ("job_cost", "cost",
     f"job_id:{S} workspace_id:{S} job_name:{S} run_as:{S} creator:{S} compute_kind:{S} runs:{I} failed_runs:{I} "
     f"billed_cost:{D} failed_run_cost:{D} avg_duration_min:{D} last_run_at:{TS} is_sandbox:{B} collected_at:{TS}",
     ("job_id", "workspace_id"), True, "30 days per job"),
    ("cost_anomalies", "cost",
     f"anomaly_id:{S} usage_date:{DT} scope_type:{S} scope_key:{S} scope_label:{S} actual_cost:{D} "
     f"expected_cost:{D} mad:{D} z_score:{D} deviation_pct:{D} severity:{S} top_drivers:{S} detected_at:{TS} "
     f"collected_at:{TS}",
     ("anomaly_id",), True, "robust z-score spend anomalies (billed)"),
    ("cost_forecast", "cost",
     f"scope_type:{S} scope_key:{S} forecast_date:{DT} actual_cost:{D} forecast_cost:{D} p10:{D} p90:{D} "
     f"method:{S} month_to_date:{D} projected_month_end:{D} collected_at:{TS}",
     ("scope_type", "scope_key", "forecast_date"), True, "per workspace / product / total"),
    ("compute_inventory", "cost",
     f"resource_key:{S} resource_type:{S} resource_id:{S} resource_name:{S} workspace_id:{S} owner:{S} "
     f"cluster_source:{S} state:{S} node_type:{S} driver_node_type:{S} min_workers:{I} max_workers:{I} "
     f"autotermination_minutes:{I} auto_stop_mins:{I} warehouse_size:{S} dbr_version:{S} is_gpu:{B} tags:{S} "
     f"created_at:{TS} last_state_change_at:{TS} billed_cost_30d:{D} is_sandbox:{B} collected_at:{TS}",
     ("resource_key",), True, "clusters, warehouses, endpoints, pools, apps, Lakebase projects"),
    ("utilization", "cost",
     f"resource_key:{S} resource_type:{S} running_hours:{D} avg_cpu_pct:{D} p95_cpu_pct:{D} avg_mem_pct:{D} "
     f"query_count:{L} idle_running_hours:{D} requests:{L} collected_at:{TS}",
     ("resource_key",), True, "7 days"),
    ("optimization_recs", "cost",
     f"rec_id:{S} rec_type:{S} severity:{S} title:{S} resource_type:{S} resource_id:{S} resource_name:{S} "
     f"workspace_id:{S} owner:{S} evidence:{S} est_monthly_savings:{D} savings_basis:{S} action_type:{S} "
     f"action_params:{S} is_sandbox:{B} first_seen_at:{TS} collected_at:{TS}",
     ("rec_id",), True, "cost optimisation recommendations (savings = estimate)"),
    ("provisioning_events", "cost",
     f"event_id:{S} event_time:{TS} workspace_id:{S} actor:{S} action_name:{S} resource_type:{S} resource_id:{S} "
     f"resource_name:{S} size_label:{S} is_gpu:{B} est_hourly_cost:{D} is_unusual:{B} is_sandbox:{B} "
     f"collected_at:{TS}",
     ("event_id",), True, "30 days of create/edit/start events"),
    ("labor_activity", "cost",
     f"month:{S} principal_key:{S} principal_name:{S} role:{S} active_hours:{D} action_count:{I} collected_at:{TS}",
     ("month", "principal_key", "role"), True, "admin / operations effort (estimate input)"),
    ("workspaces", "cost",
     f"workspace_id:{S} workspace_name:{S} workspace_url:{S} status:{S} is_monitored:{B} is_collector_workspace:{B} "
     f"billed_cost_30d:{D} coverage:{S} collected_at:{TS}",
     ("workspace_id",), True, "monitored + spending workspaces"),
    ("estate_summary", "cost",
     f"workspaces_total:{I} workspaces_with_spend_30d:{I} account_billed_30d:{D} collected_at:{TS}",
     ("collected_at",), True, "account estate counts only (no other workspace names)"),
    ("list_prices", "cost", f"sku_name:{S} cloud:{S} usage_unit:{S} price_usd:{D} collected_at:{TS}",
     ("sku_name",), True, "current list price per sku"),
    # ------------------------------------------------------------------ platform
    ("coverage", "platform",
     f"source_key:{S} domain:{S} label:{S} status:{S} detail:{S} row_count:{L} last_collected_at:{TS} "
     f"integration_required:{S} docs_url:{S} collected_at:{TS}",
     ("source_key",), True, "what is live, partial or not available"),
    ("collector_runs", "platform",
     f"run_id:{S} job_name:{S} task:{S} started_at:{TS} finished_at:{TS} status:{S} rows_written:{S} error:{S} "
     f"snapshot_id:{S} collected_at:{TS}",
     ("run_id",), True, "collector job/task runs"),
    ("sandbox_resources", "platform",
     f"resource_key:{S} resource_type:{S} resource_id:{S} resource_name:{S} created_by:{S} created_at:{TS} "
     f"purpose:{S} collected_at:{TS}",
     ("resource_key",), True, "ownership ledger — the ONLY live-remediation targets"),
    ("app_settings", "platform",
     f"key:{S} value:{S} updated_at:{TS} collected_at:{TS}",
     ("key",), True, "small key/value settings written by setup tasks (genie_space_id, genie_space_title)"),
]


@functools.lru_cache(maxsize=1)
def tables() -> dict[str, TableSpec]:
    return {name: TableSpec(name, domain, _cols(cols), pk, serve, desc) for name, domain, cols, pk, serve, desc in _SPECS}


def spec(table: str) -> TableSpec:
    try:
        return tables()[table]
    except KeyError:
        raise ValueError(f"unknown table {table!r} (not in contracts/data_contract.md / core.catalog)") from None


def serving_tables() -> list[str]:
    return [t for t, s in tables().items() if s.serve]


def history_tables() -> list[str]:
    return [t for t, s in tables().items() if not s.serve]
