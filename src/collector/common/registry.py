"""Every `serve: yes` table of contracts/data_contract.md → how load_serving publishes it into Lakebase `pcc_serving`.

    SERVE_TABLES[name] = {"pk": [...], "indexes": [[col, ...], ...], "domain": "security"|"cost"|"platform"}

- "pk": the Postgres PRIMARY KEY (columns must be non-null in gold). Where the contract names no PK, the natural key
  is used only when it is guaranteed unique and non-null; otherwise [] (no constraint) + indexes. load_serving
  de-duplicates on the PK before COPY so a duplicate in gold never aborts a reload.
- "indexes": extra btree indexes for the app's hot filters (principal_key, securable, rule_id, usage_date …).
  Index columns that do not exist in the gold table are skipped (the producing track owns the exact columns).
A test (tests/collector/common/test_registry.py) keeps this in sync with the contract.
"""
from __future__ import annotations

SERVE_TABLES: dict[str, dict] = {
    # ── security ──────────────────────────────────────────────────────────────────────────────────────────────
    "principals": {"domain": "security", "pk": ["principal_key"],
                   "indexes": [["principal_type"], ["privilege_tier"], ["application_id"], ["name"]],
                   # trigram search for the app's global search / pickers (pg_trgm; skipped if unavailable)
                   "trgm_indexes": [["name"], ["display_name"]]},
    "group_members": {"domain": "security", "pk": [],
                      "indexes": [["group_key"], ["member_key"], ["group_name"]]},
    "uc_grants": {"domain": "security", "pk": ["grant_key"],
                  "indexes": [["principal_key"], ["securable_full_name"], ["grantee"], ["catalog_name", "schema_name"],
                              ["privilege"], ["securable_type"], ["securable_type", "securable_full_name"]],
                  "trgm_indexes": [["securable_full_name", "inherited_from IS NULL"]]},
    "workspace_acls": {"domain": "security", "pk": ["acl_key"],
                       "indexes": [["principal_key"], ["object_type", "object_id"], ["permission_level"]]},
    "privileged_identities": {"domain": "security", "pk": ["priv_key"],
                              "indexes": [["principal_key"], ["privilege_kind"]]},
    "risk_findings": {"domain": "security", "pk": ["finding_id"],
                      "indexes": [["rule_id"], ["principal_key"], ["severity"], ["category"], ["securable"]]},
    "principal_capabilities": {"domain": "security", "pk": [],
                               "indexes": [["principal_key"], ["capability"]]},
    "activity": {"domain": "security", "pk": ["principal_key"], "indexes": [["last_activity_at"]]},
    "privilege_events": {"domain": "security", "pk": ["event_id"],
                         "indexes": [["event_time"], ["target_principal"], ["securable"], ["actor"], ["change_kind"],
                                     ["workspace_id"]]},
    "perm_changes": {"domain": "security", "pk": ["change_id"],
                     "indexes": [["principal_key"], ["securable"], ["detected_at"], ["to_snapshot"]]},
    "perm_snapshots": {"domain": "security", "pk": ["snapshot_id"], "indexes": [["collected_at"]]},
    "unused_grants": {"domain": "security", "pk": ["grant_key"], "indexes": [["principal_key"],
                                                                  ["securable_full_name"]]},
    "sensitive_tables": {"domain": "security", "pk": ["table_full_name"],
                         "indexes": [["catalog_name", "schema_name"]]},
    # ── cost ──────────────────────────────────────────────────────────────────────────────────────────────────
    "cost_daily": {"domain": "cost", "pk": [],
                   "indexes": [["usage_date"], ["workspace_id", "usage_date"], ["billing_origin_product"],
                               ["resource_type", "resource_id"], ["identity"], ["job_id"], ["warehouse_id"]]},
    "cost_hourly": {"domain": "cost", "pk": [], "indexes": [["workspace_id"], ["billing_origin_product"]]},
    "cost_by_query": {"domain": "cost", "pk": ["statement_id"],
                      "indexes": [["usage_date"], ["warehouse_id"], ["executed_by"]]},
    "job_cost": {"domain": "cost", "pk": [], "indexes": [["job_id"], ["workspace_id"], ["run_as"]]},
    "cost_anomalies": {"domain": "cost", "pk": ["anomaly_id"],
                       "indexes": [["usage_date"], ["scope_type", "scope_key"], ["severity"]]},
    "cost_forecast": {"domain": "cost", "pk": [], "indexes": [["scope_type", "scope_key", "forecast_date"]]},
    "compute_inventory": {"domain": "cost", "pk": ["resource_key"],
                          "indexes": [["resource_type"], ["workspace_id"], ["owner"]]},
    "utilization": {"domain": "cost", "pk": ["resource_key"], "indexes": [["resource_type"]]},
    "optimization_recs": {"domain": "cost", "pk": ["rec_id"],
                          "indexes": [["rec_type"], ["resource_type", "resource_id"], ["workspace_id"]]},
    "provisioning_events": {"domain": "cost", "pk": ["event_id"],
                            "indexes": [["event_time"], ["actor"], ["resource_type", "resource_id"],
                                        ["workspace_id"]]},
    "labor_activity": {"domain": "cost", "pk": [], "indexes": [["month"], ["principal_key"]]},
    "workspaces": {"domain": "cost", "pk": ["workspace_id"], "indexes": []},
    "estate_summary": {"domain": "cost", "pk": [], "indexes": []},
    "list_prices": {"domain": "cost", "pk": ["sku_name"], "indexes": []},
    # ── platform ──────────────────────────────────────────────────────────────────────────────────────────────
    "coverage": {"domain": "platform", "pk": ["source_key"], "indexes": [["domain"]]},
    "collector_runs": {"domain": "platform", "pk": ["run_id"], "indexes": [["started_at"], ["task"]]},
    "sandbox_resources": {"domain": "platform", "pk": ["resource_key"],
                          "indexes": [["resource_type", "resource_id"], ["resource_name"]]},
    "app_settings": {"domain": "platform", "pk": ["key"], "indexes": []},
}


def resolve_tables(spec: str) -> list[str]:
    """'all' → every registry table (registry order); 'a,b' → those (unknown names raise)."""
    spec = (spec or "all").strip()
    if spec.lower() == "all":
        return list(SERVE_TABLES)
    names = [t.strip() for t in spec.split(",") if t.strip()]
    unknown = [t for t in names if t not in SERVE_TABLES]
    if unknown:
        raise ValueError(f"not in SERVE_TABLES: {unknown}")
    return names
