"""audit_parse + audit_events helpers against real-shaped system.access.audit rows (emails/ids anonymised)."""
import datetime as dt
import json
import os
import sys

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
if SRC not in sys.path:
    sys.path.insert(0, SRC)

import pytest  # noqa: E402

from collector.common import audit_parse as ap  # noqa: E402
from collector.common.audit_parse import ParseContext  # noqa: E402

WS = "<workspace-id>"
T = dt.datetime(2026, 12, 8, 8, 42, 11, tzinfo=dt.timezone.utc)
SP_APP = "0000000b-0000-4000-8000-000000000011"
SANDBOX_SP = "0b7c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"


def ev(service, action, rp, *, actor="user.one@example.com", ws="0", result=None, status=200, eid="e1"):
    return {"event_id": eid, "event_time": T, "workspace_id": ws, "service_name": service, "action_name": action,
            "actor": actor, "request_params": rp, "status_code": status, "result": result, "source_ip": "10.0.0.1",
            "user_agent": "Apache-HttpClient/4.5.14 (Java/17.0.20) Databricks-Service/driver"}


@pytest.fixture
def ctx():
    return ParseContext(catalog="demo_catalog", sandbox_schema="platform_cc_sandbox",
                        sandbox_ids={SANDBOX_SP, "pcc-sandbox-contractor-bot", "pcc-sandbox-ops", "998877"},
                        scim_names={"3212553797283658": "user.one@example.com", "81171001331864": "data-team"},
                        clusters={"1026-144515-sedb9y4w": {"cluster_name": "shared-ml", "worker_node_type": "g5.xlarge",
                                                          "driver_node_type": "g5.xlarge", "worker_count": None,
                                                          "min_autoscale_workers": 2, "max_autoscale_workers": 12,
                                                          "cluster_source": "UI"}},
                        warehouses={"<warehouse-id>": {"warehouse_name": "Serverless Starter Warehouse",
                                                         "warehouse_size": "Small", "warehouse_type": "SERVERLESS",
                                                         "min_clusters": 1, "max_clusters": 2}},
                        node_rates={("i3.xlarge", "ALL_PURPOSE"): 0.65, ("i3.xlarge", "ANY"): 0.65},
                        sql_prices={"SERVERLESS": 0.70, "PRO": 0.55})


# ── Unity Catalog ────────────────────────────────────────────────────────────────────────────────────────────
def test_uc_grant_real_shape(ctx):
    rp = {"securable_type": "TABLE", "omit_permissions_in_response": "true",
          "changes": json.dumps([{"principal": SP_APP, "add": ["SELECT", "MODIFY"]}]),
          "securable_full_name": "demo_catalog.d4u_lb_mirror.fallback_journal", "workspace_id": WS,
          "metastore_id": "<metastore-id>"}
    r = ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)
    assert r["change_kind"] == "GRANT" and r["workspace_id"] == WS and r["actor_type"] == "USER"
    assert r["target_principal"] == SP_APP and r["securable_type"] == "TABLE"
    assert r["securable"] == "demo_catalog.d4u_lb_mirror.fallback_journal"
    assert json.loads(r["privileges_added"]) == ["MODIFY", "SELECT"] and json.loads(r["privileges_removed"]) == []
    assert r["is_sensitive"] is False and r["is_sandbox"] is False
    assert json.loads(r["request_params"])["securable_type"] == "TABLE"


def test_uc_sensitive_grant_and_revoke(ctx):
    rp = {"securable_type": "CATALOG", "securable_full_name": "main",
          "changes": json.dumps([{"principal": "account users", "add": ["ALL PRIVILEGES"]}])}
    r = ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)
    assert r["is_sensitive"] is True and json.loads(r["privileges_added"]) == ["ALL_PRIVILEGES"]
    rp = {"securable_type": "CATALOG", "securable_full_name": "main",
          "changes": json.dumps([{"principal": "account users", "remove": ["MANAGE"]}])}
    r = ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)
    assert r["change_kind"] == "REVOKE" and r["is_sensitive"] is False
    assert json.loads(r["privileges_removed"]) == ["MANAGE"]


def test_uc_modify_sensitive_only_on_catalog(ctx):
    for stype, expected in (("CATALOG", True), ("TABLE", False)):
        rp = {"securable_type": stype, "securable_full_name": "x",
              "changes": json.dumps([{"principal": "g", "add": ["MODIFY"]}])}
        assert ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)["is_sensitive"] is expected


def test_uc_multi_principal_change(ctx):
    rp = {"securable_type": "SCHEMA", "securable_full_name": "c.s",
          "changes": json.dumps([{"principal": "b-group", "add": ["USE_SCHEMA"]},
                                 {"principal": "a@example.com", "add": ["MANAGE"], "remove": ["SELECT"]}])}
    r = ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)
    assert r["target_principal"] == "a@example.com,b-group" and r["change_kind"] == "GRANT" and r["is_sensitive"]


def test_uc_sandbox_classification(ctx):
    rp = {"securable_type": "TABLE", "securable_full_name": "demo_catalog.platform_cc_sandbox.patients_pii_demo",
          "changes": json.dumps([{"principal": SANDBOX_SP, "add": ["MANAGE"]}])}
    r = ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)
    assert r["is_sandbox"] is True and r["is_sensitive"] is True
    rp["securable_full_name"] = "demo_catalog.platform_cc_sandboxed.x"  # prefix lookalike is NOT sandbox
    rp["changes"] = json.dumps([{"principal": "someone", "add": ["SELECT"]}])
    assert ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)["is_sandbox"] is False


def test_uc_owner_change_and_non_owner_update(ctx):
    r = ap.parse_privilege_event(ev("unityCatalog", "updateSchema",
                                    {"etag": "x", "full_name_arg": "cat.sales", "owner": "data-owners"}), ctx)
    assert r["change_kind"] == "OWNER_CHANGE" and r["securable_type"] == "SCHEMA" and r["securable"] == "cat.sales"
    assert r["target_principal"] == "data-owners" and r["is_sensitive"] is True
    assert json.loads(r["privileges_added"]) == ["OWNER"]
    assert ap.parse_privilege_event(ev("unityCatalog", "updateTables",
                                       {"full_name_arg": "c.s.t", "comment": "x"}), ctx) is None


def test_system_catalog_owner_churn_ignored_but_grants_kept(ctx):
    rp = {"full_name_arg": "system.__internal_data_quality_monitoring", "owner": SP_APP, "etag": "x"}
    assert ap.parse_privilege_event(ev("unityCatalog", "updateSchema", rp,
                                       actor="0d63ed9e-c084-4ebe-9605-5a5212bd5477"), ctx) is None
    rp = {"securable_type": "SCHEMA", "securable_full_name": "system.billing",
          "changes": json.dumps([{"principal": "finops", "add": ["SELECT"]}])}
    assert ap.parse_privilege_event(ev("unityCatalog", "updatePermissions", rp), ctx)["change_kind"] == "GRANT"
    assert not ap.is_system_catalog("systems.x") and ap.is_system_catalog("`system`.`lakebase`")


def test_non_privilege_actions_ignored(ctx):
    assert ap.parse_privilege_event(ev("unityCatalog", "getPermissions", {}), ctx) is None
    assert ap.parse_privilege_event(ev("postgres", "getEndpoint", {}), ctx) is None


# ── accounts ─────────────────────────────────────────────────────────────────────────────────────────────────
def test_accounts_group_add_and_admins(ctx):
    rp = {"targetGroupId": "84434077476772", "targetGroupName": "cdr_data_managers",
          "targetUserName": "member.two@example.com", "endpoint": "scim", "targetUserId": "77731549236306"}
    r = ap.parse_privilege_event(ev("accounts", "addPrincipalsToGroup", rp), ctx)
    assert r["change_kind"] == "GROUP_ADD" and r["securable_type"] == "GROUP" and r["securable"] == "cdr_data_managers"
    assert r["target_principal"] == "member.two@example.com" and r["is_sensitive"] is False
    rp["targetGroupName"] = "admins"
    r = ap.parse_privilege_event(ev("accounts", "addPrincipalToGroup", rp, ws=WS), ctx)
    assert r["change_kind"] == "ADMIN_ADD" and r["is_sensitive"] is True
    r = ap.parse_privilege_event(ev("accounts", "removePrincipalsFromGroup", rp), ctx)
    assert r["change_kind"] == "ADMIN_REMOVE" and r["is_sensitive"] is False


def test_accounts_set_admin(ctx):
    r = ap.parse_privilege_event(ev("accounts", "setAdmin", {"targetUserName": "new.admin@example.com"}, ws=WS), ctx)
    assert r["change_kind"] == "ADMIN_ADD" and r["securable_type"] == "WORKSPACE" and r["securable"] == WS
    r = ap.parse_privilege_event(ev("accounts", "setAccountAdmin", {"targetUserName": "x@example.com"}), ctx)
    assert r["change_kind"] == "ADMIN_ADD" and r["securable_type"] == "ACCOUNT" and r["is_sensitive"]


def test_accounts_identity_lifecycle(ctx):
    r = ap.parse_privilege_event(ev("accounts", "add", {"targetUserName": SP_APP, "targetUserId": "78934852137569",
                                                        "endpoint": "DatabricksApps",
                                                        "targetDisplayName": "app-46a7gs some-app"}, ws=WS), ctx)
    assert r["change_kind"] == "IDENTITY_CREATE" and r["securable_type"] == "SERVICE_PRINCIPAL"
    r = ap.parse_privilege_event(ev("accounts", "deactivateUser", {"endpoint": "scim", "targetUserId": "1",
                                                                   "targetUserName": "gone@example.com"}), ctx)
    assert r["change_kind"] == "IDENTITY_DEACTIVATE" and r["securable_type"] == "USER"
    r = ap.parse_privilege_event(ev("accounts", "createGroup", {"targetGroupId": "998877",
                                                                "targetGroupName": "pcc-sandbox-ops"}), ctx)
    assert r["change_kind"] == "IDENTITY_CREATE" and r["is_sandbox"] is True
    r = ap.parse_privilege_event(ev("accounts", "removeGroup", {"targetGroupName": "old-team"},
                                    actor="2301685f-87d8-4a01-9f27-b105951ab400"), ctx)
    assert r["change_kind"] == "IDENTITY_DEACTIVATE" and r["actor_type"] == "SERVICE_PRINCIPAL"


def test_token_create(ctx):
    rp = {"tokenExpirationTime": "1804524253709", "tokenCreatedBy": "3212553797283658",
          "tokenHash": "67e4ffb6fdd0873a94c5acad7b102f204675ce537d3b9e43c1206493e170f060", "userId": "3212553797283658"}
    r = ap.parse_privilege_event(ev("accounts", "generateDbToken", rp, ws=WS), ctx)
    assert r["change_kind"] == "TOKEN_CREATE" and r["target_principal"] == "user.one@example.com"
    assert r["securable_type"] == "TOKEN" and r["securable"] == "67e4ffb6fdd0873a"


# ── workspace ACLs ───────────────────────────────────────────────────────────────────────────────────────────
def test_job_acl_owner_self_not_sensitive(ctx):
    rp = {"shardName": "nvirginia-prod", "resourceId": "<job-id>", "aclChangeResourceName": "",
          "aclPermissionSet": "Owner", "targetUserId": "3212553797283658"}
    r = ap.parse_privilege_event(ev("jobs", "changeJobAcl", rp, ws=WS), ctx)
    assert r["change_kind"] == "ACL_CHANGE" and r["securable_type"] == "JOB" and r["securable"] == "<job-id>"
    assert r["target_principal"] == "user.one@example.com" and json.loads(r["privileges_added"]) == ["OWNER"]
    assert r["is_sensitive"] is False  # the actor granted it to themself


def test_pipeline_acl_manage_to_other_is_sensitive(ctx):
    rp = {"resourceId": "f53cfceb-5edb-4683-8940-2dbe6747969a",
          "aclChangeResourceName": "pipelines/f53cfceb-5edb-4683-8940-2dbe6747969a",
          "aclPermissionSet": "View,Run,Manage,Owner", "targetUserId": "81171001331864"}
    r = ap.parse_privilege_event(ev("deltaPipelines", "changePipelineAcls", rp, ws=WS), ctx)
    assert r["securable_type"] == "PIPELINE" and r["target_principal"] == "data-team" and r["is_sensitive"] is True
    assert json.loads(r["privileges_added"]) == ["VIEW", "RUN", "MANAGE", "OWNER"]


def test_workspace_acl_resource_types_and_unknown_scim(ctx):
    rp = {"resourceId": "1375518413788698", "aclChangeResourceName": "genie/01f1e2d20a571af3b2defd8614a473b4",
          "aclPermissionSet": "View,Run", "targetUserId": "71639225463193"}
    r = ap.parse_privilege_event(ev("workspace", "changeWorkspaceAcl", rp, ws=WS), ctx)
    assert r["securable_type"] == "GENIE_SPACE" and r["target_principal"] == "scim:71639225463193"
    rp = {"resourceId": "894a5bf68aace1ae", "aclChangeResourceName": "endpoints/894a5bf68aace1ae",
          "aclPermissionSet": "Use", "targetUserId": "81171001331864"}
    r = ap.parse_privilege_event(ev("databrickssql", "changeEndpointAcls", rp, ws=WS), ctx)
    assert r["securable_type"] == "SQL_WAREHOUSE"


def test_apps_acl_full_list(ctx):
    acl = [{"user_name": "user.one@example.com", "permission_level": "CAN_MANAGE"},
           {"group_name": "admins", "permission_level": "CAN_MANAGE"},
           {"group_name": "users", "permission_level": "CAN_USE"}]
    rp = {"request_object_type": "apps", "request_object_id": "some-app", "access_control_list": json.dumps(acl)}
    r = ap.parse_privilege_event(ev("apps", "changeAppsAcl", rp, ws=WS), ctx)
    assert r["securable_type"] == "APP" and r["securable"] == "some-app"
    assert r["target_principal"] == "admins,user.one@example.com,users"
    assert r["is_sensitive"] is False  # CAN_MANAGE only for the actor and admins
    acl.append({"service_principal_name": "pcc-sandbox-contractor-bot", "permission_level": "CAN_MANAGE"})
    rp["access_control_list"] = json.dumps(acl)
    r = ap.parse_privilege_event(ev("apps", "changeAppsAcl", rp, ws=WS), ctx)
    assert r["is_sensitive"] is True and r["is_sandbox"] is True


def test_secret_acl_and_lakebase(ctx):
    r = ap.parse_privilege_event(ev("secrets", "putAcl", {"scope": "iko-snowflake", "principal": SP_APP,
                                                          "permission": "READ"}, ws=WS), ctx)
    assert r["securable_type"] == "SECRET_SCOPE" and r["is_sensitive"] is False
    r = ap.parse_privilege_event(ev("secrets", "putAcl", {"scope": "s", "principal": "users",
                                                          "permission": "MANAGE"}, ws=WS), ctx)
    assert r["is_sensitive"] is True
    rp = {"request_object_type": "database-projects", "request_object_id": "some-project",
          "access_control_list": json.dumps([{"service_principal_name": SP_APP, "permission_level": "CAN_MANAGE"}])}
    r = ap.parse_privilege_event(ev("postgres", "changeProjectAcl", rp, ws=WS), ctx)
    assert r["securable_type"] == "LAKEBASE_PROJECT" and r["is_sensitive"] is True
    role = {"spec": {"identity_type": "SERVICE_PRINCIPAL", "auth_method": "LAKEBASE_OAUTH_V1", "postgres_role": SP_APP,
                     "membership_roles": ["DATABRICKS_SUPERUSER"]}}
    r = ap.parse_privilege_event(ev("postgres", "createRole", {"parent": "projects/p/branches/production",
                                                               "role_id": "x", "role": json.dumps(role)}, ws=WS), ctx)
    assert r["change_kind"] == "GRANT" and r["target_principal"] == SP_APP and r["is_sensitive"] is True
    assert json.loads(r["privileges_added"]) == ["LOGIN", "DATABRICKS_SUPERUSER"]


def test_actor_types():
    assert ap.actor_type("a@b.co") == "USER"
    assert ap.actor_type("00000009-0000-4000-8000-000000000009") == "SERVICE_PRINCIPAL"
    assert ap.actor_type("System-User") == "SYSTEM" and ap.actor_type(None) == "SYSTEM"


def test_trim_params_stays_valid_json():
    rp = {f"k{i}": "x" * 3000 for i in range(5)}
    text = ap.trim_params(rp)
    assert len(text) <= ap.MAX_PARAMS_CHARS
    parsed = json.loads(text)
    assert "_trimmed_keys" in parsed or all(v.endswith("(truncated)") for v in parsed.values())


# ── provisioning ─────────────────────────────────────────────────────────────────────────────────────────────
def test_warehouse_create_estimate(ctx):
    rp = {"enable_serverless_compute": "true", "name": "novo-wh", "max_num_clusters": "1",
          "min_num_clusters": "1", "warehouse_type": "PRO", "auto_stop_mins": "5", "cluster_size": "2X-Small"}
    r = ap.parse_provisioning_event(ev("databrickssql", "createWarehouse", rp, ws=WS,
                                       result='{"id":"894a5bf68aace1ae"}'), ctx)
    assert r["resource_type"] == "SQL_WAREHOUSE" and r["resource_id"] == "894a5bf68aace1ae"
    assert r["est_hourly_cost"] == pytest.approx(4 * 0.70) and r["size_label"] == "2X-Small serverless"
    assert r["is_unusual"] is False and r["is_gpu"] is False


def test_warehouse_start_enriched_and_large_unusual(ctx):
    r = ap.parse_provisioning_event(ev("databrickssql", "startWarehouse", {"id": "<warehouse-id>"}, ws=WS), ctx)
    assert r["resource_name"] == "Serverless Starter Warehouse" and r["est_hourly_cost"] == pytest.approx(12 * 0.70)
    assert r["size_label"] == "Small serverless × 1-2 clusters"
    rp = {"name": "big", "cluster_size": "Large", "enable_serverless_compute": "true"}
    assert ap.parse_provisioning_event(ev("databrickssql", "createEndpoint", rp, ws=WS), ctx)["is_unusual"] is True


def test_cluster_events(ctx):
    rp = {"cluster_name": "etl", "node_type_id": "i3.xlarge", "num_workers": "2", "cluster_source": "UI"}
    r = ap.parse_provisioning_event(ev("clusters", "create", rp, ws=WS, result='{"cluster_id":"1209-1-abc"}'), ctx)
    assert r["resource_id"] == "1209-1-abc" and r["size_label"] == "i3.xlarge × 2 workers"
    assert r["est_hourly_cost"] == pytest.approx(3 * 0.65) and r["is_unusual"] is False
    r = ap.parse_provisioning_event(ev("clusters", "start", {"cluster_id": "1026-144515-sedb9y4w"}, ws=WS), ctx)
    assert r["is_gpu"] is True and r["is_unusual"] is True and r["size_label"] == "g5.xlarge × 2-12 workers"
    assert r["est_hourly_cost"] is None  # no observed rate for g5 → unknown, never guessed
    rp = {"cluster_name": "dlt-execution-0df5", "nephos_virtual_worker_size": "NEPHOS_VIRTUAL_WORKER_SIZE_4MEMCPU_MEDIUM"}
    assert ap.parse_provisioning_event(ev("clusters", "create", rp, ws=WS, result='{"cluster_id":"1209-2"}'), ctx) is None
    rp = {"cluster_name": "repos-1602-3h-1", "cluster_creator": "GIT_REPOS_LAUNCHER", "kind": "SERVERLESS_REPL_VM"}
    assert ap.parse_provisioning_event(ev("clusters", "create", rp, ws=WS), ctx) is None
    rp = {"cluster_name": "pool-backed", "instance_pool_id": "0101-pool", "num_workers": "4"}
    r = ap.parse_provisioning_event(ev("clusters", "create", rp, ws=WS, result='{"cluster_id":"1209-3"}'), ctx)
    assert r["size_label"] == "instance pool 0101-pool" and r["est_hourly_cost"] is None
    assert ap.parse_provisioning_event(ev("clusters", "resize", {"cluster_id": "x"}, ws=WS), ctx) is None


def test_apps_and_lakebase_provisioning(ctx):
    app = {"name": "my-app", "resources": []}
    r = ap.parse_provisioning_event(ev("apps", "createApp", {"app": json.dumps(app)}, ws=WS), ctx)
    assert r["resource_type"] == "APP" and r["resource_id"] == "my-app" and r["est_hourly_cost"] is None
    proj = {"spec": {"pg_version": 17, "default_endpoint_settings": {"autoscaling_limit_min_cu": 0.5,
                                                                     "autoscaling_limit_max_cu": 4.0}}}
    r = ap.parse_provisioning_event(ev("postgres", "createProject", {"project_id": "platform-command-center",
                                                                     "project": json.dumps(proj)}, ws=WS), ctx)
    assert r["resource_type"] == "LAKEBASE_PROJECT" and r["size_label"] == "0.5-4.0 CU"


def test_serving_create_gpu(ctx):
    cfg = {"served_entities": [{"entity_name": "m", "workload_type": "GPU_MEDIUM", "workload_size": "Small"}]}
    r = ap.parse_provisioning_event(ev("serverlessRealTimeInference", "createServingEndpoint",
                                       {"name": "ep", "config": json.dumps(cfg)}, ws=WS), ctx)
    assert r["resource_type"] == "SERVING_ENDPOINT" and r["is_gpu"] is True  # live service name on AWS
    r = ap.parse_provisioning_event(ev("servingEndpoints", "createServingEndpoint",
                                       {"name": "ep", "config": json.dumps(cfg)}, ws=WS), ctx)
    assert r["resource_type"] == "SERVING_ENDPOINT" and r["is_gpu"] is True and r["is_unusual"] is True


def test_mark_new_actors():
    rows = [{"actor": "a@x.io", "event_time": T, "is_unusual": False},
            {"actor": "a@x.io", "event_time": T + dt.timedelta(hours=1), "is_unusual": False},
            {"actor": "known@x.io", "event_time": T, "is_unusual": False},
            {"actor": "System-User", "event_time": T, "is_unusual": False}]
    known = {"known@x.io"}
    assert ap.mark_new_actors(rows, known) == 1
    assert [r["is_unusual"] for r in rows] == [True, False, False, False]
    assert "a@x.io" in known


# ── audit_events.py helpers (scan SQL, chunking) ─────────────────────────────────────────────────────────────
def test_scan_sql_applies_the_account_level_trap_filter():
    from collector.security import audit_events as ae

    lo = dt.datetime(2026, 12, 8, 6, 0, tzinfo=dt.timezone.utc)
    q = ae.scan_sql([WS], lo, lo + dt.timedelta(hours=3))
    assert f"workspace_id IN ('0', '{WS}')" in q
    assert f"coalesce(request_params['workspace_id'], workspace_id) IN ('0', '{WS}')" in q
    assert "event_date = DATE'2026-12-08'" in q and "TIMESTAMP'2026-12-08 06:00:00'" in q
    for action in ("updatePermissions", "changeJobAcl", "addPrincipalsToGroup", "createWarehouse", "createApp",
                   "serverlessRealTimeInference", "generateDbToken"):
        assert action in q, action
    assert "^`?system`?([.]|$)" in q
    assert "NOT LIKE 'SERVERLESS%'" in q and "nephos_virtual_worker_size'] IS NULL" in q


def test_day_chunks_split_at_midnight():
    from collector.security import audit_events as ae

    start = dt.datetime(2026, 12, 6, 22, 30, tzinfo=dt.timezone.utc)
    end = dt.datetime(2026, 12, 8, 1, 15, tzinfo=dt.timezone.utc)
    chunks = ae.day_chunks(start, end)
    assert [(a.isoformat(), b.isoformat()) for a, b in chunks] == [
        ("2026-12-06T22:30:00+00:00", "2026-12-07T00:00:00+00:00"),
        ("2026-12-07T00:00:00+00:00", "2026-12-08T00:00:00+00:00"),
        ("2026-12-08T00:00:00+00:00", "2026-12-08T01:15:00+00:00")]
    assert ae.day_chunks(end, end) == []


def test_sql_price_classification_and_size_labels():
    from collector.security import audit_events as ae

    got = ae._classify_sql_prices({"ENTERPRISE_SERVERLESS_SQL_COMPUTE_US_EAST_N_VIRGINIA": 0.7,
                                   "ENTERPRISE_SQL_PRO_COMPUTE_US_EAST_N_VIRGINIA": 0.55,
                                   "ENTERPRISE_SQL_COMPUTE": 0.22, "ENTERPRISE_JOBS_COMPUTE": 0.15})
    assert got == {"SERVERLESS": 0.7, "PRO": 0.55, "CLASSIC": 0.22}
    assert ae._size_label("2X_SMALL") == "2X-Small" and ae._size_label("MEDIUM") == "Medium"
