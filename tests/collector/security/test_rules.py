"""Risk rules (positive + negative per rule), tiers, risk score, permission paths, finding-id stability, sandbox."""
import datetime as dt
import json

import pytest

from collector.security import model, rules
from sec_fixtures import NOW, SP1, SP_ADMIN, estate

UTC = dt.timezone.utc
WS, MS = "<workspace-id>", "0a1b2c3d-0000"
SBX = "cat.platform_cc_sandbox"


def build(*, metastore_owner=None, users=None, sps=None, groups=None, activity=None, params=None, extra=()):
    if users is None:
        users, sps, groups, _, _ = estate()
    d = model.build_directory(users, sps or [], groups or [])
    for g in extra:
        model.add_discovered(d, g)
    closure = model.group_closure(model.direct_edges(groups or [], d))
    prows, _ = model.principal_rows(d, closure, metastore_owner)
    gm = model.group_member_rows(closure, d)
    prm = params or rules.Params(max_workspace_admins=2, workspace_id=WS, metastore_id=MS, sandbox_prefix=SBX,
                                 broad_group_min=3, now=NOW)
    return rules.Ctx(prows, gm, activity or {}, prm), d


def recent(days):
    return NOW - dt.timedelta(days=days)


def run(fn, ctx, *a, **kw):
    sink = rules.FindingSink(ctx)
    fn(ctx, sink, *a, **kw)
    return list(sink.rows.values())


def uc_kw(**over):
    base = dict(catalog_grants=[], pii_table_grants=[], direct_user_grants=[], metastore_grants=[], orphan_grants=[],
                owner_rows=[], unused=[], sensitive_tables={}, catalog_owners={})
    base.update(over)
    return base


def g(securable_type, name, grantee, principal_key, privilege, *, grantee_type="USER", inherited_from=None,
      broad=False, ownership=False, sensitive=False, catalog=None, schema=None, sandbox=False, pii=None):
    return {"grant_key": model.sha1(securable_type, name, grantee, privilege, inherited_from),
            "securable_type": securable_type, "securable_full_name": name, "catalog_name": catalog,
            "schema_name": schema, "grantee": grantee, "principal_key": principal_key, "grantee_type": grantee_type,
            "privilege": privilege, "is_ownership": ownership, "inherited_from": inherited_from,
            "grantor": "owner@example.com", "is_sensitive": sensitive, "is_broad_grantee": broad,
            "data_sensitivity": pii, "is_sandbox": sandbox}


# ── tiers / score / paths / ids ───────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("flags,tier", [((True, True, True, True), "admin"), ((False, True, True, True), "owner"),
                                        ((False, False, True, True), "manage"),
                                        ((False, False, False, True), "elevated"),
                                        ((False, False, False, False), "standard")])
def test_privilege_tier_precedence(flags, tier):
    assert rules.privilege_tier(*flags) == tier


def test_effective_tier_uses_direct_and_non_broad_groups_only():
    p = {"principal_key": "USER:bob@example.com", "entitlements": "[]"}
    member_of = [{"group_key": "GROUP:platform"}, {"group_key": "GROUP:account users"}]
    broad = {"GROUP:account users", "GROUP:users"}
    hold = {"GROUP:account users": {"owned_object_count": 3, "sensitive": 1}}
    assert rules.effective_tier(p, hold, member_of, broad) == "standard"          # broad group does not lift
    hold["GROUP:platform"] = {"manage": 1}
    assert rules.effective_tier(p, hold, member_of, broad) == "manage"            # via non-broad group
    hold["USER:bob@example.com"] = {"owned_object_count": 1}
    assert rules.effective_tier(p, hold, member_of, broad) == "owner"
    p2 = {"principal_key": "USER:x", "entitlements": json.dumps([{"value": "allow-cluster-create", "via": "g"}])}
    assert rules.effective_tier(p2, {}, [], broad) == "elevated"
    p3 = {"principal_key": "USER:y", "is_workspace_admin": True}
    assert rules.effective_tier(p3, {}, [], broad) == "admin"
    p4 = {"principal_key": "USER:z", "is_metastore_admin": None}               # unknown is not admin
    assert rules.effective_tier(p4, {}, [], broad) == "standard"


def test_risk_score_weights_and_cap():
    assert rules.risk_score(["critical", "high", "low"]) == 63
    assert rules.risk_score(["critical"] * 5) == 100
    assert rules.risk_score([]) == 0


def test_permission_path_user_group_inherited_catalog_grant_table():
    p = {"principal_type": "USER", "name": "bob@example.com", "display_name": "Bob"}
    path = rules.permission_path(p, ["platform", "data-readers"],
                                 grant={"privilege": "SELECT", "securable_type": "CATALOG", "securable": "sales"},
                                 inherited_to="TABLE sales.crm.accounts")
    assert [s["kind"] for s in path] == ["principal", "group", "group", "grant", "inherit"]
    assert path[0]["label"] == "user Bob"
    assert path[1]["label"] == "member of group platform"
    assert path[3]["label"] == "SELECT on CATALOG sales"
    assert path[4]["label"] == "inherited by TABLE sales.crm.accounts"


def test_finding_id_is_stable_and_discriminating():
    a = rules.finding_id("SEC-UC-001", "GROUP:account users", "CATALOG", "main", "ALL_PRIVILEGES")
    assert a == rules.finding_id("SEC-UC-001", "GROUP:account users", "CATALOG", "main", "ALL_PRIVILEGES")
    assert a != rules.finding_id("SEC-UC-001", "GROUP:account users", "CATALOG", "main", "MANAGE")
    assert a != rules.finding_id("SEC-UC-002", "GROUP:account users", "CATALOG", "main", "ALL_PRIVILEGES")


def test_grant_location_from_inherited_from():
    row = g("TABLE", "c.s.t", "x", "USER:x", "SELECT", catalog="c", schema="s", inherited_from="c")
    assert rules.grant_location(row) == ("CATALOG", "c")
    row["inherited_from"] = "c.s"
    assert rules.grant_location(row) == ("SCHEMA", "c.s")
    row["inherited_from"] = None
    assert rules.grant_location(row) == ("TABLE", "c.s.t")


def test_carry_first_seen():
    f = [{"finding_id": "a"}, {"finding_id": "b"}]
    old = dt.datetime(2026, 12, 1, tzinfo=UTC)
    out = rules.carry_first_seen(f, {"a": old}, NOW)
    assert out[0]["first_seen_at"] == old and out[1]["first_seen_at"] == NOW and out[0]["last_seen_at"] == NOW


# ── admin rules ───────────────────────────────────────────────────────────────────────────────────────────────


def test_adm_001_fires_once_above_threshold_and_not_below():
    ctx, _ = build()   # admins = alice, ops-bot, bob, dave = 4 > 2
    f = [x for x in run(rules.rules_admin, ctx) if x["rule_id"] == "SEC-ADM-001"]
    assert len(f) == 1 and f[0]["principal_key"] == "GROUP:admins" and f[0]["securable"] == WS
    ev = json.loads(f[0]["evidence"])
    assert ev["admin_count"] == 4 and len(ev["admins"]) == 4 and ev["service_principals"] == [SP_ADMIN]
    assert f[0]["remediation_action"] == "submit_for_review"
    ctx2, _ = build(params=rules.Params(max_workspace_admins=10, workspace_id=WS, now=NOW))
    assert not [x for x in run(rules.rules_admin, ctx2) if x["rule_id"] == "SEC-ADM-001"]


def test_adm_002_dormant_admin_positive_and_negative():
    act = {"USER:alice@example.com": {"last_activity_at": recent(45)},
           "USER:bob@example.com": {"last_activity_at": recent(2)},
           f"SP:{SP_ADMIN}": {"last_activity_at": recent(1)}}
    ctx, _ = build(activity=act)
    f = {x["principal_key"]: x for x in run(rules.rules_admin, ctx) if x["rule_id"] == "SEC-ADM-002"}
    assert "USER:alice@example.com" in f                       # 45 days
    assert "USER:dave@example.com" in f                        # never seen in window → ≥ window
    assert "USER:bob@example.com" not in f and f"SP:{SP_ADMIN}" not in f
    dave = f["USER:dave@example.com"]
    params = json.loads(dave["remediation_params"])
    assert dave["remediation_action"] == "group_member_remove" and params["group"] == "oncall"
    kinds = [s["kind"] for s in json.loads(dave["permission_path"])]
    assert kinds == ["principal", "group", "group", "group", "admin"]


def test_adm_002_metastore_admin_dormant():
    ctx, _ = build(metastore_owner="carol@example.com", activity={})
    f = [x for x in run(rules.rules_admin, ctx) if x["rule_id"] == "SEC-ADM-002" and x["privilege"] == "METASTORE_ADMIN"]
    assert f == []          # carol is deactivated → not a dormant-admin finding (orphan rules cover her)
    ctx, _ = build(metastore_owner="bob@example.com", activity={})
    f = [x for x in run(rules.rules_admin, ctx) if x["rule_id"] == "SEC-ADM-002" and x["privilege"] == "METASTORE_ADMIN"]
    assert len(f) == 1 and f[0]["securable_type"] == "METASTORE"


def test_adm_003_sp_admin_positive_negative():
    ctx, _ = build()
    f = [x for x in run(rules.rules_admin, ctx) if x["rule_id"] == "SEC-ADM-003"]
    assert [x["principal_key"] for x in f] == [f"SP:{SP_ADMIN}"]
    assert f"SP:{SP1}" not in [x["principal_key"] for x in f]
    assert json.loads(f[0]["remediation_params"]) == {"group": "admins", "principal_key": f"SP:{SP_ADMIN}"}


# ── UC rules ──────────────────────────────────────────────────────────────────────────────────────────────────


def test_uc_001_broad_catalog_all_privileges():
    ctx, _ = build()
    pos = g("CATALOG", "main", "account users", "GROUP:account users", "ALL_PRIVILEGES", grantee_type="GROUP",
            broad=True, catalog="main")
    neg1 = g("CATALOG", "main", "platform", "GROUP:platform", "ALL_PRIVILEGES", grantee_type="GROUP", catalog="main")
    neg2 = g("CATALOG", "main", "account users", "GROUP:account users", "USE_CATALOG", grantee_type="GROUP",
             broad=True, catalog="main")
    f = run(rules.rules_uc, ctx, **uc_kw(catalog_grants=[pos, neg1, neg2]))
    assert len(f) == 1 and f[0]["rule_id"] == "SEC-UC-001" and f[0]["severity"] == "critical"
    p = json.loads(f[0]["remediation_params"])
    assert f[0]["remediation_action"] == "uc_revoke"
    assert p == {"securable_type": "CATALOG", "securable_full_name": "main", "principal": "account users",
                 "privileges": ["ALL_PRIVILEGES"]}


def test_uc_002_pii_readable_by_broad_grantee_aggregated_per_grant_location():
    ctx, _ = build()
    rows = [g("TABLE", f"main.crm.t{i}", "account users", "GROUP:account users", "ALL_PRIVILEGES",
              grantee_type="GROUP", broad=True, catalog="main", schema="crm", inherited_from="main", pii="pii")
            for i in range(3)]
    rows.append(g("TABLE", "main.crm.direct", "users", "GROUP:users", "SELECT", grantee_type="GROUP", broad=True,
                  catalog="main", schema="crm", pii="pii"))
    neg = g("TABLE", "main.crm.t9", "platform", "GROUP:platform", "SELECT", grantee_type="GROUP", catalog="main",
            schema="crm", pii="pii")
    st = {"main.crm.t0": {"classes": json.dumps(["class.email_address"])}}
    f = {x["securable"]: x for x in run(rules.rules_uc, ctx, **uc_kw(pii_table_grants=rows + [neg],
                                                                     sensitive_tables=st))}
    assert set(f) == {"main", "main.crm.direct"}
    agg = f["main"]
    assert agg["securable_type"] == "CATALOG" and agg["severity"] == "critical"
    ev = json.loads(agg["evidence"])
    assert ev["pii_table_count"] == 3 and ev["classes"] == ["class.email_address"]
    assert [s["kind"] for s in json.loads(agg["permission_path"])] == ["principal", "grant", "inherit"]
    assert f["main.crm.direct"]["securable_type"] == "TABLE"


def test_uc_003_direct_user_grant_at_catalog_or_schema():
    ctx, _ = build()
    pos = g("SCHEMA", "main.crm", "bob@example.com", "USER:bob@example.com", "SELECT", catalog="main", schema="crm")
    neg_group = g("SCHEMA", "main.crm", "platform", "GROUP:platform", "SELECT", grantee_type="GROUP")
    neg_table = g("TABLE", "main.crm.t", "bob@example.com", "USER:bob@example.com", "SELECT")
    neg_inh = g("SCHEMA", "main.crm", "bob@example.com", "USER:bob@example.com", "USE_SCHEMA", inherited_from="main")
    f = run(rules.rules_uc, ctx, **uc_kw(direct_user_grants=[pos, neg_group, neg_table, neg_inh]))
    assert [(x["rule_id"], x["securable"], x["privilege"]) for x in f] == [("SEC-UC-003", "main.crm", "SELECT")]


def test_uc_004_sensitive_metastore_privilege():
    ctx, _ = build()
    pos = g("METASTORE", MS, "bob@example.com", "USER:bob@example.com", "CREATE_CATALOG", sensitive=True)
    pos_broad = g("METASTORE", MS, "account users", "GROUP:account users", "CREATE_EXTERNAL_LOCATION",
                  grantee_type="GROUP", sensitive=True, broad=True)
    neg_ns = g("METASTORE", MS, "bob@example.com", "USER:bob@example.com", "USE_MARKETPLACE_ASSETS")
    neg_group = g("METASTORE", MS, "platform", "GROUP:platform", "CREATE_CATALOG", grantee_type="GROUP",
                  sensitive=True)
    f = run(rules.rules_uc, ctx, **uc_kw(metastore_grants=[pos, pos_broad, neg_ns, neg_group]))
    assert sorted((x["principal_key"], x["privilege"]) for x in f) == [
        ("GROUP:account users", "CREATE_EXTERNAL_LOCATION"), ("USER:bob@example.com", "CREATE_CATALOG")]


def test_uc_005_deactivated_or_unknown_holder():
    ctx, _ = build(extra=[""])
    deact = g("TABLE", "main.crm.t", "carol@example.com", "USER:carol@example.com", "SELECT")
    owner = g("SCHEMA", "main.crm", "carol@example.com", "USER:carol@example.com", "OWNER", ownership=True,
              catalog="main", schema="crm")
    unknown = g("TABLE", "main.crm.u", "", "UNKNOWN:", "SELECT", grantee_type="UNKNOWN")
    active = g("TABLE", "main.crm.t", "bob@example.com", "USER:bob@example.com", "SELECT")
    inherited = g("TABLE", "main.crm.t2", "carol@example.com", "USER:carol@example.com", "SELECT",
                  inherited_from="main")
    f = run(rules.rules_uc, ctx, **uc_kw(orphan_grants=[deact, owner, unknown, active, inherited],
                                         catalog_owners={"main": "data-owners"}))
    got = {(x["principal_key"], x["securable"]): x for x in f}
    assert set(got) == {("USER:carol@example.com", "main.crm.t"), ("USER:carol@example.com", "main.crm"),
                        ("UNKNOWN:", "main.crm.u")}
    o = got[("USER:carol@example.com", "main.crm")]
    assert o["remediation_action"] == "uc_transfer_owner"
    assert json.loads(o["remediation_params"])["new_owner"] == "data-owners"


def test_uc_005_skips_databricks_internal_principal():
    ctx, _ = build(extra=["System user"])
    row = g("CATALOG", "system", "System user", "UNKNOWN:System user", "OWNER", ownership=True,
            grantee_type="UNKNOWN")
    assert run(rules.rules_uc, ctx, **uc_kw(orphan_grants=[row])) == []


def test_uc_006_unused_direct_grant():
    ctx, _ = build()
    unused = [{"grant_key": "k1", "grantee": SP1, "principal_key": f"SP:{SP1}",
               "securable_full_name": f"{SBX}.patients_pii_demo", "privilege": "SELECT", "last_used_at": None,
               "days_unused": 90},
              {"grant_key": "k2", "grantee": "bob@example.com", "principal_key": "USER:bob@example.com",
               "securable_full_name": "main.crm.t", "privilege": "SELECT", "last_used_at": recent(40),
               "days_unused": 40}]
    f = run(rules.rules_uc, ctx, **uc_kw(unused=unused))
    assert len(f) == 1 and f[0]["rule_id"] == "SEC-UC-006" and f[0]["severity"] == "low"
    assert f[0]["is_sandbox"] is True                       # sandbox securable → live-remediation target


def test_uc_007_dormant_owner_of_catalog():
    act = {"USER:bob@example.com": {"last_activity_at": recent(3)},
           "USER:alice@example.com": {"last_activity_at": recent(60), "last_uc_activity_at": recent(1)}}
    ctx, _ = build(activity=act)
    rows = [g("CATALOG", "c_dormant", "dave@example.com", "USER:dave@example.com", "OWNER", ownership=True),
            g("CATALOG", "c_active", "bob@example.com", "USER:bob@example.com", "OWNER", ownership=True),
            g("CATALOG", "c_uc_active", "alice@example.com", "USER:alice@example.com", "OWNER", ownership=True),
            g("TABLE", "c.s.t", "dave@example.com", "USER:dave@example.com", "OWNER", ownership=True),
            g("CATALOG", "c_group", "platform", "GROUP:platform", "OWNER", ownership=True, grantee_type="GROUP")]
    f = run(rules.rules_uc, ctx, **uc_kw(owner_rows=rows))
    assert [(x["rule_id"], x["securable"]) for x in f] == [("SEC-UC-007", "c_dormant")]


# ── workspace rules ───────────────────────────────────────────────────────────────────────────────────────────


def acl(object_type, object_id, principal_key, name, level, *, broad=False, inherited=False, sandbox=False):
    return {"object_type": object_type, "object_id": object_id, "object_name": f"{object_type}-{object_id}",
            "principal_key": principal_key, "principal_name": name, "permission_level": level,
            "inherited": inherited, "is_broad_grantee": broad, "is_sandbox": sandbox, "object_owner": None}


def test_ws_001_broad_manage_on_object():
    ctx, _ = build()
    rows = [acl("sql_warehouse", "wh1", "GROUP:users", "users", "CAN_MANAGE", broad=True, sandbox=True),
            acl("job", "1", "GROUP:users", "users", "CAN_VIEW", broad=True),
            acl("job", "2", "GROUP:platform", "platform", "CAN_MANAGE"),
            acl("job", "3", "GROUP:users", "users", "CAN_MANAGE", broad=True, inherited=True)]
    f = [x for x in run(rules.rules_workspace, ctx, rows) if x["rule_id"] == "SEC-WS-001"]
    assert [(x["securable"], x["is_sandbox"]) for x in f] == [("wh1", True)]
    assert json.loads(f[0]["remediation_params"]) == {"object_type": "sql_warehouse", "object_id": "wh1",
                                                      "principal": "users", "permission_level": "CAN_MANAGE"}


def test_ws_002_tokens_for_everyone():
    ctx, _ = build()
    pos = [acl("tokens", "tokens", "GROUP:users", "users", "CAN_USE", broad=True)]
    neg = [acl("tokens", "tokens", "GROUP:platform", "platform", "CAN_MANAGE")]
    f = run(rules.rules_workspace, ctx, pos + neg)
    assert [x["rule_id"] for x in f] == ["SEC-WS-002"] and f[0]["remediation_action"] is None


def test_ws_003_secret_scope_manage_broad_or_too_many():
    ctx, _ = build()
    rows = [acl("secret_scope", "s1", "GROUP:users", "users", "MANAGE", broad=True)]
    rows += [acl("secret_scope", "s2", f"USER:u{i}@example.com", f"u{i}@example.com", "MANAGE") for i in range(6)]
    rows += [acl("secret_scope", "s3", f"USER:u{i}@example.com", f"u{i}@example.com", "MANAGE") for i in range(5)]
    rows += [acl("secret_scope", "s4", "GROUP:users", "users", "READ", broad=True)]
    f = run(rules.rules_workspace, ctx, rows)
    assert sorted(x["securable"] for x in f) == ["s1", "s2"]
    many = [x for x in f if x["securable"] == "s2"][0]
    assert many["principal_key"] is None and json.loads(many["evidence"])["max"] == 5


# ── identity rules ────────────────────────────────────────────────────────────────────────────────────────────


def test_id_001_inactive_sp_holding_grants():
    ctx, _ = build(activity={f"SP:{SP_ADMIN}": {"last_activity_at": recent(5)}})
    hold = {f"SP:{SP1}": {"direct_grant_count": 2, "owned_object_count": 0},
            f"SP:{SP_ADMIN}": {"direct_grant_count": 3, "owned_object_count": 1}}
    f = [x for x in run(rules.rules_identity, ctx, hold) if x["rule_id"] == "SEC-ID-001"]
    assert [x["principal_key"] for x in f] == [f"SP:{SP1}"]
    assert f[0]["remediation_action"] == "identity_suspend"
    ctx2, _ = build(activity={f"SP:{SP1}": {"last_activity_at": None, "last_uc_activity_at": recent(10)}})
    assert not [x for x in run(rules.rules_identity, ctx2, hold) if x["principal_key"] == f"SP:{SP1}"]
    # only platform-managed holdings (e.g. owner of a __databricks_internal_* catalog) → not reported
    managed = {f"SP:{SP1}": {"direct_grant_count": 0, "owned_object_count": 1, "actionable": 0}}
    assert not [x for x in run(rules.rules_identity, ctx, managed) if x["rule_id"] == "SEC-ID-001"]


def test_id_002_empty_group_holding_grants():
    ctx, _ = build()
    hold = {"GROUP:empty-team": {"direct_grant_count": 1}, "GROUP:platform": {"direct_grant_count": 4}}
    f = [x for x in run(rules.rules_identity, ctx, hold) if x["rule_id"] == "SEC-ID-002"]
    assert [x["principal_key"] for x in f] == ["GROUP:empty-team"]
    assert not [x for x in run(rules.rules_identity, ctx, {}) if x["rule_id"] == "SEC-ID-002"]


def test_id_003_users_group_cluster_create():
    users, sps, groups, _, _ = estate()
    groups = [dict(x) for x in groups]
    for x in groups:
        if x["displayName"] == "users":
            x["entitlements"] = [{"value": "allow-cluster-create"}]
    ctx, _ = build(users=users, sps=sps, groups=groups)
    f = [x for x in run(rules.rules_identity, ctx, {}) if x["rule_id"] == "SEC-ID-003"]
    assert len(f) == 1 and f[0]["remediation_action"] == "entitlement_remove"
    ctx2, _ = build()
    assert not [x for x in run(rules.rules_identity, ctx2, {}) if x["rule_id"] == "SEC-ID-003"]


# ── escalation ────────────────────────────────────────────────────────────────────────────────────────────────


def resolver(d):
    return lambda s: d.resolve(s)[0]


def test_esc_001_from_audit_and_diff_positive_negative():
    ctx, d = build()
    events = [
        {"event_id": "e1", "event_time": recent(1), "change_kind": "ADMIN_ADD", "target_principal": "bob@example.com",
         "securable_type": "GROUP", "securable": "admins", "service_name": "accounts",
         "action_name": "addPrincipalToGroup", "actor": "alice@example.com", "status_code": 200},
        {"event_id": "e2", "event_time": recent(20), "change_kind": "ADMIN_ADD", "target_principal": "dave@example.com",
         "securable_type": "WORKSPACE", "securable": WS, "action_name": "setAdmin"},
        {"event_id": "e3", "event_time": recent(1), "change_kind": "ADMIN_ADD", "target_principal": "dave@example.com",
         "securable_type": "WORKSPACE", "securable": WS, "action_name": "setAdmin", "status_code": 403},
    ]
    changes = [{"change_type": "ADDED", "domain": "admin", "principal_key": f"SP:{SP_ADMIN}",
                "privilege": "WORKSPACE_ADMIN", "detected_at": recent(2), "change_id": "c1"},
               {"change_type": "REMOVED", "domain": "admin", "principal_key": "USER:alice@example.com",
                "privilege": "WORKSPACE_ADMIN", "detected_at": recent(1)}]
    f = run(rules.rules_escalation, ctx, changes, events, resolver(d))
    got = sorted((x["rule_id"], x["principal_key"]) for x in f)
    assert got == [("SEC-ESC-001", f"SP:{SP_ADMIN}"), ("SEC-ESC-001", "USER:bob@example.com")]
    assert all(x["severity"] == "critical" for x in f)


def test_esc_002_uc_and_acl_escalations():
    ctx, d = build()
    events = [
        {"event_id": "g1", "event_time": recent(2), "change_kind": "GRANT", "target_principal": "bob@example.com",
         "securable_type": "CATALOG", "securable": "main", "privileges_added": json.dumps(["MANAGE", "USE_CATALOG"])},
        {"event_id": "g2", "event_time": recent(2), "change_kind": "GRANT", "target_principal": "bob@example.com",
         "securable_type": "TABLE", "securable": "main.s.t", "privileges_added": json.dumps(["MANAGE"])},
        {"event_id": "g3", "event_time": recent(2), "change_kind": "GRANT", "target_principal": "bob@example.com",
         "securable_type": "SCHEMA", "securable": "main.s", "privileges_added": json.dumps(["SELECT"])},
        {"event_id": "a1", "event_time": recent(3), "change_kind": "ACL_CHANGE", "target_principal": SP1,
         "securable_type": "JOB", "securable": "123", "privileges_added": json.dumps(["MANAGE"]),
         "service_name": "jobs"},
        {"event_id": "o1", "event_time": recent(1), "change_kind": "OWNER_CHANGE",
         "target_principal": "dave@example.com", "securable_type": "SCHEMA", "securable": "main.s",
         "privileges_added": json.dumps(["OWNER"])},
    ]
    changes = [{"change_type": "ADDED", "domain": "workspace_acl", "principal_key": "USER:bob@example.com",
                "principal_name": "bob@example.com", "securable_type": "sql_warehouse", "securable": "wh1",
                "privilege": "CAN_MANAGE", "detected_at": recent(1)},
               {"change_type": "ADDED", "domain": "uc_grant", "principal_key": "USER:bob@example.com",
                "securable_type": "CATALOG", "securable": "old", "privilege": "ALL_PRIVILEGES",
                "detected_at": recent(30)}]
    f = run(rules.rules_escalation, ctx, changes, events, resolver(d))
    got = sorted((x["principal_key"], x["securable_type"], x["securable"], x["privilege"]) for x in f)
    assert got == [("SP:" + SP1, "job", "123", "CAN_MANAGE"),
                   ("USER:bob@example.com", "CATALOG", "main", "MANAGE"),
                   ("USER:bob@example.com", "sql_warehouse", "wh1", "CAN_MANAGE"),
                   ("USER:dave@example.com", "SCHEMA", "main.s", "OWNER")]
    assert {x["rule_id"] for x in f} == {"SEC-ESC-002"}
    own = [x for x in f if x["privilege"] == "OWNER"][0]
    assert own["remediation_action"] == "uc_transfer_owner"


# ── sandbox flagging ──────────────────────────────────────────────────────────────────────────────────────────


def test_sandbox_flag_by_securable_and_by_principal():
    assert rules.is_sandbox_securable(f"{SBX}.patients_pii_demo", SBX)
    assert rules.is_sandbox_securable(SBX, SBX)
    assert not rules.is_sandbox_securable("cat.platform_cc_sandbox_other.t", SBX)
    assert not rules.is_sandbox_securable("cat.other.t", SBX)
    prm = rules.Params(workspace_id=WS, sandbox_prefix=SBX, sandbox_principals=frozenset({f"SP:{SP1}"}), now=NOW,
                       max_workspace_admins=99)
    ctx, _ = build(params=prm)
    hold = {f"SP:{SP1}": {"direct_grant_count": 1, "owned_object_count": 0}}
    f = [x for x in run(rules.rules_identity, ctx, hold) if x["rule_id"] == "SEC-ID-001"]
    assert f and f[0]["is_sandbox"] is True


# ── privileged identities / capabilities ──────────────────────────────────────────────────────────────────────


def test_privileged_identities_admin_paths_and_group_expansion():
    ctx, _ = build()
    H = rules.Holding
    hold = [H("GROUP:platform", "CATALOG_OWNER", "CATALOG", "main", "OWNER on CATALOG main"),
            H("GROUP:users", "WORKSPACE_OBJECT_MANAGE", "job", "9", "CAN_MANAGE on job x"),
            H("USER:bob@example.com", "MANAGE_GRANT", "SCHEMA", "main.s", "MANAGE on SCHEMA main.s")]
    rows = rules.build_privileged(ctx, hold, {("USER:bob@example.com", "main.s"): {"granted_by": "alice@example.com"}})
    kinds = {(r["principal_key"], r["privilege_kind"], r["source"]) for r in rows}
    assert ("USER:alice@example.com", "WORKSPACE_ADMIN", "direct") in kinds
    assert ("USER:dave@example.com", "WORKSPACE_ADMIN", "via group oncall") in kinds
    # non-broad group → every member
    assert ("USER:bob@example.com", "CATALOG_OWNER", "via group platform") in kinds
    assert ("USER:dave@example.com", "CATALOG_OWNER", "via group oncall") in kinds
    # broad group (users > 3 members) → only members that hold something else; the group row itself always
    assert ("GROUP:users", "WORKSPACE_OBJECT_MANAGE", "direct") in kinds
    assert ("USER:bob@example.com", "WORKSPACE_OBJECT_MANAGE", "via group users") in kinds
    assert ("USER:carol@example.com", "WORKSPACE_OBJECT_MANAGE", "via group users") not in kinds
    bob_m = [r for r in rows if r["principal_key"] == "USER:bob@example.com" and r["privilege_kind"] == "MANAGE_GRANT"]
    assert bob_m[0]["granted_by"] == "alice@example.com"
    dave = [r for r in rows if r["principal_key"] == "USER:dave@example.com" and r["privilege_kind"] == "WORKSPACE_ADMIN"]
    assert json.loads(dave[0]["path"]) == ["dave@example.com", "group oncall", "group platform", "group admins",
                                           "workspace admin"]
    assert len({r["priv_key"] for r in rows}) == len(rows)


def test_capabilities_include_admin_and_expanded_rows():
    ctx, _ = build()
    H = rules.Holding
    caps = [H("GROUP:platform", "JOB_MANAGER", "WORKSPACE", "2 objects", "CAN_MANAGE on job a (+1 more)"),
            H("USER:alice@example.com", "AUDIT_READER", "UC", "1 securable", "SELECT on SCHEMA system.access")]
    rows = rules.build_capabilities(ctx, caps)
    got = {(r["principal_key"], r["capability"]) for r in rows}
    assert {("USER:alice@example.com", "WORKSPACE_ADMIN"), ("USER:alice@example.com", "AUDIT_READER"),
            ("USER:bob@example.com", "JOB_MANAGER"), ("USER:dave@example.com", "JOB_MANAGER")} <= got
    assert all(set(r) == {"principal_key", "principal_type", "principal_name", "capability", "source"} for r in rows)


def test_prod_catalog_regex():
    assert rules.prod_catalog("sales_PROD", r"(?i)prod") and not rules.prod_catalog("dev", r"(?i)prod")


def test_platform_managed_catalogs_are_not_raised_but_counted():
    ctx, _ = build()
    rows = [g("SCHEMA", "__databricks_internal.__dlt_materialization_schema_x", "bob@example.com",
              "USER:bob@example.com", "USE_SCHEMA"),
            g("SCHEMA", "main.crm", "bob@example.com", "USER:bob@example.com", "USE_SCHEMA")]
    sink = rules.FindingSink(ctx)
    rules.rules_uc(ctx, sink, **uc_kw(direct_user_grants=rows))
    assert [f["securable"] for f in sink.rows.values()] == ["main.crm"]
    assert sink.suppressed == {"SEC-UC-003": 1}
    assert rules.is_platform_managed("__DATABRICKS_INTERNAL_catalog_lakeview_1") and not rules.is_platform_managed("x")
