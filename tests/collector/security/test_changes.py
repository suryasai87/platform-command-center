"""perm_changes: snapshot diff, audit correlation window (±2 h), target explosion, admin/entitlement keys."""
import datetime as dt
import json

from collector.security import changes as chg
from collector.security import model
from sec_fixtures import estate

UTC = dt.timezone.utc
T_PREV = dt.datetime(2026, 12, 9, 8, 0, tzinfo=UTC)
T_CUR = dt.datetime(2026, 12, 9, 12, 0, tzinfo=UTC)


def src(pk, sec, priv, stype="CATALOG", sensitive=False):
    return {"principal_key": pk, "principal_name": pk.split(":", 1)[1], "securable_type": stype, "securable": sec,
            "privilege": priv, "is_sensitive": sensitive, "is_sandbox": False}


def test_diff_added_removed_and_stable_ids():
    prev = {"k1": src("USER:a@example.com", "main", "SELECT"), "k2": src("GROUP:g", "main", "MODIFY")}
    cur = {"k1": src("USER:a@example.com", "main", "SELECT"), "k3": src("USER:b@example.com", "main", "MANAGE",
                                                                         sensitive=True)}
    out = chg.diff(prev, cur, domain="uc_grant", from_snapshot="20261209080000", to_snapshot="20261209120000",
                   detected_at=T_CUR)
    by = {(c["change_type"], c["principal_key"]) for c in out}
    assert by == {("ADDED", "USER:b@example.com"), ("REMOVED", "GROUP:g")}
    added = [c for c in out if c["change_type"] == "ADDED"][0]
    assert added["is_sensitive"] is True and added["from_snapshot"] == "20261209080000"
    again = chg.diff(prev, cur, domain="uc_grant", from_snapshot="20261209080000", to_snapshot="20261209120000",
                     detected_at=T_CUR)
    assert [c["change_id"] for c in out] == [c["change_id"] for c in again]
    assert chg.diff(cur, cur, domain="uc_grant", from_snapshot="a", to_snapshot="b", detected_at=T_CUR) == []


def resolver():
    _, _, _, d, _ = estate()
    return lambda s: d.resolve(s)[0]


def ev(eid, t, kind, target, sec, **kw):
    return {"event_id": eid, "event_time": t, "change_kind": kind, "target_principal": target, "securable": sec,
            "actor": kw.get("actor", "alice@example.com"), "status_code": kw.get("status_code", 200)}


def test_correlate_inside_window_principal_and_securable_match():
    c = chg.diff({}, {"k": src("USER:bob@example.com", "main", "MANAGE")}, domain="uc_grant",
                 from_snapshot="p", to_snapshot="c", detected_at=T_CUR)
    events = [
        ev("early", T_PREV - dt.timedelta(hours=3), "GRANT", "bob@example.com", "main"),     # outside (−3 h)
        ev("good", T_PREV + dt.timedelta(hours=1), "GRANT", "bob@example.com", "main", actor="carol@example.com"),
        ev("other-sec", T_PREV + dt.timedelta(hours=2), "GRANT", "bob@example.com", "sales"),
        ev("other-user", T_PREV + dt.timedelta(hours=2), "GRANT", "dave@example.com", "main"),
        ev("failed", T_PREV + dt.timedelta(hours=3), "GRANT", "bob@example.com", "main", status_code=403),
        ev("revoke", T_PREV + dt.timedelta(hours=3), "REVOKE", "bob@example.com", "main"),
    ]
    chg.correlate(c, events, from_ts=T_PREV, to_ts=T_CUR, resolve=resolver())
    assert c[0]["audit_event_id"] == "good" and c[0]["actor"] == "carol@example.com"
    assert c[0]["event_time"] == T_PREV + dt.timedelta(hours=1)


def test_correlate_window_edges_plus_minus_two_hours():
    base = {"k": src("USER:bob@example.com", "main", "MANAGE")}
    for offset, expect in ((dt.timedelta(hours=-2), "e"), (dt.timedelta(hours=-2, seconds=-1), None)):
        c = chg.diff({}, base, domain="uc_grant", from_snapshot="p", to_snapshot="c", detected_at=T_CUR)
        chg.correlate(c, [ev("e", T_PREV + offset, "GRANT", "bob@example.com", "main")], from_ts=T_PREV, to_ts=T_CUR,
                      resolve=resolver())
        assert c[0]["audit_event_id"] == expect
    for offset, expect in ((dt.timedelta(hours=2), "e"), (dt.timedelta(hours=2, seconds=1), None)):
        c = chg.diff({}, base, domain="uc_grant", from_snapshot="p", to_snapshot="c", detected_at=T_CUR)
        chg.correlate(c, [ev("e", T_CUR + offset, "GRANT", "bob@example.com", "main")], from_ts=T_PREV, to_ts=T_CUR,
                      resolve=resolver())
        assert c[0]["audit_event_id"] == expect


def test_correlate_removed_uses_revoke_and_latest_event_wins():
    c = chg.diff({"k": src("USER:bob@example.com", "main", "MANAGE")}, {}, domain="uc_grant", from_snapshot="p",
                 to_snapshot="c", detected_at=T_CUR)
    events = [ev("r1", T_PREV + dt.timedelta(minutes=10), "REVOKE", "bob@example.com", "main"),
              ev("r2", T_PREV + dt.timedelta(minutes=50), "REVOKE", "bob@example.com", "main"),
              ev("g", T_PREV + dt.timedelta(minutes=55), "GRANT", "bob@example.com", "main")]
    chg.correlate(c, events, from_ts=T_PREV, to_ts=T_CUR, resolve=resolver())
    assert c[0]["audit_event_id"] == "r2"


def test_correlate_group_membership_and_acl_securable_forms():
    gm = chg.diff({}, {"k": src("USER:bob@example.com", "admins", "MEMBER", stype="GROUP")},
                  domain="group_membership", from_snapshot="p", to_snapshot="c", detected_at=T_CUR)
    chg.correlate(gm, [ev("ga", T_PREV + dt.timedelta(hours=1), "GROUP_ADD", "bob@example.com", "admins")],
                  from_ts=T_PREV, to_ts=T_CUR, resolve=resolver())
    assert gm[0]["audit_event_id"] == "ga"
    acl = chg.diff({}, {"k": src("USER:bob@example.com", "123", "CAN_MANAGE", stype="job")}, domain="workspace_acl",
                   from_snapshot="p", to_snapshot="c", detected_at=T_CUR)
    chg.correlate(acl, [ev("ac", T_PREV + dt.timedelta(hours=1), "ACL_CHANGE", "bob@example.com", "jobs/123")],
                  from_ts=T_PREV, to_ts=T_CUR, resolve=resolver())
    assert acl[0]["audit_event_id"] == "ac"


def test_first_snapshot_correlation_window_uses_to_ts():
    c = chg.diff({}, {"k": src("USER:bob@example.com", "main", "MANAGE")}, domain="uc_grant", from_snapshot=None,
                 to_snapshot="c", detected_at=T_CUR)
    chg.correlate(c, [ev("e", T_CUR - dt.timedelta(hours=1), "GRANT", "bob@example.com", "main")], from_ts=None,
                  to_ts=T_CUR, resolve=resolver())
    assert c[0]["audit_event_id"] == "e"


def test_explode_targets():
    rows = chg.explode_targets([{"event_id": "x", "target_principal": "a@example.com, grp ,"},
                                {"event_id": "y", "target_principal": None}])
    assert [(r["event_id"], r["target_principal"]) for r in rows] == [("x", "a@example.com"), ("x", "grp"),
                                                                       ("y", None)]


def test_admin_and_entitlement_keys_feed_diff():
    prev = [{"principal_key": "USER:a@example.com", "name": "a@example.com", "is_workspace_admin": False,
             "is_metastore_admin": None, "entitlements": json.dumps([{"value": "workspace-access", "via": None}])}]
    cur = [{"principal_key": "USER:a@example.com", "name": "a@example.com", "is_workspace_admin": True,
            "is_metastore_admin": None,
            "entitlements": json.dumps([{"value": "workspace-access", "via": None},
                                        {"value": "allow-cluster-create", "via": None},
                                        {"value": "allow-instance-pool-create", "via": "admins"}])}]
    a = chg.diff(chg.admin_keys(prev, workspace_id="1", metastore_id="m"),
                 chg.admin_keys(cur, workspace_id="1", metastore_id="m"), domain="admin", from_snapshot="p",
                 to_snapshot="c", detected_at=T_CUR)
    assert [(x["change_type"], x["privilege"], x["securable"]) for x in a] == [("ADDED", "WORKSPACE_ADMIN", "1")]
    e = chg.diff(chg.entitlement_keys(prev), chg.entitlement_keys(cur), domain="entitlement", from_snapshot="p",
                 to_snapshot="c", detected_at=T_CUR)
    assert [(x["change_type"], x["privilege"], x["is_sensitive"]) for x in e] == [
        ("ADDED", "allow-cluster-create", True)]       # inherited (via group) entitlements are not diffed per member


def test_securable_matches():
    assert chg.securable_matches("main.crm", "`main`.`crm`")
    assert chg.securable_matches("123", "/jobs/123")
    assert not chg.securable_matches("main", "sales")
    assert not chg.securable_matches(None, "x")
    assert model.sha1("a") == model.sha1("a")
