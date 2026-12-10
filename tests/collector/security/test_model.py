"""Identity model: grantee resolution, group closure (nested + cycles), principals rows, metastore admin flags."""
import json

from collector.security import model
from sec_fixtures import SP1, SP_ADMIN, estate, group, user

# ── principal resolution ──────────────────────────────────────────────────────────────────────────────────────


def test_resolve_email_is_case_insensitive_user():
    _, _, _, d, _ = estate()
    assert d.resolve("ALICE@example.com") == ("USER:alice@example.com", "USER", "workspace_scim")
    assert d.resolve(" bob@example.com ") == ("USER:bob@example.com", "USER", "workspace_scim")


def test_resolve_group_and_system_groups():
    _, _, _, d, _ = estate()
    assert d.resolve("platform") == ("GROUP:platform", "GROUP", "workspace_scim")
    assert d.resolve("admins") == ("GROUP:admins", "GROUP", "system_group")
    # `account users` is account-level: not a workspace SCIM group, still a known system group
    assert d.resolve("account users") == ("GROUP:account users", "GROUP", "system_group")


def test_resolve_sp_application_id():
    _, _, _, d, _ = estate()
    assert d.resolve(SP1.upper()) == (f"SP:{SP1}", "SERVICE_PRINCIPAL", "workspace_scim")


def test_resolve_unknowns_by_form():
    _, _, _, d, _ = estate()
    # account principals not assigned to this workspace → typed by form, source uc_grantee_only
    assert d.resolve("zed@other.org") == ("USER:zed@other.org", "USER", "uc_grantee_only")
    assert d.resolve("0f0f0f0f-1111-2222-3333-444444444444") == (
        "SP:0f0f0f0f-1111-2222-3333-444444444444", "SERVICE_PRINCIPAL", "uc_grantee_only")
    assert d.resolve("_workspace_admins_other_123") == ("GROUP:_workspace_admins_other_123", "GROUP",
                                                        "uc_grantee_only")
    # nothing to go on → UNKNOWN; Databricks-internal principal → UNKNOWN but flagged system
    assert d.resolve("") == ("UNKNOWN:", "UNKNOWN", "uc_grantee_only")
    assert d.resolve(None)[1] == "UNKNOWN"
    assert d.resolve("System user") == ("UNKNOWN:System user", "UNKNOWN", "system_group")


def test_sql_regexes_are_the_python_patterns_and_the_sql_literal_round_trips():
    from collector.common.spark_io import sql_str
    assert model.EMAIL_SQL_RE == model.EMAIL_RE.pattern and model.UUID_SQL_RE == model.UUID_RE.pattern
    backslash = chr(92)
    assert backslash + "s" in model.EMAIL_SQL_RE and backslash * 2 not in model.EMAIL_SQL_RE
    # Spark un-escapes the literal (\\ → \): the SQL literal must carry doubled backslashes
    lit = sql_str(model.EMAIL_SQL_RE)
    assert lit[1:-1].replace(backslash * 2, backslash) == model.EMAIL_RE.pattern
    for s, email, uuid in (("a@b.co", True, False), ("not an email", False, False), (SP1, False, True),
                           ("x@y", False, False)):
        assert bool(model.EMAIL_RE.match(s)) is email
        assert bool(model.UUID_RE.match(s)) is uuid


def test_add_discovered_marks_uc_only_and_unknown_active():
    _, _, _, d, _ = estate()
    k = model.add_discovered(d, "zed@other.org")
    p = d.principals[k]
    assert p["source"] == "uc_grantee_only" and p["active"] is None and p["principal_type"] == "USER"
    g = model.add_discovered(d, "team.sales-all")
    assert d.principals[g]["principal_type"] == "GROUP" and d.principals[g]["active"] is True


# ── group closure ─────────────────────────────────────────────────────────────────────────────────────────────


def _rows(closure, gk):
    return {r["member_key"]: r for r in closure if r["group_key"] == gk}


def test_closure_nested_depth_and_path():
    *_, closure = estate()
    admins = _rows(closure, "GROUP:admins")
    # admins ⊃ platform ⊃ {bob, oncall ⊃ dave}
    assert admins["USER:alice@example.com"]["depth"] == 1 and admins["USER:alice@example.com"]["path"] == ["admins"]
    assert admins["USER:bob@example.com"]["depth"] == 2
    assert admins["USER:bob@example.com"]["path"] == ["platform", "admins"]
    assert admins["USER:dave@example.com"]["depth"] == 3
    assert admins["USER:dave@example.com"]["path"] == ["oncall", "platform", "admins"]
    assert admins["GROUP:platform"]["member_type"] == "GROUP"
    for r in closure:
        assert len(r["path"]) == r["depth"] and r["path"][-1] == r["group_name"]


def test_closure_is_cycle_safe():
    *_, closure = estate()
    platform = _rows(closure, "GROUP:platform")
    oncall = _rows(closure, "GROUP:oncall")
    assert "GROUP:platform" not in platform           # a group never contains itself
    assert "GROUP:oncall" not in oncall
    assert oncall["GROUP:platform"]["depth"] == 1 and oncall["USER:bob@example.com"]["depth"] == 2
    assert platform["USER:dave@example.com"]["path"] == ["oncall", "platform"]


def test_closure_shortest_path_wins():
    groups = [group(1, "A", [("Users", 9, "u"), ("Groups", 2, "B")]), group(2, "B", [("Users", 9, "u")])]
    d = model.build_directory([user(9, "u@example.com")], [], groups)
    closure = model.group_closure(model.direct_edges(groups, d))
    a = _rows(closure, "GROUP:A")
    assert a["USER:u@example.com"]["depth"] == 1          # direct beats via B


def test_member_counts_and_broad_groups():
    *_, closure = estate()
    counts = model.transitive_member_counts(closure)
    assert counts["GROUP:users"] == 6 and counts["GROUP:admins"] == 4   # alice, ops-bot, bob, dave
    assert "GROUP:empty-team" not in counts
    broad = model.broad_group_keys(closure, min_members=5)
    assert broad == {"GROUP:account users", "GROUP:users"}
    assert "GROUP:admins" in model.broad_group_keys(closure, min_members=3)


# ── principals rows ───────────────────────────────────────────────────────────────────────────────────────────


def test_principal_rows_flags_and_entitlements():
    _, _, _, d, closure = estate()
    rows, note = model.principal_rows(d, closure, metastore_owner="platform")
    by = {r["principal_key"]: r for r in rows}
    assert by["USER:alice@example.com"]["is_workspace_admin"] is True
    assert by["USER:dave@example.com"]["is_workspace_admin"] is True       # nested via oncall → platform → admins
    assert by["USER:carol@example.com"]["is_workspace_admin"] is False and by["USER:carol@example.com"]["active"] is False
    assert by[f"SP:{SP_ADMIN}"]["is_workspace_admin"] is True
    assert by["GROUP:admins"]["is_workspace_admin"] is True
    # metastore owner = workspace group platform → expandable: members True, others False
    assert note["expandable"] is True
    assert by["USER:bob@example.com"]["is_metastore_admin"] is True
    assert by["USER:dave@example.com"]["is_metastore_admin"] is True
    assert by["USER:alice@example.com"]["is_metastore_admin"] is False
    # account admin is never guessed
    assert all(r["is_account_admin"] is None for r in rows)
    ents = json.loads(by["USER:alice@example.com"]["entitlements"])
    assert {"value": "allow-cluster-create", "via": "admins"} in ents
    dave = json.loads(by["USER:dave@example.com"]["entitlements"])
    assert {"value": "allow-cluster-create", "via": None} in dave
    assert by["USER:dave@example.com"]["group_count"] == 4      # users, oncall, platform, admins


def test_metastore_owner_account_group_is_unknown_for_others():
    _, _, _, d, closure = estate()
    rows, note = model.principal_rows(d, closure, metastore_owner="metastore_admins")
    by = {r["principal_key"]: r for r in rows}
    assert note["expandable"] is False
    assert by["GROUP:metastore_admins"]["is_metastore_admin"] is True
    assert by["GROUP:metastore_admins"]["source"] == "uc_grantee_only"
    assert by["USER:alice@example.com"]["is_metastore_admin"] is None      # unknown ≠ false


def test_metastore_owner_user():
    _, _, _, d, closure = estate()
    rows, _ = model.principal_rows(d, closure, metastore_owner="bob@example.com")
    by = {r["principal_key"]: r for r in rows}
    assert by["USER:bob@example.com"]["is_metastore_admin"] is True
    assert by["USER:alice@example.com"]["is_metastore_admin"] is False


def test_group_member_rows_and_lookup_rows():
    _, _, _, d, closure = estate()
    gm = model.group_member_rows(closure, d)
    assert all(set(r) == {"group_key", "group_name", "member_key", "member_type", "member_name", "depth", "path"}
               for r in gm)
    bob = [r for r in gm if r["group_key"] == "GROUP:admins" and r["member_key"] == "USER:bob@example.com"][0]
    assert json.loads(bob["path"]) == ["platform", "admins"] and bob["member_name"] == "bob@example.com"
    lk = {r["match_key"]: r for r in model.lookup_rows(d)}
    assert lk["alice@example.com"]["principal_key"] == "USER:alice@example.com"
    assert lk[SP1]["principal_type"] == "SERVICE_PRINCIPAL"


def test_sha1_matches_spark_concat_ws_convention():
    import hashlib
    assert model.sha1("TABLE", "a.b.c", "x", "SELECT", None) == hashlib.sha1(b"TABLE|a.b.c|x|SELECT|").hexdigest()
