"""Effective access (user-centric) and object-centric access — every permission path, on BOTH SQL-backed tiers:
the real Postgres SQL (local PostgreSQL, ``pcc_serving``-shaped tables) and the Python synthetic path, over the same
hand-checkable estate (``security_testkit.custom_estate``)."""
from __future__ import annotations

import pytest

from conftest import PG_BIN, as_user
from security_testkit import ALICE, BOB, SECURITY_TABLES, custom_estate, load_serving, use_estate

VIEWER = "viewer@corp.example"


@pytest.fixture(params=["synthetic", "lakebase"])
def estate(request, monkeypatch):
    """``estate(tables)`` installs the estate on the parametrised tier and pins the reader to it."""
    from backend.core import reader

    def install(tables: dict[str, list[dict]]) -> str:
        full = {t: tables.get(t, []) for t in SECURITY_TABLES}
        use_estate(monkeypatch, full)                    # the fallback tier answers the same estate
        if request.param == "lakebase":
            if PG_BIN is None:
                pytest.skip("no local PostgreSQL binaries")
            handle = request.getfixturevalue("local_lakebase")
            load_serving(handle, full)
            reader.force_tier("lakebase")
        else:
            reader.force_tier("synthetic")
        return request.param

    return install


def _access(client, key: str, **params) -> dict:
    res = client.get(f"/api/security/principals/{key}/access", params=params, headers=as_user(VIEWER))
    assert res.status_code == 200, res.text
    return res.json()


def _by(items: list[dict]) -> dict[tuple, dict]:
    return {(i["domain"], i["securable_type"], i["securable"], i["privilege"]): i for i in items}


def _labels(path: list[dict]) -> list[tuple[str, str]]:
    return [(s["kind"], s["label"]) for s in path]


def test_user_centric_paths(client, estate):
    tier = estate(custom_estate())
    body = _access(client, ALICE)
    assert body["source"] == tier and (tier == "synthetic" or body["degraded_reason"] is None)
    data = body["data"]
    assert data["total"] == 11
    items = data["items"]
    assert items[0]["via"] == "admin" and items[0]["privilege"] == "WORKSPACE_ADMIN"        # admin roles first
    assert _labels(items[0]["path"])[-1] == ("admin", "workspace admin")
    rows = _by(items)
    direct = rows[("uc", "TABLE", "cat1.s1.t1", "SELECT")]
    assert direct["via"] == "direct" and _labels(direct["path"]) == [("principal", "Alice A"),
                                                                     ("grant", "SELECT on TABLE cat1.s1.t1")]
    nested = rows[("uc", "SCHEMA", "cat1.s1", "MODIFY")]
    assert nested["via"] == "group" and nested["holder"] == "GROUP:team-a"
    assert _labels(nested["path"]) == [("principal", "Alice A"), ("group", "team-b"), ("group", "team-a"),
                                       ("grant", "MODIFY on SCHEMA cat1.s1")]
    assert nested["path"][2]["detail"] == "contains team-b"
    inherited = rows[("uc", "TABLE", "cat2.s2.t2", "ALL_PRIVILEGES")]
    assert inherited["via"] == "inherited" and inherited["inherited_from"] == "cat2" and inherited["is_sensitive"]
    assert _labels(inherited["path"]) == [("principal", "Alice A"), ("group", "team-b"),
                                          ("grant", "ALL_PRIVILEGES on CATALOG cat2"), ("inherit", "TABLE cat2.s2.t2")]
    implicit = rows[("uc", "CATALOG", "cat3", "USE_CATALOG")]
    assert implicit["via"] == "group" and implicit["holder"] == "GROUP:account users"
    assert implicit["path"][1]["label"] == "account users" and "implicit" in implicit["path"][1]["detail"]
    assert rows[("uc", "CATALOG", "cat4", "SELECT")]["holder"] == "GROUP:users"           # workspace user → users
    owner = rows[("uc", "CATALOG", "cat5", "OWNER")]
    assert owner["via"] == "owner" and _labels(owner["path"])[-1] == ("owner", "OWNER of CATALOG cat5")
    cluster = rows[("workspace", "cluster", "shared", "CAN_MANAGE")]
    assert cluster["via"] == "group" and cluster["acl_key"] and cluster["grant_key"] is None
    assert rows[("workspace", "job", "nightly", "IS_OWNER")]["via"] == "owner"
    d = rows[("workspace", "directory", "/Shared/x", "CAN_READ")]
    assert d["via"] == "inherited" and _labels(d["path"])[-1] == ("inherit", "directory /Shared/x")
    assert data["facets"]["via"] == {"admin": 1, "direct": 1, "group": 5, "inherited": 2, "owner": 2}
    assert data["facets"]["domain"] == {"uc": 7, "workspace": 4}
    holders = {h["principal_key"]: h for h in data["holders"]}
    assert holders["GROUP:account users"]["implicit"] and not holders["GROUP:team-a"]["implicit"]


def test_account_principal_outside_the_workspace_gets_account_users_only(client, estate):
    estate(custom_estate())
    data = _access(client, BOB)["data"]
    got = {(i["securable"], i["privilege"], i["via"]) for i in data["items"]}
    assert got == {("cat2", "USE_CATALOG", "direct"), ("cat3", "USE_CATALOG", "group")}   # no implicit `users`


def test_group_principal_inherits_parent_groups_not_implicit_ones(client, estate):
    estate(custom_estate())
    data = _access(client, "GROUP:team-b")["data"]
    got = {(i["securable"], i["privilege"], i["via"]) for i in data["items"]}
    assert ("cat2", "ALL_PRIVILEGES", "direct") in got and ("cat2.s2.t2", "ALL_PRIVILEGES", "inherited") in got
    assert ("cat1.s1", "MODIFY", "group") in got and ("shared", "CAN_MANAGE", "group") in got
    assert not any(s in ("cat3", "cat4") for s, _p, _v in got)                             # no implicit groups


def test_filters_paging_and_sort(client, estate):
    estate(custom_estate())
    cat = _access(client, ALICE, securable_type="CATALOG")["data"]
    assert {i["securable"] for i in cat["items"]} == {"cat2", "cat3", "cat4", "cat5"} and cat["total"] == 4
    inh = _access(client, ALICE, via="inherited")["data"]
    assert inh["total"] == 2 and all(i["via"] == "inherited" for i in inh["items"])
    adm = _access(client, ALICE, via="admin")["data"]
    assert adm["total"] == 1 and adm["items"][0]["via"] == "admin"
    q = _access(client, ALICE, q="cat2")["data"]
    assert {i["securable"] for i in q["items"]} == {"cat2", "cat2.s2.t2"}
    sel = _access(client, ALICE, privilege="select")["data"]
    assert {i["securable"] for i in sel["items"]} == {"cat1.s1.t1", "cat4"}
    first = _access(client, ALICE, limit=3, offset=0)["data"]["items"]
    second = _access(client, ALICE, limit=3, offset=3)["data"]["items"]
    everything = _access(client, ALICE, limit=100)["data"]["items"]
    assert [i["securable"] for i in first + second] == [i["securable"] for i in everything[:6]]
    assert first[0]["via"] == "admin" and second[0]["via"] != "admin"
    assert everything[1]["is_sensitive"]                                                    # sensitive rows first
    bad = client.get(f"/api/security/principals/{ALICE}/access", params={"via": "magic"}, headers=as_user(VIEWER))
    assert bad.status_code == 400 and bad.json()["code"] == "invalid_filter"


def test_unknown_principal_is_404(client, estate):
    estate(custom_estate())
    res = client.get("/api/security/principals/USER:nobody@corp.example/access", headers=as_user(VIEWER))
    assert res.status_code == 404 and res.json()["code"] == "principal_not_found"


def test_object_centric_catalog_with_direct_grants_and_expansion(client, estate):
    estate(custom_estate())
    res = client.get("/api/security/securables/access", params={"type": "CATALOG", "name": "cat2"}, headers=as_user(VIEWER))
    assert res.status_code == 200
    d = res.json()["data"]
    assert d["securable"]["found"] and d["securable"]["type"] == "CATALOG"
    assert {(g["grantee"], g["privilege"]) for g in d["direct"]} == {("team-b", "ALL_PRIVILEGES"),
                                                                     ("bob@corp.example", "USE_CATALOG")}
    assert any(o["via"].startswith("admin") and o["of"] == "metastore" for o in d["owners"])   # metastore owner
    ep = d["effective_principals"]
    # alice (via team-b) + bob (direct) + carol (metastore owner = implicit full control)
    assert ep["total_estimate"] == 3 and "expanded" in ep["basis"]
    team_b = next(g for g in ep["groups"] if g["group"] == "team-b")
    assert team_b["members"] == 1 and team_b["privilege"] == "ALL_PRIVILEGES"
    alice = next(u for u in ep["users_sample"] if u["principal_key"] == ALICE)
    assert _labels(alice["path"]) == [("principal", "alice@corp.example"), ("group", "team-b"),
                                      ("grant", "ALL_PRIVILEGES on CATALOG cat2")]


def test_object_centric_table_includes_every_ancestor_grant(client, estate):
    estate(custom_estate())
    d = client.get("/api/security/securables/access", params={"type": "TABLE", "name": "cat2.s2.t2"},
                   headers=as_user(VIEWER)).json()["data"]
    inh = {(g["grantee"], g["privilege"], g["inherited_from"]) for g in d["inherited"]}
    # the collector's inherited row + the ancestor's direct grant to bob (deduplicated, never doubled)
    assert inh == {("team-b", "ALL_PRIVILEGES", "cat2"), ("bob@corp.example", "USE_CATALOG", "cat2")}
    assert d["securable"]["ancestors"] == [{"type": "CATALOG", "name": "cat2"}, {"type": "SCHEMA", "name": "cat2.s2"}]
    assert d["direct"] == []


def test_object_centric_broad_grant_is_an_account_wide_estimate(client, estate):
    estate(custom_estate())
    d = client.get("/api/security/securables/access", params={"type": "CATALOG", "name": "cat3"},
                   headers=as_user(VIEWER)).json()["data"]
    assert [(g["grantee"], g["privilege"]) for g in d["direct"]] == [("account users", "USE_CATALOG")]
    ep = d["effective_principals"]
    assert ep["total_estimate"] == 3 and ep["basis"].startswith("estimate")               # every account principal
    assert ep["groups"][0]["members_basis"].startswith("every account principal")


def test_object_centric_workspace_object(client, estate):
    estate(custom_estate())
    d = client.get("/api/security/securables/access", params={"type": "cluster", "name": "c-1"},
                   headers=as_user(VIEWER)).json()["data"]
    assert d["securable"]["domain"] == "workspace" and d["securable"]["name"] == "shared"
    assert [(g["grantee"], g["privilege"]) for g in d["direct"]] == [("team-a", "CAN_MANAGE")]
    assert d["privileged_holders"][0]["principal_name"] == "admins"                       # implicit CAN_MANAGE
    assert d["effective_principals"]["total_estimate"] == 2                                 # alice (nested) + carol


def test_securables_search(client, estate):
    estate(custom_estate())
    d = client.get("/api/security/securables", params={"q": "cat2"}, headers=as_user(VIEWER)).json()["data"]
    assert [i["securable"] for i in d["items"]] == ["cat2"]                                # inherited rows excluded
    assert d["items"][0]["grant_count"] == 2 and d["items"][0]["sensitive_grant_count"] == 1
    allw = client.get("/api/security/securables", params={"domain": "workspace"}, headers=as_user(VIEWER)).json()["data"]
    assert {i["securable_type"] for i in allw["items"]} == {"cluster", "job"} and \
        next(i for i in allw["items"] if i["securable_type"] == "job")["owner"] == "alice@corp.example"
