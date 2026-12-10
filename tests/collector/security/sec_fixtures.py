"""Small SCIM-shaped fixtures for the security collector tests (synthetic identities, example.com)."""
import datetime as dt

from collector.security import model

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 9, 12, 0, 0, tzinfo=UTC)
SP1 = "11111111-2222-3333-4444-555555555555"
SP_ADMIN = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def user(i, name, active=True, ents=()):
    return {"id": str(i), "userName": name, "displayName": name.split("@")[0].title(), "active": active,
            "entitlements": [{"value": e} for e in ents]}


def sp(i, app_id, name, active=True, ents=()):
    return {"id": str(i), "applicationId": app_id, "displayName": name, "active": active,
            "entitlements": [{"value": e} for e in ents]}


def group(i, name, members, ents=(), rtype="WorkspaceGroup"):
    return {"id": str(i), "displayName": name, "entitlements": [{"value": e} for e in ents],
            "meta": {"resourceType": rtype},
            "members": [{"value": str(mid), "display": disp, "$ref": f"{kind}/{mid}"} for kind, mid, disp in members]}


def estate():
    users = [user(1, "Alice@Example.com"), user(2, "bob@example.com"), user(3, "carol@example.com", active=False),
             user(4, "dave@example.com", ents=("allow-cluster-create",))]
    sps = [sp(10, SP1, "etl-bot"), sp(11, SP_ADMIN, "ops-bot")]
    groups = [
        group(100, "admins", [("Users", 1, "Alice"), ("ServicePrincipals", 11, "ops-bot"), ("Groups", 102, "platform")],
              ents=("allow-cluster-create",)),
        group(101, "users", [("Users", 1, "a"), ("Users", 2, "b"), ("Users", 3, "c"), ("Users", 4, "d"),
                             ("ServicePrincipals", 10, "etl"), ("ServicePrincipals", 11, "ops")]),
        group(102, "platform", [("Users", 2, "Bob"), ("Groups", 103, "oncall")]),
        group(103, "oncall", [("Users", 4, "Dave"), ("Groups", 102, "platform")]),   # cycle platform ↔ oncall
        group(104, "empty-team", []),
    ]
    d = model.build_directory(users, sps, groups)
    closure = model.group_closure(model.direct_edges(groups, d))
    return users, sps, groups, d, closure
