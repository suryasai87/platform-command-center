"""Shared helpers for the backend-security / admin / platform tests (offline).

* ``load_serving(handle, tables)`` — create ``pcc_serving``-shaped tables (contract columns, Postgres types as the
  collector's ``pg_types`` maps them) in the ``local_lakebase`` serving schema and COPY rows in, so the Lakebase tier
  runs the REAL SQL the endpoints generate.
* ``use_estate(monkeypatch, tables)`` — make the synthetic tier answer a custom estate (same rows on both tiers lets a
  test assert that the Postgres SQL and the Python fixture path agree).
* ``custom_estate()`` — a tiny, hand-checkable estate with every access path: direct, nested group, inherited from a
  catalog, implicit ``account users`` / ``users``, ownership, workspace ACLs, an admin.
"""
from __future__ import annotations

from typing import Any

PG = {"STRING": "text", "BOOLEAN": "boolean", "INT": "integer", "BIGINT": "bigint", "DOUBLE": "double precision",
      "DATE": "date", "TIMESTAMP": "timestamptz"}
SECURITY_TABLES = ("principals", "group_members", "uc_grants", "workspace_acls", "privileged_identities",
                   "risk_findings", "principal_capabilities", "activity", "privilege_events", "perm_changes",
                   "perm_snapshots", "unused_grants", "sensitive_tables", "coverage", "compute_inventory", "job_cost",
                   "sandbox_resources", "estate_summary")
DOMAIN = "corp.example"
TS = "2026-12-08T06:00:00Z"


def load_serving(handle: Any, tables: dict[str, list[dict]]) -> None:
    import psycopg

    from backend.core import catalog, reader

    schema = handle.serving_schema
    with psycopg.connect(handle.conninfo, autocommit=True) as c:
        c.execute(f'CREATE SCHEMA IF NOT EXISTS "{schema}"')
        for t, rows in tables.items():
            spec = catalog.spec(t)
            cols = list(spec.columns)
            c.execute(f'DROP TABLE IF EXISTS "{schema}"."{t}"')
            c.execute(f'CREATE TABLE "{schema}"."{t}" (' + ", ".join(f'"{n}" {PG[ty]}' for n, ty in spec.columns.items()) + ")")
            with c.cursor() as cur:
                with cur.copy(f'COPY "{schema}"."{t}" ({", ".join(chr(34) + n + chr(34) for n in cols)}) FROM STDIN') as cp:
                    for r in rows:
                        cp.write_row([r.get(n) for n in cols])
            c.execute(f'ANALYZE "{schema}"."{t}"')
    reader.invalidate()


def use_estate(monkeypatch: Any, tables: dict[str, list[dict]]) -> None:
    """The synthetic tier answers ``tables`` (other tables: empty)."""
    from backend.core import reader
    from backend.data import fixtures

    store = {k: list(v) for k, v in tables.items()}
    monkeypatch.setattr(fixtures, "rows", lambda t: store.get(t, []))
    monkeypatch.setattr(fixtures, "has", lambda t: True)
    reader.reset()


def fixture_estate(tables: tuple[str, ...] = SECURITY_TABLES) -> dict[str, list[dict]]:
    from backend.data import fixtures

    return {t: [dict(r) for r in fixtures.rows(t)] for t in tables}


def _p(key: str, ptype: str, name: str, *, source: str = "workspace_scim", active: bool | None = True,
       ws_admin: bool = False, ms_admin: bool | None = False, display: str | None = None) -> dict:
    return {"principal_key": key, "principal_type": ptype, "scim_id": None, "name": name, "display_name": display or name,
            "application_id": name if ptype == "SERVICE_PRINCIPAL" else None, "active": active, "source": source,
            "entitlements": "[]", "is_workspace_admin": ws_admin, "is_metastore_admin": ms_admin,
            "is_account_admin": None, "group_count": 0, "direct_grant_count": 0, "owned_object_count": 0,
            "privilege_tier": "admin" if ws_admin else "standard", "last_activity_at": TS, "dormant_days": 0,
            "risk_score": 10, "collected_at": TS}


def _g(securable_type: str, full: str, grantee: str, key: str, gtype: str, priv: str, *, inherited_from: str | None = None,
       own: bool = False, sensitive: bool = False, broad: bool = False) -> dict:
    parts = full.split(".")
    return {"grant_key": f"g-{securable_type}-{full}-{grantee}-{priv}-{inherited_from}", "securable_type": securable_type,
            "securable_full_name": full, "catalog_name": parts[0] if securable_type in ("CATALOG", "SCHEMA", "TABLE") else None,
            "schema_name": parts[1] if len(parts) > 1 and securable_type in ("SCHEMA", "TABLE") else None,
            "object_name": parts[2] if len(parts) > 2 else None, "table_type": "MANAGED" if securable_type == "TABLE" else None,
            "grantee": grantee, "principal_key": key, "grantee_type": gtype, "privilege": priv, "is_ownership": own,
            "inherited_from": inherited_from, "grantor": None, "is_sensitive": sensitive, "is_broad_grantee": broad,
            "data_sensitivity": None, "is_sandbox": False, "collected_at": TS}


def _m(group: str, member_key: str, member_type: str, member_name: str, depth: int, path: list[str]) -> dict:
    import json

    return {"group_key": f"GROUP:{group}", "group_name": group, "member_key": member_key, "member_type": member_type,
            "member_name": member_name, "depth": depth, "path": json.dumps(path), "collected_at": TS}


def _acl(otype: str, oid: str, oname: str, key: str, ptype: str, pname: str, level: str, *, inherited_from: str | None = None) -> dict:
    return {"acl_key": f"a-{otype}-{oid}-{key}-{level}", "object_type": otype, "object_id": oid, "object_name": oname,
            "object_owner": None, "principal_key": key, "principal_type": ptype, "principal_name": pname,
            "permission_level": level, "inherited": inherited_from is not None, "inherited_from_object": inherited_from,
            "is_sensitive": level in ("CAN_MANAGE", "IS_OWNER"), "is_broad_grantee": pname in ("users", "account users"),
            "is_sandbox": False, "collected_at": TS}


ALICE = f"USER:alice@{DOMAIN}"
BOB = f"USER:bob@{DOMAIN}"
CAROL = f"USER:carol@{DOMAIN}"


def custom_estate() -> dict[str, list[dict]]:
    """alice ∈ team-b ⊂ team-a (nested), workspace user, workspace admin via team-a ⊂ admins; bob = account principal
    not assigned to this workspace (uc_grantee_only); carol ∈ team-a directly."""
    alice, bob, carol = f"alice@{DOMAIN}", f"bob@{DOMAIN}", f"carol@{DOMAIN}"
    principals = [
        _p(ALICE, "USER", alice, ws_admin=True, display="Alice A"),
        _p(BOB, "USER", bob, source="uc_grantee_only", active=None, display="Bob B"),
        _p(CAROL, "USER", carol, display="Carol C"),
        _p("GROUP:team-a", "GROUP", "team-a", ws_admin=True),
        _p("GROUP:team-b", "GROUP", "team-b"),
        _p("GROUP:admins", "GROUP", "admins", source="system_group", ws_admin=True),
        _p("GROUP:users", "GROUP", "users", source="system_group"),
        _p("GROUP:account users", "GROUP", "account users", source="system_group"),
    ]
    members = [
        _m("team-b", ALICE, "USER", alice, 1, ["team-b"]),
        _m("team-a", "GROUP:team-b", "GROUP", "team-b", 1, ["team-a"]),
        _m("team-a", ALICE, "USER", alice, 2, ["team-b", "team-a"]),
        _m("team-a", CAROL, "USER", carol, 1, ["team-a"]),
        _m("admins", "GROUP:team-a", "GROUP", "team-a", 1, ["admins"]),
        _m("admins", "GROUP:team-b", "GROUP", "team-b", 2, ["team-a", "admins"]),
        _m("admins", ALICE, "USER", alice, 3, ["team-b", "team-a", "admins"]),
        _m("admins", CAROL, "USER", carol, 2, ["team-a", "admins"]),
    ]
    grants = [
        _g("TABLE", "cat1.s1.t1", alice, ALICE, "USER", "SELECT"),                                   # direct
        _g("SCHEMA", "cat1.s1", "team-a", "GROUP:team-a", "GROUP", "MODIFY"),                        # nested group
        _g("CATALOG", "cat2", "team-b", "GROUP:team-b", "GROUP", "ALL_PRIVILEGES", sensitive=True),  # group, direct on catalog
        _g("TABLE", "cat2.s2.t2", "team-b", "GROUP:team-b", "GROUP", "ALL_PRIVILEGES", inherited_from="cat2",
           sensitive=True),                                                                          # inherited
        _g("CATALOG", "cat3", "account users", "GROUP:account users", "GROUP", "USE_CATALOG", broad=True),  # implicit
        _g("CATALOG", "cat4", "users", "GROUP:users", "GROUP", "SELECT", broad=True),                # implicit (ws users)
        _g("CATALOG", "cat5", alice, ALICE, "USER", "OWNER", own=True, sensitive=True),              # owner
        _g("CATALOG", "cat2", bob, BOB, "USER", "USE_CATALOG"),                                       # bob direct
        _g("METASTORE", "11111111-2222-3333-4444-555555555555", carol, CAROL, "USER", "OWNER", own=True, sensitive=True),
    ]
    acls = [
        _acl("cluster", "c-1", "shared", "GROUP:team-a", "GROUP", "team-a", "CAN_MANAGE"),
        _acl("job", "j-1", "nightly", ALICE, "USER", alice, "IS_OWNER"),
        _acl("directory", "/Shared/x", "/Shared/x", "GROUP:users", "GROUP", "users", "CAN_READ", inherited_from="/Shared"),
    ]
    priv = [{"priv_key": "pk-alice-wsadmin", "principal_key": ALICE, "principal_type": "USER", "principal_name": alice,
             "privilege_kind": "WORKSPACE_ADMIN", "target_type": "WORKSPACE", "target": "1234567890123456",
             "source": "via group team-b", "path": '["alice@corp.example", "group team-b", "group team-a", "group admins", "workspace admin"]',
             "last_activity_at": TS, "dormant_days": 0, "granted_at": None, "granted_by": None, "is_sandbox": False,
             "collected_at": TS}]
    caps = [
        {"principal_key": ALICE, "principal_type": "USER", "principal_name": alice, "capability": "WORKSPACE_ADMIN",
         "source": "alice → group admins → workspace admin", "collected_at": TS},
        {"principal_key": ALICE, "principal_type": "USER", "principal_name": alice, "capability": "PROD_DATA_WRITER",
         "source": "alice → MODIFY on prod_main", "collected_at": TS},
        {"principal_key": CAROL, "principal_type": "USER", "principal_name": carol, "capability": "METASTORE_ADMIN",
         "source": "carol → metastore owner", "collected_at": TS},
        {"principal_key": CAROL, "principal_type": "USER", "principal_name": carol, "capability": "WORKSPACE_ADMIN",
         "source": "carol → group admins", "collected_at": TS},
        {"principal_key": CAROL, "principal_type": "USER", "principal_name": carol, "capability": "WORKSPACE_ADMIN",
         "source": "carol → group team-a → admins", "collected_at": TS},
    ]
    return {"principals": principals, "group_members": members, "uc_grants": grants, "workspace_acls": acls,
            "privileged_identities": priv, "principal_capabilities": caps, "risk_findings": [], "activity": [],
            "privilege_events": [], "perm_changes": [], "perm_snapshots": [], "coverage": []}


def install_roles(monkeypatch: Any, mapping: dict[str, set[str]]) -> None:
    """Effective in-app roles without the store (``core.roles.grants``)."""
    from backend.core import roles

    monkeypatch.setattr(roles, "grants", lambda: {k: set(v) for k, v in mapping.items()})


def audit_rows(handle: Any, action: str | None = None) -> list[tuple]:
    sql = f'SELECT action, actor, subject_type, subject_id, detail FROM "{handle.app_schema}".audit_log'
    rows = handle.query(sql + " ORDER BY seq")
    return [r for r in rows if action is None or r[0] == action]
