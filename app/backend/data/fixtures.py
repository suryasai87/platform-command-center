"""The synthetic tier — a deterministic, obviously fictional estate: **Northwind Health (synthetic)**.

It is (1) the reader's third tier when Lakebase and the warehouse both fail and (2) the offline test fixture. It
covers EVERY ``serve: yes`` table of ``contracts/data_contract.md`` column-for-column (plus ``hist_uc_grants`` /
``hist_workspace_acls``), so every page renders something honest and labelled "Synthetic" when degraded.

Planted stories (so pages and tests have something to find):

* a broad catalog grant — ``account users`` hold ALL_PRIVILEGES on catalog ``northwind_clinical`` (SEC-UC-001) that
  exposes the PII table ``northwind_clinical.patients.encounters`` (SEC-UC-002);
* admin sprawl (12 workspace admins incl. a service principal), a dormant admin, an orphaned grant held by a
  deactivated user, a fresh privilege escalation 2 days ago (SEC-ESC-001) and SoD conflicts;
* the remediation sandbox ledger (``northwind_main.platform_cc_sandbox`` + three ``pcc-sandbox-*`` bots) with the
  planted contractor-bot findings — the live-remediation demo targets;
* 60 days of cost for 3 workspaces with a model-serving GPU spike 5 days before the anchor (critical anomaly), a
  forecast, optimisation recs (estimates) and provisioning events;
* coverage rows saying what a real estate would lack (cloud infra cost, IdP logs, cloud IAM, ITSM …).

Every name is fictional (``*.northwind-health.example`` — the reserved ``.example`` TLD, never a real mailbox).
Everything is anchored to ``PCC_SYNTHETIC_AS_OF`` (default 2026-12-08, 06:00 UTC) and generated with a fixed seed,
so the same settings always produce the same rows.

API: ``rows(table)`` · ``has(table)`` · ``tables()`` · ``as_of()`` · ``COMPANY``.
"""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import json
import random
import uuid
from typing import Any, Callable

COMPANY = "Northwind Health (synthetic)"
DOMAIN = "northwind-health.example"
SEED = 20261208

WS_PROD, WS_ML, WS_CLIN = "7001000000000001", "7001000000000002", "7001000000000003"
WORKSPACES = [
    (WS_PROD, "nwh-prod-analytics", True),
    (WS_ML, "nwh-dev-ml", False),
    (WS_CLIN, "nwh-clinical-research", False),
]
CAT_MAIN, CAT_CLIN, CAT_DEV = "northwind_main", "northwind_clinical", "northwind_dev"
SANDBOX = f"{CAT_MAIN}.platform_cc_sandbox"
METASTORE_ID = "00000000-0000-4000-8000-00000000a11c"
CONTROLS_ACCESS = "SOC 2 CC6.1/CC6.3 · ISO 27001 A.5.15/A.8.2 · NIST 800-53 AC-6 · HIPAA 164.308(a)(4)"
CONTROLS_ADMIN = "SOC 2 CC6.2 · ISO 27001 A.8.2 · NIST 800-53 AC-2/AC-6(5)"
CONTROLS_SOD = "SOC 2 CC6.3 · ISO 27001 A.5.3 · NIST 800-53 AC-5"


# ---------------------------------------------------------------------------------------------- helpers

def _sha1(*parts: Any) -> str:
    return hashlib.sha1("|".join("" if p is None else str(p) for p in parts).encode("utf-8")).hexdigest()


def _uuid(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://{DOMAIN}/{name}"))


def _j(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


class _Clock:
    def __init__(self, as_of: str) -> None:
        d = dt.date.fromisoformat(as_of[:10])
        self.anchor = dt.datetime(d.year, d.month, d.day, 6, 0, 0)
        self.today = d

    def ts(self, days_ago: float = 0, hours: float = 0, minutes: float = 0) -> str:
        t = self.anchor - dt.timedelta(days=days_ago) + dt.timedelta(hours=hours, minutes=minutes)
        return t.replace(microsecond=0).isoformat() + "Z"

    def day(self, days_ago: int) -> str:
        return (self.today - dt.timedelta(days=days_ago)).isoformat()


def _path(*steps: tuple[str, str]) -> str:
    return _j([{"kind": k, "label": label} for k, label in steps])


# ---------------------------------------------------------------------------------------------- the estate

USERS = [
    # (first, last, admin, metastore_admin, active, dormant_days, groups)
    ("ava", "chen", True, True, True, 1, ["platform-ops", "data-engineers"]),
    ("liam", "okafor", True, False, True, 0, ["platform-ops"]),
    ("sofia", "marin", True, False, True, 2, ["platform-ops", "finance-analysts"]),
    ("noah", "lindqvist", True, False, True, 47, ["platform-ops"]),           # dormant admin
    ("mia", "haddad", True, False, True, 3, ["security-team"]),
    ("ethan", "brooks", True, False, True, 5, ["data-engineers"]),
    ("zara", "iyer", True, False, True, 0, ["security-team"]),
    ("lucas", "moreau", True, False, True, 12, ["data-engineers"]),
    ("emma", "novak", True, False, True, 8, ["clinical-research"]),
    ("omar", "farouk", True, False, True, 1, ["data-scientists"]),
    ("chloe", "tanaka", False, False, True, 0, ["data-scientists"]),
    ("mateo", "silva", False, False, True, 4, ["data-scientists"]),
    ("hannah", "weiss", False, False, True, 2, ["finance-analysts"]),
    ("arjun", "patel", False, False, True, 1, ["data-engineers"]),
    ("grace", "kim", False, False, True, 33, ["clinical-research"]),
    ("felix", "berg", False, False, True, 6, ["data-engineers"]),
    ("isla", "murphy", False, False, True, 0, ["clinical-research"]),
    ("jonas", "keller", False, False, True, 95, ["contractors"]),
    ("amara", "nwosu", False, False, True, 2, ["finance-analysts"]),
    ("leo", "rossi", False, False, True, 9, ["data-scientists"]),
    ("nora", "jensen", False, False, True, 14, ["clinical-research"]),
    ("samir", "aziz", False, False, True, 3, ["contractors"]),
    ("yuki", "sato", False, False, True, 1, ["data-engineers"]),
    ("elena", "petrova", False, False, False, None, ["data-engineers"]),      # deactivated, still holds a grant
    ("diego", "ramos", False, False, True, 21, ["finance-analysts"]),
    ("priya", "raman", False, False, True, 0, ["security-team"]),
    ("tom", "walsh", False, False, True, 60, ["contractors"]),
    ("ines", "duarte", False, False, True, 5, ["clinical-research"]),
]
SPS = [
    # (display name, admin, dormant_days, sandbox)
    ("nwh-etl-prod", True, 0, False),                 # an SP in the admins group (SEC-ADM-003)
    ("nwh-ml-training", False, 0, False),
    ("nwh-reporting", False, 1, False),
    ("nwh-legacy-sync", False, 120, False),           # orphaned SP still holding grants (SEC-ID-001)
    ("pcc-sandbox-etl-bot", False, 0, True),
    ("pcc-sandbox-contractor-bot", False, 0, True),
    ("pcc-sandbox-reporting-bot", False, 2, True),
]
GROUPS = [
    # (name, source, parent groups)
    ("admins", "system_group", []),
    ("users", "system_group", []),
    ("account users", "system_group", []),
    ("platform-ops", "workspace_scim", ["admins"]),
    ("security-team", "workspace_scim", ["admins"]),
    ("data-engineers", "workspace_scim", []),
    ("data-scientists", "workspace_scim", []),
    ("finance-analysts", "workspace_scim", []),
    ("clinical-research", "workspace_scim", []),
    ("contractors", "workspace_scim", []),
    ("legacy-bi", "workspace_scim", []),              # empty group that still holds grants (SEC-ID-002)
    ("pcc-sandbox-ops", "workspace_scim", []),
]
DIRECT_ADMINS = {"ethan.brooks", "lucas.moreau", "emma.novak", "omar.farouk"}   # direct members of admins


def _email(first: str, last: str) -> str:
    return f"{first}.{last}@{DOMAIN}"


def _display(first: str, last: str) -> str:
    return f"{first.title()} {last.title()}"


def _ukey(first: str, last: str) -> str:
    return f"USER:{_email(first, last)}"


def _spkey(name: str) -> str:
    return f"SP:{_uuid('sp/' + name)}"


def _gkey(name: str) -> str:
    return f"GROUP:{name}"


@functools.lru_cache(maxsize=4)
def _build(as_of: str) -> dict[str, list[dict]]:
    clock = _Clock(as_of)
    rnd = random.Random(SEED)
    collected = clock.ts(0)
    out: dict[str, list[dict]] = {}

    # ------------------------------------------------------------------ identities
    group_members_direct: dict[str, list[tuple[str, str, str]]] = {g[0]: [] for g in GROUPS}   # group → (key, type, name)
    for first, last, _a, _m, active, _d, groups in USERS:
        key, email = _ukey(first, last), _email(first, last)
        for g in groups:
            group_members_direct[g].append((key, "USER", email))
        if f"{first}.{last}" in DIRECT_ADMINS:
            group_members_direct["admins"].append((key, "USER", email))
        if active:
            group_members_direct["users"].append((key, "USER", email))
    for name, admin, _d, sandbox in SPS:
        if admin:
            group_members_direct["admins"].append((_spkey(name), "SERVICE_PRINCIPAL", _uuid("sp/" + name)))
        if name == "pcc-sandbox-etl-bot":
            group_members_direct["pcc-sandbox-ops"].append((_spkey(name), "SERVICE_PRINCIPAL", _uuid("sp/" + name)))
    for gname, _src, parents in GROUPS:
        for parent in parents:
            group_members_direct[parent].append((_gkey(gname), "GROUP", gname))

    # transitive closure
    gm_rows: list[dict] = []
    for gname in group_members_direct:
        if gname == "account users":
            continue
        seen: set[str] = set()
        stack = [(m, [gname], 1) for m in group_members_direct[gname]]
        while stack:
            (mkey, mtype, mname), path, depth = stack.pop(0)
            if mkey in seen:
                continue
            seen.add(mkey)
            gm_rows.append({"group_key": _gkey(gname), "group_name": gname, "member_key": mkey, "member_type": mtype,
                            "member_name": mname, "depth": depth, "path": _j(list(reversed(path))),
                            "collected_at": collected})
            if mtype == "GROUP":
                for sub in group_members_direct.get(mname, []):
                    stack.append((sub, path + [mname], depth + 1))
    out["group_members"] = gm_rows
    groups_of: dict[str, set[str]] = {}
    for r in gm_rows:
        groups_of.setdefault(r["member_key"], set()).add(r["group_name"])
    admin_keys = {r["member_key"] for r in gm_rows if r["group_name"] == "admins" and r["member_type"] != "GROUP"}

    # ------------------------------------------------------------------ UC grants
    grants: list[dict] = []

    def grant(stype: str, full: str, grantee: str, pkey: str, gtype: str, priv: str, *, inherited_from: str | None = None,
              table_type: str | None = None, grantor: str = _email("ava", "chen"), pii: bool = False) -> None:
        parts = full.split(".") if stype in ("CATALOG", "SCHEMA", "TABLE", "VOLUME", "FUNCTION") else []
        sensitive = priv in {"OWNER", "MANAGE", "ALL_PRIVILEGES", "CREATE_CATALOG", "CREATE_EXTERNAL_LOCATION",
                             "CREATE_STORAGE_CREDENTIAL", "CREATE_CONNECTION", "EXTERNAL_USE_SCHEMA",
                             "EXTERNAL_USE_LOCATION", "WRITE_FILES", "CREATE_SHARE", "CREATE_RECIPIENT"} or (
            priv == "MODIFY" and stype in ("METASTORE", "CATALOG"))
        grants.append({
            "grant_key": _sha1(stype, full, grantee, priv, inherited_from), "securable_type": stype,
            "securable_full_name": full, "catalog_name": parts[0] if parts else None,
            "schema_name": parts[1] if len(parts) > 1 else None, "object_name": parts[2] if len(parts) > 2 else None,
            "table_type": table_type, "grantee": grantee, "principal_key": pkey, "grantee_type": gtype,
            "privilege": priv, "is_ownership": priv == "OWNER", "inherited_from": inherited_from, "grantor": grantor,
            "is_sensitive": sensitive, "is_broad_grantee": grantee in ("account users", "users"),
            "data_sensitivity": "pii" if pii else None, "is_sandbox": full.startswith(SANDBOX),
            "collected_at": collected,
        })

    def g_grant(stype: str, full: str, group: str, priv: str, **kw: Any) -> None:
        grant(stype, full, group, _gkey(group), "GROUP", priv, **kw)

    def u_grant(stype: str, full: str, first: str, last: str, priv: str, **kw: Any) -> None:
        grant(stype, full, _email(first, last), _ukey(first, last), "USER", priv, **kw)

    def sp_grant(stype: str, full: str, sp: str, priv: str, **kw: Any) -> None:
        grant(stype, full, _uuid("sp/" + sp), _spkey(sp), "SERVICE_PRINCIPAL", priv, **kw)

    # metastore
    u_grant("METASTORE", METASTORE_ID, "ava", "chen", "OWNER")
    u_grant("METASTORE", METASTORE_ID, "lucas", "moreau", "CREATE_CATALOG")                       # SEC-UC-004
    g_grant("METASTORE", METASTORE_ID, "platform-ops", "CREATE_EXTERNAL_LOCATION")
    g_grant("METASTORE", METASTORE_ID, "platform-ops", "CREATE_STORAGE_CREDENTIAL")
    sp_grant("METASTORE", METASTORE_ID, "nwh-etl-prod", "CREATE_CATALOG")
    # catalogs: owners + grants
    for cat, owner in ((CAT_MAIN, "platform-ops"), (CAT_CLIN, "clinical-research"), (CAT_DEV, "data-engineers")):
        g_grant("CATALOG", cat, owner, "OWNER")
    u_grant("CATALOG", "northwind_finance", "noah", "lindqvist", "OWNER")                         # dormant owner (SEC-UC-007)
    g_grant("CATALOG", "northwind_finance", "finance-analysts", "USE_CATALOG")
    g_grant("CATALOG", "northwind_finance", "finance-analysts", "SELECT")
    g_grant("CATALOG", CAT_CLIN, "account users", "ALL_PRIVILEGES")                               # SEC-UC-001 (planted)
    g_grant("CATALOG", CAT_CLIN, "account users", "USE_CATALOG")
    g_grant("CATALOG", CAT_MAIN, "users", "USE_CATALOG")
    g_grant("CATALOG", CAT_MAIN, "data-engineers", "USE_CATALOG")
    g_grant("CATALOG", CAT_MAIN, "data-engineers", "MODIFY")
    g_grant("CATALOG", CAT_DEV, "data-scientists", "ALL_PRIVILEGES")
    u_grant("CATALOG", CAT_MAIN, "jonas", "keller", "SELECT")                                     # SEC-UC-003 (direct user)
    u_grant("SCHEMA", f"{CAT_MAIN}.finance", "diego", "ramos", "MODIFY")                          # SEC-UC-003
    u_grant("CATALOG", CAT_CLIN, "elena", "petrova", "USE_CATALOG")                               # SEC-UC-005 (deactivated)
    u_grant("SCHEMA", f"{CAT_CLIN}.patients", "elena", "petrova", "SELECT")
    sp_grant("CATALOG", CAT_MAIN, "nwh-etl-prod", "MANAGE")
    sp_grant("CATALOG", CAT_MAIN, "nwh-legacy-sync", "SELECT")                                    # orphaned SP
    g_grant("CATALOG", CAT_DEV, "legacy-bi", "SELECT")                                            # empty group
    grant("CATALOG", CAT_DEV, "retired-analytics-svc", "UNKNOWN:retired-analytics-svc", "UNKNOWN", "SELECT")  # unresolvable
    # schemas + tables
    schemas = {
        CAT_MAIN: {"finance": ["gl_postings", "ap_invoices", "cost_centers"], "ops": ["site_kpis", "staffing_daily"],
                   "platform_cc_sandbox": ["patients_pii_demo", "finance_ledger_demo", "ops_metrics_demo"]},
        CAT_CLIN: {"patients": ["encounters", "demographics", "lab_results"], "trials": ["enrolment", "visits"]},
        CAT_DEV: {"sandbox": ["feature_store_v2", "scratch_notes"]},
    }
    pii_tables = {f"{CAT_CLIN}.patients.encounters", f"{CAT_CLIN}.patients.demographics",
                  f"{CAT_CLIN}.patients.lab_results", f"{SANDBOX}.patients_pii_demo"}
    for cat, sch in schemas.items():
        for s_name, tabs in sch.items():
            full_s = f"{cat}.{s_name}"
            owner = "platform-ops" if cat == CAT_MAIN else ("clinical-research" if cat == CAT_CLIN else "data-engineers")
            g_grant("SCHEMA", full_s, owner, "OWNER")
            if cat == CAT_CLIN:
                g_grant("SCHEMA", full_s, "account users", "ALL_PRIVILEGES", inherited_from=CAT_CLIN)
            if cat == CAT_DEV:
                g_grant("SCHEMA", full_s, "data-scientists", "ALL_PRIVILEGES", inherited_from=CAT_DEV)
            for t in tabs:
                full_t = f"{full_s}.{t}"
                pii = full_t in pii_tables
                g_grant("TABLE", full_t, owner, "OWNER", table_type="MANAGED", pii=pii)
                if cat == CAT_CLIN:
                    g_grant("TABLE", full_t, "account users", "ALL_PRIVILEGES", inherited_from=CAT_CLIN,
                            table_type="MANAGED", pii=pii)
                    g_grant("TABLE", full_t, "clinical-research", "SELECT", table_type="MANAGED", pii=pii)
                elif cat == CAT_MAIN and s_name == "finance":
                    g_grant("TABLE", full_t, "finance-analysts", "SELECT", table_type="MANAGED")
                    g_grant("TABLE", full_t, "data-engineers", "MODIFY", inherited_from=CAT_MAIN, table_type="MANAGED")
                elif cat == CAT_MAIN and s_name == "ops":
                    g_grant("TABLE", full_t, "users", "SELECT", table_type="VIEW" if t == "site_kpis" else "MANAGED")
                elif cat == CAT_DEV:
                    g_grant("TABLE", full_t, "data-scientists", "ALL_PRIVILEGES", inherited_from=CAT_DEV,
                            table_type="MANAGED")
    # direct table grants (some unused → SEC-UC-006)
    u_grant("TABLE", f"{CAT_MAIN}.finance.gl_postings", "hannah", "weiss", "SELECT", table_type="MANAGED")
    u_grant("TABLE", f"{CAT_MAIN}.finance.ap_invoices", "amara", "nwosu", "SELECT", table_type="MANAGED")
    u_grant("TABLE", f"{CAT_MAIN}.ops.staffing_daily", "tom", "walsh", "SELECT", table_type="MANAGED")
    u_grant("TABLE", f"{CAT_CLIN}.trials.visits", "grace", "kim", "MODIFY", table_type="MANAGED")
    sp_grant("TABLE", f"{CAT_MAIN}.ops.site_kpis", "nwh-reporting", "SELECT", table_type="VIEW")
    # the sandbox (contracts/actions.md)
    sp_grant("TABLE", f"{SANDBOX}.finance_ledger_demo", "pcc-sandbox-etl-bot", "MODIFY", table_type="MANAGED")
    sp_grant("TABLE", f"{SANDBOX}.finance_ledger_demo", "pcc-sandbox-etl-bot", "SELECT", table_type="MANAGED")
    sp_grant("TABLE", f"{SANDBOX}.ops_metrics_demo", "pcc-sandbox-reporting-bot", "SELECT", table_type="MANAGED")
    sp_grant("TABLE", f"{SANDBOX}.patients_pii_demo", "pcc-sandbox-contractor-bot", "SELECT", table_type="MANAGED", pii=True)
    # a volume + external location
    g_grant("VOLUME", f"{CAT_CLIN}.trials.raw_pdfs", "clinical-research", "READ_VOLUME")
    g_grant("EXTERNAL_LOCATION", "nwh-landing-s3", "platform-ops", "OWNER")
    g_grant("EXTERNAL_LOCATION", "nwh-landing-s3", "data-engineers", "READ_FILES")
    u_grant("EXTERNAL_LOCATION", "nwh-landing-s3", "samir", "aziz", "WRITE_FILES")
    g_grant("STORAGE_CREDENTIAL", "nwh-landing-role", "platform-ops", "OWNER")
    out["uc_grants"] = grants

    # ------------------------------------------------------------------ workspace ACLs
    acls: list[dict] = []

    def acl(otype: str, oid: str, oname: str, owner: str, pkey: str, ptype: str, pname: str, level: str, *,
            inherited_from: str | None = None, sandbox: bool = False) -> None:
        sensitive = level in ("CAN_MANAGE", "IS_OWNER", "MANAGE") or otype in ("tokens", "passwords")
        acls.append({"acl_key": _sha1(otype, oid, pkey, level, inherited_from), "object_type": otype, "object_id": oid,
                     "object_name": oname, "object_owner": owner, "principal_key": pkey, "principal_type": ptype,
                     "principal_name": pname, "permission_level": level, "inherited": inherited_from is not None,
                     "inherited_from_object": inherited_from, "is_sensitive": sensitive,
                     "is_broad_grantee": pname in ("users", "account users"), "is_sandbox": sandbox,
                     "collected_at": collected})

    ava, liam = _email("ava", "chen"), _email("liam", "okafor")
    acl("cluster", "1208-061500-nwhshared", "shared-analytics", ava, _gkey("users"), "GROUP", "users", "CAN_MANAGE")  # SEC-WS-001
    acl("cluster", "1208-061500-nwhshared", "shared-analytics", ava, _ukey("ava", "chen"), "USER", ava, "IS_OWNER")
    acl("cluster", "1121-091200-gpudev", "gpu-dev-a100", _email("omar", "farouk"), _gkey("data-scientists"), "GROUP",
        "data-scientists", "CAN_RESTART")
    acl("sql_warehouse", "a1b2c3d4e5f60001", "nwh-bi-warehouse", liam, _gkey("users"), "GROUP", "users", "CAN_USE")
    acl("sql_warehouse", "a1b2c3d4e5f60001", "nwh-bi-warehouse", liam, _gkey("platform-ops"), "GROUP", "platform-ops", "CAN_MANAGE")
    acl("sql_warehouse", "a1b2c3d4e5f6sbx1", "platform-command-center-sandbox-wh", ava, _spkey("pcc-sandbox-contractor-bot"),
        "SERVICE_PRINCIPAL", _uuid("sp/pcc-sandbox-contractor-bot"), "CAN_MANAGE", sandbox=True)
    acl("job", "880011223344", "nightly-claims-load", _email("ethan", "brooks"), _spkey("nwh-etl-prod"),
        "SERVICE_PRINCIPAL", _uuid("sp/nwh-etl-prod"), "IS_OWNER")
    acl("job", "880011223344", "nightly-claims-load", _email("ethan", "brooks"), _gkey("data-engineers"), "GROUP",
        "data-engineers", "CAN_MANAGE_RUN")
    acl("job", "880011229999", "pcc-sandbox-nightly", ava, _spkey("pcc-sandbox-etl-bot"), "SERVICE_PRINCIPAL",
        _uuid("sp/pcc-sandbox-etl-bot"), "CAN_MANAGE", sandbox=True)
    acl("secret_scope", "nwh-etl-secrets", "nwh-etl-secrets", ava, _gkey("data-engineers"), "GROUP", "data-engineers", "MANAGE")
    acl("secret_scope", "nwh-etl-secrets", "nwh-etl-secrets", ava, _gkey("contractors"), "GROUP", "contractors", "READ")
    acl("tokens", "tokens", "Personal access tokens", "", _gkey("users"), "GROUP", "users", "CAN_USE")                  # SEC-WS-002
    acl("serving_endpoint", "ep-claims-triage", "claims-triage-llm", _email("omar", "farouk"), _gkey("users"), "GROUP",
        "users", "CAN_QUERY")
    acl("directory", "/Shared", "/Shared", "", _gkey("users"), "GROUP", "users", "CAN_MANAGE")
    acl("directory", "/Shared/finance", "/Shared/finance", "", _gkey("users"), "GROUP", "users", "CAN_MANAGE",
        inherited_from="/Shared")
    acl("app", "nwh-claims-portal", "nwh-claims-portal", _email("sofia", "marin"), _gkey("finance-analysts"), "GROUP",
        "finance-analysts", "CAN_USE")
    acl("lakebase_project", "nwh-ops-store", "nwh-ops-store", liam, _gkey("platform-ops"), "GROUP", "platform-ops", "CAN_MANAGE")
    acl("cluster_policy", "D0A1B2C3D4E5F601", "Personal compute", "", _gkey("users"), "GROUP", "users", "CAN_USE")
    out["workspace_acls"] = acls

    # ------------------------------------------------------------------ principals + activity
    direct_count: dict[str, int] = {}
    owned_count: dict[str, int] = {}
    for g in grants:
        if g["is_ownership"]:
            owned_count[g["principal_key"]] = owned_count.get(g["principal_key"], 0) + 1
        elif g["inherited_from"] is None:
            direct_count[g["principal_key"]] = direct_count.get(g["principal_key"], 0) + 1
    for a in acls:
        if a["permission_level"] == "IS_OWNER":
            owned_count[a["principal_key"]] = owned_count.get(a["principal_key"], 0) + 1
        elif not a["inherited"]:
            direct_count[a["principal_key"]] = direct_count.get(a["principal_key"], 0) + 1
    manage_keys = {g["principal_key"] for g in grants if g["privilege"] in ("MANAGE", "ALL_PRIVILEGES") and not g["inherited_from"]}

    def tier(key: str, ms_admin: bool = False) -> str:
        if key in admin_keys or ms_admin:
            return "admin"
        if owned_count.get(key):
            return "owner"
        if key in manage_keys:
            return "manage"
        if direct_count.get(key, 0) >= 2:
            return "elevated"
        return "standard"

    principals: list[dict] = []
    activity: list[dict] = []
    risk = {_ukey("noah", "lindqvist"): 70, _ukey("lucas", "moreau"): 55, _ukey("elena", "petrova"): 60,
            _spkey("nwh-etl-prod"): 65, _gkey("account users"): 95, _gkey("users"): 80, _ukey("jonas", "keller"): 45,
            _spkey("pcc-sandbox-contractor-bot"): 75, _spkey("nwh-legacy-sync"): 50, _ukey("ava", "chen"): 40}
    for i, (first, last, _a, ms_admin, active, dormant, _groups) in enumerate(USERS):
        key, email = _ukey(first, last), _email(first, last)
        last_act = clock.ts(dormant, hours=-(i % 7)) if dormant is not None else None
        ent = [{"value": "workspace-access", "via": "users"}, {"value": "databricks-sql-access", "via": "users"}]
        if key in admin_keys:
            ent.append({"value": "allow-cluster-create", "via": "admins"})
        principals.append({
            "principal_key": key, "principal_type": "USER", "scim_id": str(4100000000000 + i * 7919), "name": email,
            "display_name": _display(first, last), "application_id": None, "active": active, "source": "workspace_scim",
            "entitlements": _j(ent), "is_workspace_admin": key in admin_keys, "is_metastore_admin": ms_admin,
            "is_account_admin": None, "group_count": len(groups_of.get(key, set())),
            "direct_grant_count": direct_count.get(key, 0), "owned_object_count": owned_count.get(key, 0),
            "privilege_tier": tier(key, ms_admin), "last_activity_at": last_act,
            "dormant_days": dormant if dormant is not None else None, "risk_score": risk.get(key, 5 + (i * 3) % 20),
            "collected_at": collected})
        if dormant is not None:
            events = 0 if dormant >= 30 else 40 + (i * 37) % 900
            activity.append({"principal_key": key, "last_activity_at": last_act,
                             "last_action": ["unityCatalog.getTable", "databrickssql.executeStatement",
                                             "clusters.start", "jobs.runNow", "notebook.runCommand"][i % 5],
                             "events_30d": events, "active_days_30d": 0 if events == 0 else min(22, 3 + i % 20),
                             "last_login_at": clock.ts(dormant, hours=-(i % 7) - 1),
                             "last_query_at": clock.ts(dormant, hours=-(i % 7) - 2) if i % 3 else None,
                             "collected_at": collected})
    for i, (name, _admin, dormant, sandbox) in enumerate(SPS):
        key, app_id = _spkey(name), _uuid("sp/" + name)
        last_act = clock.ts(dormant, hours=-i)
        ent = [{"value": "workspace-access", "via": None}]
        if key in admin_keys:
            ent.append({"value": "allow-cluster-create", "via": "admins"})
        principals.append({
            "principal_key": key, "principal_type": "SERVICE_PRINCIPAL", "scim_id": str(5200000000000 + i * 104729),
            "name": app_id, "display_name": name, "application_id": app_id, "active": True, "source": "workspace_scim",
            "entitlements": _j(ent), "is_workspace_admin": key in admin_keys, "is_metastore_admin": False,
            "is_account_admin": None, "group_count": len(groups_of.get(key, set())),
            "direct_grant_count": direct_count.get(key, 0), "owned_object_count": owned_count.get(key, 0),
            "privilege_tier": tier(key), "last_activity_at": last_act, "dormant_days": dormant,
            "risk_score": risk.get(key, 10 + i * 4), "collected_at": collected})
        activity.append({"principal_key": key, "last_activity_at": last_act, "last_action": "jobs.runNow" if not sandbox else "unityCatalog.getTable",
                         "events_30d": 0 if dormant >= 30 else 300 + i * 211, "active_days_30d": 0 if dormant >= 30 else 28,
                         "last_login_at": None, "last_query_at": last_act if name != "nwh-legacy-sync" else None,
                         "collected_at": collected})
    member_count = {g: sum(1 for r in gm_rows if r["group_name"] == g and r["member_type"] != "GROUP") for g, _s, _p in GROUPS}
    for i, (gname, source, _parents) in enumerate(GROUPS):
        key = _gkey(gname)
        principals.append({
            "principal_key": key, "principal_type": "GROUP", "scim_id": None if source == "system_group" and gname != "admins"
            else str(6300000000000 + i * 15485863), "name": gname, "display_name": gname, "application_id": None,
            "active": True, "source": source, "entitlements": _j([{"value": "workspace-access", "via": None}]
                                                                  if gname == "users" else []),
            "is_workspace_admin": gname in ("admins", "platform-ops", "security-team"), "is_metastore_admin": False,
            "is_account_admin": None, "group_count": len(groups_of.get(key, set())),
            "direct_grant_count": direct_count.get(key, 0), "owned_object_count": owned_count.get(key, 0),
            "privilege_tier": "admin" if gname in ("admins", "platform-ops", "security-team") else tier(key),
            "last_activity_at": None, "dormant_days": None, "risk_score": risk.get(key, 0 if member_count.get(gname) else 15),
            "collected_at": collected})
    out["principals"] = principals
    out["activity"] = activity

    # ------------------------------------------------------------------ privileged identities
    priv_rows: list[dict] = []

    def priv(pkey: str, ptype: str, pname: str, kind: str, ttype: str, target: str, source: str, path: str, *,
             dormant: int | None = None, last: str | None = None, granted_at: str | None = None,
             granted_by: str | None = None, sandbox: bool = False) -> None:
        priv_rows.append({"priv_key": _sha1(pkey, kind, target), "principal_key": pkey, "principal_type": ptype,
                          "principal_name": pname, "privilege_kind": kind, "target_type": ttype, "target": target,
                          "source": source, "path": path, "last_activity_at": last, "dormant_days": dormant,
                          "granted_at": granted_at, "granted_by": granted_by, "is_sandbox": sandbox,
                          "collected_at": collected})

    by_key = {p["principal_key"]: p for p in principals}
    for r in gm_rows:
        if r["group_name"] != "admins" or r["member_type"] == "GROUP":
            continue
        p = by_key[r["member_key"]]
        via = json.loads(r["path"])
        src = "direct" if r["depth"] == 1 else f"via group {via[0] if len(via) > 1 else 'admins'}"
        steps = [("principal", p["display_name"] or p["name"])] + [("group", g) for g in via[:-1]] + [("admin", "workspace admins")]
        recent = p["principal_key"] == _ukey("omar", "farouk")
        priv(p["principal_key"], p["principal_type"], p["display_name"], "WORKSPACE_ADMIN", "WORKSPACE", WS_PROD, src,
             _path(*steps), dormant=p["dormant_days"], last=p["last_activity_at"],
             granted_at=clock.ts(2, hours=3) if recent else None, granted_by=liam if recent else None)
    priv(_ukey("ava", "chen"), "USER", "Ava Chen", "METASTORE_ADMIN", "METASTORE", METASTORE_ID, "direct",
         _path(("principal", "Ava Chen"), ("owner", "metastore owner")), dormant=1, last=clock.ts(1))
    for g in grants:
        if g["securable_type"] == "CATALOG" and g["is_ownership"]:
            p = by_key.get(g["principal_key"])
            priv(g["principal_key"], g["grantee_type"], (p or {}).get("display_name") or g["grantee"], "CATALOG_OWNER",
                 "CATALOG", g["securable_full_name"], "direct", _path(("principal", g["grantee"]), ("owner", f"OWNER of {g['securable_full_name']}")),
                 dormant=(p or {}).get("dormant_days"), last=(p or {}).get("last_activity_at"))
        elif g["privilege"] == "MANAGE" and not g["inherited_from"]:
            priv(g["principal_key"], g["grantee_type"], g["grantee"], "MANAGE_GRANT", g["securable_type"],
                 g["securable_full_name"], "direct", _path(("principal", g["grantee"]), ("grant", f"MANAGE on {g['securable_full_name']}")))
        elif g["privilege"] == "ALL_PRIVILEGES" and g["securable_type"] == "CATALOG":
            priv(g["principal_key"], g["grantee_type"], g["grantee"], "ALL_PRIVILEGES_CATALOG", "CATALOG",
                 g["securable_full_name"], "direct", _path(("principal", g["grantee"]), ("grant", f"ALL_PRIVILEGES on {g['securable_full_name']}")))
        elif g["securable_type"] == "METASTORE" and g["privilege"] != "OWNER":
            priv(g["principal_key"], g["grantee_type"], g["grantee"], "METASTORE_PRIVILEGE", "METASTORE", METASTORE_ID,
                 "direct", _path(("principal", g["grantee"]), ("grant", f"{g['privilege']} on the metastore")))
    priv(_spkey("pcc-sandbox-contractor-bot"), "SERVICE_PRINCIPAL", "pcc-sandbox-contractor-bot", "WORKSPACE_OBJECT_MANAGE",
         "sql_warehouse", "platform-command-center-sandbox-wh", "direct",
         _path(("principal", "pcc-sandbox-contractor-bot"), ("grant", "CAN_MANAGE on sql_warehouse platform-command-center-sandbox-wh")),
         dormant=0, last=clock.ts(0, hours=-2), sandbox=True)
    priv(_gkey("data-engineers"), "GROUP", "data-engineers", "SECRET_SCOPE_MANAGE", "secret_scope", "nwh-etl-secrets", "direct",
         _path(("principal", "data-engineers"), ("grant", "MANAGE on secret scope nwh-etl-secrets")))
    priv(_gkey("users"), "GROUP", "users", "TOKEN_ADMIN", "tokens", "authorization/tokens", "direct",
         _path(("principal", "users"), ("grant", "CAN_USE on personal access tokens")))
    out["privileged_identities"] = priv_rows

    # ------------------------------------------------------------------ capabilities (SoD input)
    caps: list[dict] = []

    def cap(pkey: str, ptype: str, pname: str, capability: str, source: str) -> None:
        caps.append({"principal_key": pkey, "principal_type": ptype, "principal_name": pname, "capability": capability,
                     "source": source, "collected_at": collected})

    for p in principals:
        if p["is_workspace_admin"] and p["principal_type"] != "GROUP":
            cap(p["principal_key"], p["principal_type"], p["display_name"], "WORKSPACE_ADMIN", "member of admins")
            cap(p["principal_key"], p["principal_type"], p["display_name"], "COMPUTE_CREATOR", "allow-cluster-create via admins")
    cap(_ukey("ava", "chen"), "USER", "Ava Chen", "METASTORE_ADMIN", "metastore owner")
    cap(_ukey("ava", "chen"), "USER", "Ava Chen", "GRANT_MANAGER", "OWNER of the metastore")
    cap(_ukey("ava", "chen"), "USER", "Ava Chen", "AUDIT_READER", "SELECT on system.access via platform-ops")
    cap(_ukey("sofia", "marin"), "USER", "Sofia Marin", "BILLING_READER", "SELECT on system.billing via finance-analysts")
    cap(_spkey("nwh-etl-prod"), "SERVICE_PRINCIPAL", "nwh-etl-prod", "GRANT_MANAGER", f"MANAGE on {CAT_MAIN}")
    cap(_spkey("nwh-etl-prod"), "SERVICE_PRINCIPAL", "nwh-etl-prod", "JOB_MANAGER", "IS_OWNER of job nightly-claims-load")
    cap(_spkey("nwh-etl-prod"), "SERVICE_PRINCIPAL", "nwh-etl-prod", "PROD_DATA_WRITER", f"MODIFY on {CAT_MAIN} (matches prod pattern)")
    for first, last in (("ethan", "brooks"), ("arjun", "patel"), ("felix", "berg"), ("yuki", "sato")):
        cap(_ukey(first, last), "USER", _display(first, last), "SECRET_MANAGER", "MANAGE on nwh-etl-secrets via data-engineers")
        cap(_ukey(first, last), "USER", _display(first, last), "JOB_MANAGER", "CAN_MANAGE_RUN on nightly-claims-load via data-engineers")
    cap(_ukey("lucas", "moreau"), "USER", "Lucas Moreau", "EXTERNAL_DATA_ADMIN", "CREATE_EXTERNAL_LOCATION via platform-ops")
    cap(_ukey("lucas", "moreau"), "USER", "Lucas Moreau", "GRANT_MANAGER", "OWNER of nwh-landing-s3 via platform-ops")
    cap(_ukey("samir", "aziz"), "USER", "Samir Aziz", "TOKEN_CREATOR", "CAN_USE on tokens via users")
    out["principal_capabilities"] = caps

    # ------------------------------------------------------------------ findings
    findings: list[dict] = []

    def finding(rule: str, category: str, severity: str, title: str, *, pkey: str | None, ptype: str | None,
                pname: str | None, stype: str | None, securable: str | None, privilege: str | None, path: str,
                evidence: dict, rec: str, action: str | None = None, params: dict | None = None,
                controls: str = CONTROLS_ACCESS, first_days: float = 20, sandbox: bool = False) -> None:
        findings.append({
            "finding_id": _sha1(rule, pkey, stype, securable, privilege), "rule_id": rule, "category": category,
            "severity": severity, "title": title, "principal_key": pkey, "principal_type": ptype,
            "principal_name": pname, "securable_type": stype, "securable": securable, "privilege": privilege,
            "permission_path": path, "evidence": _j(evidence), "recommendation": rec, "remediation_action": action,
            "remediation_params": _j(params) if params is not None else None, "is_sandbox": sandbox,
            "control_refs": controls, "first_seen_at": clock.ts(first_days), "last_seen_at": collected,
            "collected_at": collected})

    admins_list = sorted(p["display_name"] for p in principals if p["is_workspace_admin"] and p["principal_type"] != "GROUP")
    finding("SEC-ADM-001", "ADMIN_SPRAWL", "high", f"{len(admins_list)} workspace admins (policy maximum is 10)",
            pkey=_gkey("admins"), ptype="GROUP", pname="admins", stype="WORKSPACE", securable=WS_PROD, privilege="WORKSPACE_ADMIN",
            path=_path(("group", "admins"), ("admin", "workspace admins")),
            evidence={"count": len(admins_list), "max_workspace_admins": 10, "admins": admins_list},
            rec="Reduce standing admin rights; move day-to-day work to scoped groups and keep ≤ 10 admins.",
            controls=CONTROLS_ADMIN, first_days=45)
    finding("SEC-ADM-002", "DORMANT_PRIVILEGED", "high", "Workspace admin Noah Lindqvist inactive for 47 days",
            pkey=_ukey("noah", "lindqvist"), ptype="USER", pname=_email("noah", "lindqvist"), stype="WORKSPACE",
            securable=WS_PROD, privilege="WORKSPACE_ADMIN",
            path=_path(("principal", _email("noah", "lindqvist")), ("group", "platform-ops"), ("group", "admins"), ("admin", "workspace admins")),
            evidence={"dormant_days": 47, "last_activity_at": clock.ts(47), "via": "platform-ops"},
            rec="Remove from platform-ops (and so from admins) until the access is needed again.",
            action="group_member_remove", params={"group": "platform-ops", "principal_key": _ukey("noah", "lindqvist")},
            controls=CONTROLS_ADMIN, first_days=17)
    finding("SEC-ADM-003", "EXCESSIVE_ACCESS", "high", "Service principal nwh-etl-prod is a workspace admin",
            pkey=_spkey("nwh-etl-prod"), ptype="SERVICE_PRINCIPAL", pname="nwh-etl-prod", stype="WORKSPACE", securable=WS_PROD,
            privilege="WORKSPACE_ADMIN", path=_path(("principal", "nwh-etl-prod"), ("group", "admins"), ("admin", "workspace admins")),
            evidence={"application_id": _uuid("sp/nwh-etl-prod"), "jobs_owned": 1},
            rec="Give the pipeline SP only the grants its jobs need; remove it from admins.",
            action="group_member_remove", params={"group": "admins", "principal_key": _spkey("nwh-etl-prod")},
            controls=CONTROLS_ADMIN, first_days=60)
    finding("SEC-UC-001", "EXCESSIVE_ACCESS", "critical", f"account users hold ALL_PRIVILEGES on catalog {CAT_CLIN}",
            pkey=_gkey("account users"), ptype="GROUP", pname="account users", stype="CATALOG", securable=CAT_CLIN,
            privilege="ALL_PRIVILEGES", path=_path(("principal", "account users"), ("grant", f"ALL_PRIVILEGES on CATALOG {CAT_CLIN}")),
            evidence={"inherited_rows": sum(1 for g in grants if g["inherited_from"] == CAT_CLIN and g["grantee"] == "account users"),
                      "account_principals": "every account identity", "granted_by": _email("emma", "novak")},
            rec="Revoke ALL_PRIVILEGES from account users; grant USE_CATALOG + SELECT to clinical-research only.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_CLIN,
                                        "principal": "account users", "privileges": ["ALL_PRIVILEGES"]}, first_days=9)
    finding("SEC-UC-002", "SENSITIVE_EXPOSURE", "critical", f"PII table {CAT_CLIN}.patients.encounters readable by account users",
            pkey=_gkey("account users"), ptype="GROUP", pname="account users", stype="TABLE",
            securable=f"{CAT_CLIN}.patients.encounters", privilege="ALL_PRIVILEGES",
            path=_path(("principal", "account users"), ("grant", f"ALL_PRIVILEGES on CATALOG {CAT_CLIN}"),
                       ("inherit", f"SCHEMA {CAT_CLIN}.patients"), ("inherit", f"TABLE {CAT_CLIN}.patients.encounters")),
            evidence={"classes": ["class.name", "class.date_of_birth", "class.us_ssn"], "pii_columns": 6},
            rec="Revoke the catalog-level grant (see SEC-UC-001) and add a column mask on the PII columns.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_CLIN,
                                        "principal": "account users", "privileges": ["ALL_PRIVILEGES"]}, first_days=9)
    finding("SEC-UC-003", "LEAST_PRIVILEGE", "medium", f"SELECT granted directly to user Jonas Keller on catalog {CAT_MAIN}",
            pkey=_ukey("jonas", "keller"), ptype="USER", pname=_email("jonas", "keller"), stype="CATALOG", securable=CAT_MAIN,
            privilege="SELECT", path=_path(("principal", _email("jonas", "keller")), ("grant", f"SELECT on CATALOG {CAT_MAIN}")),
            evidence={"group_alternative": "contractors"}, rec="Grant through a group (contractors) instead of the user.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_MAIN,
                                        "principal": _email("jonas", "keller"), "privileges": ["SELECT"]}, first_days=30)
    finding("SEC-UC-003", "LEAST_PRIVILEGE", "medium", f"MODIFY granted directly to user Diego Ramos on schema {CAT_MAIN}.finance",
            pkey=_ukey("diego", "ramos"), ptype="USER", pname=_email("diego", "ramos"), stype="SCHEMA", securable=f"{CAT_MAIN}.finance",
            privilege="MODIFY", path=_path(("principal", _email("diego", "ramos")), ("grant", f"MODIFY on SCHEMA {CAT_MAIN}.finance")),
            evidence={"group_alternative": "finance-analysts"}, rec="Grant through finance-analysts instead of the user.",
            action="uc_revoke", params={"securable_type": "SCHEMA", "securable_full_name": f"{CAT_MAIN}.finance",
                                        "principal": _email("diego", "ramos"), "privileges": ["MODIFY"]}, first_days=25)
    finding("SEC-UC-004", "EXCESSIVE_ACCESS", "high", "User Lucas Moreau can create catalogs on the metastore",
            pkey=_ukey("lucas", "moreau"), ptype="USER", pname=_email("lucas", "moreau"), stype="METASTORE", securable=METASTORE_ID,
            privilege="CREATE_CATALOG", path=_path(("principal", _email("lucas", "moreau")), ("grant", "CREATE_CATALOG on the metastore")),
            evidence={"catalogs_created_90d": 0}, rec="Revoke CREATE_CATALOG; route catalog creation through platform-ops.",
            action="uc_revoke", params={"securable_type": "METASTORE", "securable_full_name": METASTORE_ID,
                                        "principal": _email("lucas", "moreau"), "privileges": ["CREATE_CATALOG"]}, first_days=40)
    finding("SEC-UC-005", "ORPHANED_IDENTITY", "high", "Deactivated user Elena Petrova still holds grants on patients data",
            pkey=_ukey("elena", "petrova"), ptype="USER", pname=_email("elena", "petrova"), stype="SCHEMA",
            securable=f"{CAT_CLIN}.patients", privilege="SELECT",
            path=_path(("principal", f"{_email('elena', 'petrova')} (deactivated)"), ("grant", f"SELECT on SCHEMA {CAT_CLIN}.patients")),
            evidence={"active": False, "grants": 2}, rec="Revoke every grant held by deactivated identities.",
            action="uc_revoke", params={"securable_type": "SCHEMA", "securable_full_name": f"{CAT_CLIN}.patients",
                                        "principal": _email("elena", "petrova"), "privileges": ["SELECT"]}, first_days=14)
    finding("SEC-UC-005", "ORPHANED_IDENTITY", "high", "Grant held by unresolvable grantee retired-analytics-svc",
            pkey="UNKNOWN:retired-analytics-svc", ptype="UNKNOWN", pname="retired-analytics-svc", stype="CATALOG",
            securable=CAT_DEV, privilege="SELECT", path=_path(("principal", "retired-analytics-svc (unknown)"), ("grant", f"SELECT on CATALOG {CAT_DEV}")),
            evidence={"resolution": "not found in SCIM or as an account principal"}, rec="Revoke the grant — the grantee no longer exists.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_DEV,
                                        "principal": "retired-analytics-svc", "privileges": ["SELECT"]}, first_days=70)
    finding("SEC-UC-006", "LEAST_PRIVILEGE", "low", f"Tom Walsh has not used SELECT on {CAT_MAIN}.ops.staffing_daily for 118 days",
            pkey=_ukey("tom", "walsh"), ptype="USER", pname=_email("tom", "walsh"), stype="TABLE",
            securable=f"{CAT_MAIN}.ops.staffing_daily", privilege="SELECT",
            path=_path(("principal", _email("tom", "walsh")), ("grant", f"SELECT on TABLE {CAT_MAIN}.ops.staffing_daily")),
            evidence={"days_unused": 118}, rec="Revoke the unused direct grant.",
            action="uc_revoke", params={"securable_type": "TABLE", "securable_full_name": f"{CAT_MAIN}.ops.staffing_daily",
                                        "principal": _email("tom", "walsh"), "privileges": ["SELECT"]}, first_days=28)
    finding("SEC-UC-007", "DORMANT_PRIVILEGED", "medium", "Catalog northwind_finance owned by a user inactive for 47 days",
            pkey=_ukey("noah", "lindqvist"), ptype="USER", pname=_email("noah", "lindqvist"), stype="CATALOG",
            securable="northwind_finance", privilege="OWNER",
            path=_path(("principal", _email("noah", "lindqvist")), ("owner", "OWNER of northwind_finance")),
            evidence={"dormant_days": 47}, rec="Transfer ownership to the finance-analysts group.",
            action="uc_transfer_owner", params={"securable_type": "CATALOG", "securable_full_name": "northwind_finance",
                                                "new_owner": "finance-analysts"}, first_days=17)
    finding("SEC-WS-001", "EXCESSIVE_ACCESS", "high", "Everyone (users) can manage cluster shared-analytics",
            pkey=_gkey("users"), ptype="GROUP", pname="users", stype="cluster", securable="1208-061500-nwhshared",
            privilege="CAN_MANAGE", path=_path(("principal", "users"), ("grant", "CAN_MANAGE on cluster shared-analytics")),
            evidence={"object_name": "shared-analytics"}, rec="Downgrade users to CAN_RESTART / CAN_ATTACH_TO.",
            action="ws_acl_remove", params={"object_type": "clusters", "object_id": "1208-061500-nwhshared",
                                            "principal": "users", "permission_level": "CAN_MANAGE"}, first_days=33)
    finding("SEC-WS-002", "CONFIG_RISK", "high", "Every workspace user may create personal access tokens",
            pkey=_gkey("users"), ptype="GROUP", pname="users", stype="tokens", securable="authorization/tokens",
            privilege="CAN_USE", path=_path(("principal", "users"), ("grant", "CAN_USE on personal access tokens")),
            evidence={"tokens_created_30d": 14}, rec="Restrict token creation to a named group; prefer OAuth.",
            first_days=90)
    finding("SEC-WS-003", "EXCESSIVE_ACCESS", "medium", "Secret scope nwh-etl-secrets is managed by 9 principals",
            pkey=_gkey("data-engineers"), ptype="GROUP", pname="data-engineers", stype="secret_scope",
            securable="nwh-etl-secrets", privilege="MANAGE",
            path=_path(("principal", "data-engineers"), ("grant", "MANAGE on secret scope nwh-etl-secrets")),
            evidence={"principals_with_manage": 9}, rec="Keep MANAGE with the scope owner; give the team READ.", first_days=50)
    finding("SEC-ID-001", "ORPHANED_IDENTITY", "medium", "Service principal nwh-legacy-sync inactive for 120 days still holds grants",
            pkey=_spkey("nwh-legacy-sync"), ptype="SERVICE_PRINCIPAL", pname="nwh-legacy-sync", stype="CATALOG",
            securable=CAT_MAIN, privilege="SELECT", path=_path(("principal", "nwh-legacy-sync"), ("grant", f"SELECT on CATALOG {CAT_MAIN}")),
            evidence={"dormant_days": 120, "grants": 1}, rec="Suspend the SP and revoke its grants.",
            action="identity_suspend", params={"principal_key": _spkey("nwh-legacy-sync")}, first_days=30)
    finding("SEC-ID-002", "ORPHANED_IDENTITY", "low", "Empty group legacy-bi still holds a catalog grant",
            pkey=_gkey("legacy-bi"), ptype="GROUP", pname="legacy-bi", stype="CATALOG", securable=CAT_DEV, privilege="SELECT",
            path=_path(("principal", "legacy-bi (0 members)"), ("grant", f"SELECT on CATALOG {CAT_DEV}")),
            evidence={"members": 0}, rec="Revoke the grant and delete the group.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_DEV,
                                        "principal": "legacy-bi", "privileges": ["SELECT"]}, first_days=80)
    finding("SEC-ESC-001", "PRIVILEGE_ESCALATION", "critical", "Omar Farouk became a workspace admin 2 days ago",
            pkey=_ukey("omar", "farouk"), ptype="USER", pname=_email("omar", "farouk"), stype="WORKSPACE", securable=WS_PROD,
            privilege="WORKSPACE_ADMIN", path=_path(("principal", _email("omar", "farouk")), ("group", "admins"), ("admin", "workspace admins")),
            evidence={"event_time": clock.ts(2, hours=3), "actor": liam, "change_kind": "ADMIN_ADD"},
            rec="Confirm the change was approved; otherwise remove the user from admins.",
            action="group_member_remove", params={"group": "admins", "principal_key": _ukey("omar", "farouk")},
            controls=CONTROLS_ADMIN, first_days=2)
    finding("SEC-ESC-002", "PRIVILEGE_ESCALATION", "high", f"nwh-etl-prod gained MANAGE on catalog {CAT_MAIN} 4 days ago",
            pkey=_spkey("nwh-etl-prod"), ptype="SERVICE_PRINCIPAL", pname="nwh-etl-prod", stype="CATALOG", securable=CAT_MAIN,
            privilege="MANAGE", path=_path(("principal", "nwh-etl-prod"), ("grant", f"MANAGE on CATALOG {CAT_MAIN}")),
            evidence={"event_time": clock.ts(4, hours=1), "actor": ava}, rec="Verify the change ticket; revoke if not approved.",
            action="uc_revoke", params={"securable_type": "CATALOG", "securable_full_name": CAT_MAIN,
                                        "principal": _uuid("sp/nwh-etl-prod"), "privileges": ["MANAGE"]}, first_days=4)
    finding("SEC-ID-003", "EXCESSIVE_ACCESS", "medium", "Every user may create clusters (allow-cluster-create on users)",
            pkey=_gkey("users"), ptype="GROUP", pname="users", stype="entitlement", securable="allow-cluster-create",
            privilege="allow-cluster-create", path=_path(("principal", "users"), ("grant", "entitlement allow-cluster-create")),
            evidence={"members": member_count.get("users")}, rec="Remove the entitlement from users; use cluster policies.",
            first_days=120)
    # sandbox findings — the live-remediation demo targets
    finding("SEC-UC-003", "LEAST_PRIVILEGE", "medium", "Contractor bot can read synthetic PII table patients_pii_demo",
            pkey=_spkey("pcc-sandbox-contractor-bot"), ptype="SERVICE_PRINCIPAL", pname="pcc-sandbox-contractor-bot",
            stype="TABLE", securable=f"{SANDBOX}.patients_pii_demo", privilege="SELECT",
            path=_path(("principal", "pcc-sandbox-contractor-bot"), ("grant", f"SELECT on TABLE {SANDBOX}.patients_pii_demo")),
            evidence={"classes": ["class.name", "class.email"], "sandbox": True},
            rec="Revoke SELECT — the contractor bot has no business need for PII.",
            action="uc_revoke", params={"securable_type": "TABLE", "securable_full_name": f"{SANDBOX}.patients_pii_demo",
                                        "principal": _uuid("sp/pcc-sandbox-contractor-bot"), "privileges": ["SELECT"]},
            first_days=3, sandbox=True)
    finding("SEC-WS-001", "EXCESSIVE_ACCESS", "high", "Contractor bot can manage the sandbox SQL warehouse",
            pkey=_spkey("pcc-sandbox-contractor-bot"), ptype="SERVICE_PRINCIPAL", pname="pcc-sandbox-contractor-bot",
            stype="sql_warehouse", securable="a1b2c3d4e5f6sbx1", privilege="CAN_MANAGE",
            path=_path(("principal", "pcc-sandbox-contractor-bot"), ("grant", "CAN_MANAGE on sql_warehouse platform-command-center-sandbox-wh")),
            evidence={"object_name": "platform-command-center-sandbox-wh", "sandbox": True},
            rec="Remove CAN_MANAGE from the contractor bot.",
            action="ws_acl_remove", params={"object_type": "sql/warehouses", "object_id": "a1b2c3d4e5f6sbx1",
                                            "principal": _uuid("sp/pcc-sandbox-contractor-bot"), "permission_level": "CAN_MANAGE"},
            first_days=3, sandbox=True)
    out["risk_findings"] = findings

    # ------------------------------------------------------------------ audit-derived events + diffs + snapshots
    events: list[dict] = []

    def event(days: float, hours: float, service: str, action: str, actor: str, atype: str, kind: str, *, target: str | None = None,
              stype: str | None = None, securable: str | None = None, added: list | None = None, removed: list | None = None,
              sensitive: bool = False, status: int = 200, sandbox: bool = False, params: dict | None = None) -> None:
        eid = _uuid(f"event/{days}/{hours}/{action}/{target}/{securable}")
        events.append({"event_id": eid, "event_time": clock.ts(days, hours=hours), "workspace_id": "0" if service == "unityCatalog" else WS_PROD,
                       "service_name": service, "action_name": action, "actor": actor, "actor_type": atype,
                       "target_principal": target, "securable_type": stype, "securable": securable,
                       "privileges_added": _j(added or []), "privileges_removed": _j(removed or []), "change_kind": kind,
                       "is_sensitive": sensitive, "status_code": status,
                       "source_ip": f"10.{20 + int(days) % 5}.{int(hours * 7) % 250}.{(len(events) * 37) % 250 + 1}",
                       "user_agent": "Databricks-Console" if atype == "USER" else "databricks-sdk-py/0.81.0",
                       "request_params": _j(params or {"workspace_id": WS_PROD}), "is_sandbox": sandbox,
                       "collected_at": collected})

    event(2, 3, "accounts", "addPrincipalToGroup", liam, "USER", "ADMIN_ADD", target=_email("omar", "farouk"),
          stype="GROUP", securable="admins", sensitive=True)
    event(4, 1, "unityCatalog", "updatePermissions", ava, "USER", "GRANT", target=_uuid("sp/nwh-etl-prod"), stype="CATALOG",
          securable=CAT_MAIN, added=["MANAGE"], sensitive=True)
    event(9, 5, "unityCatalog", "updatePermissions", _email("emma", "novak"), "USER", "GRANT", target="account users",
          stype="CATALOG", securable=CAT_CLIN, added=["ALL_PRIVILEGES"], sensitive=True)
    event(1, 2, "unityCatalog", "updatePermissions", _email("zara", "iyer"), "USER", "REVOKE", target=_email("felix", "berg"),
          stype="TABLE", securable=f"{CAT_MAIN}.finance.gl_postings", removed=["MODIFY"])
    event(0.5, 1, "unityCatalog", "updatePermissions", _uuid("sp/pcc-app"), "SERVICE_PRINCIPAL", "GRANT",
          target=_uuid("sp/pcc-sandbox-contractor-bot"), stype="TABLE", securable=f"{SANDBOX}.patients_pii_demo",
          added=["SELECT"], sandbox=True)
    event(3, 4, "accounts", "generateDbToken", _email("samir", "aziz"), "USER", "TOKEN_CREATE", target=_email("samir", "aziz"))
    event(6, 2, "clusters", "changeClusterAcl", ava, "USER", "ACL_CHANGE", target="users", stype="cluster",
          securable="1208-061500-nwhshared", added=["CAN_MANAGE"], sensitive=True)
    event(8, 6, "accounts", "addPrincipalToGroup", _email("sofia", "marin"), "USER", "GROUP_ADD", target=_email("amara", "nwosu"),
          stype="GROUP", securable="finance-analysts")
    event(11, 3, "unityCatalog", "updateCatalog", _email("noah", "lindqvist"), "USER", "OWNER_CHANGE", target=_email("noah", "lindqvist"),
          stype="CATALOG", securable="northwind_finance", sensitive=True)
    event(14, 2, "accounts", "deactivateUser", liam, "USER", "IDENTITY_DEACTIVATE", target=_email("elena", "petrova"))
    event(15, 1, "accounts", "removePrincipalsFromGroup", liam, "USER", "ADMIN_REMOVE", target=_email("grace", "kim"),
          stype="GROUP", securable="admins")
    event(18, 4, "secrets", "putAcl", ava, "USER", "ACL_CHANGE", target="data-engineers", stype="secret_scope",
          securable="nwh-etl-secrets", added=["MANAGE"], sensitive=True)
    event(21, 2, "jobs", "changeJobAcl", _email("ethan", "brooks"), "USER", "ACL_CHANGE", target="data-engineers", stype="job",
          securable="880011223344", added=["CAN_MANAGE_RUN"])
    event(23, 5, "accounts", "add", liam, "USER", "IDENTITY_CREATE", target=_email("ines", "duarte"))
    event(25, 3, "unityCatalog", "updatePermissions", ava, "USER", "GRANT", target=_email("diego", "ramos"), stype="SCHEMA",
          securable=f"{CAT_MAIN}.finance", added=["MODIFY"])
    event(27, 1, "databrickssql", "changeEndpointAcls", liam, "USER", "ACL_CHANGE", target="platform-ops", stype="sql_warehouse",
          securable="a1b2c3d4e5f60001", added=["CAN_MANAGE"], sensitive=True)
    event(0.2, 2, "unityCatalog", "updatePermissions", _email("priya", "raman"), "USER", "GRANT", target="clinical-research",
          stype="TABLE", securable=f"{CAT_CLIN}.trials.visits", added=["SELECT"], status=403)
    out["privilege_events"] = sorted(events, key=lambda e: e["event_time"], reverse=True)

    snap = lambda days, hours=0: (clock.anchor - dt.timedelta(days=days, hours=-hours)).strftime("%Y%m%d%H%M%S")  # noqa: E731
    changes: list[dict] = []
    for i, (days, ctype, domain, pkey, pname, stype, securable, privl, actor, sensitive, sandbox) in enumerate([
        (2, "ADDED", "admin", _ukey("omar", "farouk"), _email("omar", "farouk"), "WORKSPACE", WS_PROD, "WORKSPACE_ADMIN", liam, True, False),
        (4, "ADDED", "uc_grant", _spkey("nwh-etl-prod"), "nwh-etl-prod", "CATALOG", CAT_MAIN, "MANAGE", ava, True, False),
        (9, "ADDED", "uc_grant", _gkey("account users"), "account users", "CATALOG", CAT_CLIN, "ALL_PRIVILEGES", _email("emma", "novak"), True, False),
        (1, "REMOVED", "uc_grant", _ukey("felix", "berg"), _email("felix", "berg"), "TABLE", f"{CAT_MAIN}.finance.gl_postings", "MODIFY", _email("zara", "iyer"), False, False),
        (0.5, "ADDED", "uc_grant", _spkey("pcc-sandbox-contractor-bot"), "pcc-sandbox-contractor-bot", "TABLE", f"{SANDBOX}.patients_pii_demo", "SELECT", None, False, True),
        (6, "ADDED", "workspace_acl", _gkey("users"), "users", "cluster", "1208-061500-nwhshared", "CAN_MANAGE", ava, True, False),
        (8, "ADDED", "group_membership", _ukey("amara", "nwosu"), _email("amara", "nwosu"), "GROUP", "finance-analysts", "MEMBER", _email("sofia", "marin"), False, False),
        (11, "ADDED", "ownership", _ukey("noah", "lindqvist"), _email("noah", "lindqvist"), "CATALOG", "northwind_finance", "OWNER", _email("noah", "lindqvist"), True, False),
        (15, "REMOVED", "admin", _ukey("grace", "kim"), _email("grace", "kim"), "WORKSPACE", WS_PROD, "WORKSPACE_ADMIN", liam, True, False),
        (3, "ADDED", "entitlement", _ukey("samir", "aziz"), _email("samir", "aziz"), "entitlement", "allow-cluster-create", "allow-cluster-create", None, False, False),
        (18, "ADDED", "workspace_acl", _gkey("data-engineers"), "data-engineers", "secret_scope", "nwh-etl-secrets", "MANAGE", ava, True, False),
        (25, "ADDED", "uc_grant", _ukey("diego", "ramos"), _email("diego", "ramos"), "SCHEMA", f"{CAT_MAIN}.finance", "MODIFY", ava, False, False),
    ]):
        changes.append({"change_id": _sha1("change", i, pkey, securable, privl), "detected_at": clock.ts(days, hours=-1),
                        "change_type": ctype, "domain": domain, "principal_key": pkey, "principal_name": pname,
                        "securable_type": stype, "securable": securable, "privilege": privl,
                        "from_snapshot": snap(days + 4 / 24), "to_snapshot": snap(days),
                        "actor": actor, "event_time": clock.ts(days, hours=-2) if actor else None,
                        "audit_event_id": _uuid(f"audit/{i}") if actor else None, "is_sensitive": sensitive,
                        "is_sandbox": sandbox, "collected_at": collected})
    out["perm_changes"] = sorted(changes, key=lambda c: c["detected_at"], reverse=True)

    snapshots = []
    for k in range(12):
        hours_back = k * 4
        started = clock.anchor - dt.timedelta(hours=hours_back)
        dur = 380 + (k * 53) % 220
        snapshots.append({"snapshot_id": started.strftime("%Y%m%d%H%M%S"), "collected_at": started.isoformat() + "Z",
                          "finished_at": (started + dt.timedelta(seconds=dur)).isoformat() + "Z", "duration_s": float(dur),
                          "counts": _j({"principals": len(principals), "groups": len(GROUPS), "uc_grants": len(grants) - (k % 3),
                                        "workspace_acls": len(acls), "findings": len(findings)}),
                          "status": "partial" if k == 5 else "ok",
                          "notes": "account-level group membership not expanded (integration required)" if k == 5 else None,
                          "collected_by": "pcc-collect"})
    out["perm_snapshots"] = snapshots

    out["unused_grants"] = [
        {"grant_key": g["grant_key"], "grantee": g["grantee"], "principal_key": g["principal_key"],
         "securable_full_name": g["securable_full_name"], "privilege": g["privilege"],
         "last_used_at": clock.ts(days) if days < 400 else None, "days_unused": days if days < 400 else None,
         "collected_at": collected}
        for g, days in zip(
            [g for g in grants if g["securable_type"] == "TABLE" and g["grantee_type"] in ("USER", "SERVICE_PRINCIPAL")
             and not g["inherited_from"] and not g["is_ownership"]],
            [118, 96, 140, 400, 91, 133, 102, 95, 160])]
    out["sensitive_tables"] = [
        {"table_full_name": t, "catalog_name": t.split(".")[0], "schema_name": t.split(".")[1], "table_name": t.split(".")[2],
         "classes": _j(cls), "pii_columns": n, "latest_detected_time": clock.ts(d), "collected_at": collected}
        for t, cls, n, d in [
            (f"{CAT_CLIN}.patients.encounters", ["class.name", "class.date_of_birth", "class.us_ssn"], 6, 3),
            (f"{CAT_CLIN}.patients.demographics", ["class.name", "class.email", "class.phone_number", "class.location"], 8, 3),
            (f"{CAT_CLIN}.patients.lab_results", ["class.date_of_birth"], 1, 5),
            (f"{SANDBOX}.patients_pii_demo", ["class.name", "class.email", "class.date_of_birth"], 4, 1),
            (f"{CAT_MAIN}.finance.ap_invoices", ["class.iban_code"], 1, 12),
            (f"{CAT_MAIN}.ops.staffing_daily", ["class.name"], 1, 20),
        ]]

    # history = two snapshots of uc_grants / workspace_acls (yesterday lacked the newest grants)
    newest = {_sha1("CATALOG", CAT_MAIN, _uuid("sp/nwh-etl-prod"), "MANAGE", None),
              _sha1("TABLE", f"{SANDBOX}.patients_pii_demo", _uuid("sp/pcc-sandbox-contractor-bot"), "SELECT", None)}
    s_now, s_prev = snap(0), snap(1)
    out["hist_uc_grants"] = [dict(g, snapshot_id=s_now) for g in grants] + [
        dict(g, snapshot_id=s_prev, collected_at=clock.ts(1)) for g in grants if g["grant_key"] not in newest]
    out["hist_workspace_acls"] = [dict(a, snapshot_id=s_now) for a in acls] + [
        dict(a, snapshot_id=s_prev, collected_at=clock.ts(1)) for a in acls]

    # ------------------------------------------------------------------ cost
    _build_cost(out, clock, rnd, collected)
    # ------------------------------------------------------------------ platform
    _build_platform(out, clock, collected)
    return out


# ---------------------------------------------------------------------------------------------- cost domain

SKU_PRICES = {
    "PREMIUM_JOBS_SERVERLESS_COMPUTE_US_EAST": ("DBU", 0.35),
    "PREMIUM_SERVERLESS_SQL_COMPUTE_US_EAST": ("DBU", 0.70),
    "PREMIUM_ALL_PURPOSE_COMPUTE": ("DBU", 0.55),
    "PREMIUM_JOBS_COMPUTE": ("DBU", 0.15),
    "PREMIUM_SERVERLESS_REAL_TIME_INFERENCE_GPU_US_EAST": ("DBU", 0.082),
    "PREMIUM_DLT_ADVANCED_COMPUTE": ("DBU", 0.36),
    "PREMIUM_APPS_US_EAST": ("DBU", 0.50),
    "PREMIUM_DATABASE_SERVERLESS_COMPUTE_US_EAST": ("DBU", 0.40),
    "PREMIUM_VECTOR_SEARCH_US_EAST": ("DBU", 0.28),
    "PREMIUM_SQL_PRO_COMPUTE_US_EAST": ("DBU", 0.55),
}
DISCOUNT = 0.18      # negotiated discount: billed = list × (1 − 0.18)

# (workspace, product, sku, resource_type, resource_id, resource_name, identity, identity_type, base_daily_list, tags, serverless)
RESOURCES = [
    (WS_PROD, "JOBS", "PREMIUM_JOBS_SERVERLESS_COMPUTE_US_EAST", "JOB", "880011223344", "nightly-claims-load",
     _uuid("sp/nwh-etl-prod"), "SERVICE_PRINCIPAL", 210.0, ("Clinical Operations", "Data Platform", "data-eng", "prod", "claims", "CC-4100"), True),
    (WS_PROD, "SQL", "PREMIUM_SERVERLESS_SQL_COMPUTE_US_EAST", "SQL_WAREHOUSE", "a1b2c3d4e5f60001", "nwh-bi-warehouse",
     _email("liam", "okafor"), "USER", 330.0, ("Commercial Analytics", "BI", "bi-team", "prod", "dashboards", "CC-5200"), True),
    (WS_PROD, "ALL_PURPOSE", "PREMIUM_ALL_PURPOSE_COMPUTE", "CLUSTER", "1208-061500-nwhshared", "shared-analytics",
     _email("ava", "chen"), "USER", 160.0, (None, None, None, None, None, None), False),
    (WS_PROD, "DLT", "PREMIUM_DLT_ADVANCED_COMPUTE", "PIPELINE", "pl-claims-medallion", "claims-medallion",
     _uuid("sp/nwh-etl-prod"), "SERVICE_PRINCIPAL", 120.0, ("Clinical Operations", "Data Platform", "data-eng", "prod", "claims", "CC-4100"), True),
    (WS_PROD, "APPS", "PREMIUM_APPS_US_EAST", "APP", "nwh-claims-portal", "nwh-claims-portal",
     _email("sofia", "marin"), "USER", 24.0, ("Finance", "Finance Systems", "fin-sys", "prod", "claims-portal", "CC-6100"), True),
    (WS_PROD, "DATABASE", "PREMIUM_DATABASE_SERVERLESS_COMPUTE_US_EAST", "LAKEBASE", "nwh-ops-store", "nwh-ops-store",
     _email("liam", "okafor"), "USER", 38.0, ("Platform", "Platform", "platform-ops", "prod", "ops-store", "CC-1000"), True),
    (WS_PROD, "SQL", "PREMIUM_SERVERLESS_SQL_COMPUTE_US_EAST", "SQL_WAREHOUSE", "a1b2c3d4e5f6sbx1",
     "platform-command-center-sandbox-wh", _email("ava", "chen"), "USER", 6.0, ("Platform", "Platform", "platform-ops", "dev", "pcc-sandbox", "CC-1000"), True),
    (WS_ML, "MODEL_SERVING", "PREMIUM_SERVERLESS_REAL_TIME_INFERENCE_GPU_US_EAST", "SERVING_ENDPOINT", "ep-claims-triage",
     "claims-triage-llm", _email("omar", "farouk"), "USER", 140.0, ("Research & Development", "ML", "ml-platform", "dev", "claims-triage", "CC-7300"), True),
    (WS_ML, "ALL_PURPOSE", "PREMIUM_ALL_PURPOSE_COMPUTE", "CLUSTER", "1121-091200-gpudev", "gpu-dev-a100",
     _email("omar", "farouk"), "USER", 180.0, ("Research & Development", "ML", "ml-platform", "dev", "feature-store", "CC-7300"), False),
    (WS_ML, "JOBS", "PREMIUM_JOBS_COMPUTE", "JOB", "880022334455", "weekly-model-retrain", _uuid("sp/nwh-ml-training"),
     "SERVICE_PRINCIPAL", 90.0, ("Research & Development", "ML", "ml-platform", "dev", "claims-triage", "CC-7300"), False),
    (WS_ML, "VECTOR_SEARCH", "PREMIUM_VECTOR_SEARCH_US_EAST", "VECTOR_SEARCH", "vs-policy-docs", "policy-docs-index",
     _email("chloe", "tanaka"), "USER", 30.0, (None, None, None, None, None, None), True),
    (WS_CLIN, "SQL", "PREMIUM_SQL_PRO_COMPUTE_US_EAST", "SQL_WAREHOUSE", "c1c2c3c4c5c60003", "clinical-large-wh",
     _email("emma", "novak"), "USER", 150.0, ("Clinical Research", "Trials", "trials-analytics", "prod", "enrolment", "CC-8200"), False),
    (WS_CLIN, "JOBS", "PREMIUM_JOBS_SERVERLESS_COMPUTE_US_EAST", "JOB", "880033445566", "trial-visits-etl",
     _email("isla", "murphy"), "USER", 70.0, ("Clinical Research", "Trials", "trials-analytics", "prod", "visits", "CC-8200"), True),
    (WS_CLIN, "ALL_PURPOSE", "PREMIUM_ALL_PURPOSE_COMPUTE", "CLUSTER", "1101-120000-clinadhoc", "clinical-adhoc",
     _email("grace", "kim"), "USER", 55.0, ("Clinical Research", "Trials", "trials-analytics", "prod", None, None), False),
]
SPIKE_DAYS_AGO = 5
SPIKE_RESOURCE = "ep-claims-triage"
SPIKE_FACTOR = 6.5
DAYS = 60


def _build_cost(out: dict[str, list[dict]], clock: _Clock, rnd: random.Random, collected: str) -> None:
    ws_name = {w[0]: w[1] for w in WORKSPACES}
    daily: list[dict] = []
    for d in range(DAYS - 1, -1, -1):
        date = clock.today - dt.timedelta(days=d)
        dow = date.weekday()
        trend = 1.0 + (DAYS - d) * 0.004
        for (ws, product, sku, rtype, rid, rname, ident, itype, base, tags, serverless) in RESOURCES:
            weekday_factor = 0.55 if dow >= 5 and rtype in ("SQL_WAREHOUSE", "CLUSTER") else 1.0
            noise = 0.88 + rnd.random() * 0.24
            list_cost = base * trend * weekday_factor * noise
            if rid == SPIKE_RESOURCE and d == SPIKE_DAYS_AGO:
                list_cost *= SPIKE_FACTOR
            unit, price = SKU_PRICES[sku]
            billed = list_cost * (1 - DISCOUNT)
            bu, dept, team, env, project, cc = tags
            daily.append({
                "usage_date": date.isoformat(), "workspace_id": ws, "workspace_name": ws_name[ws],
                "billing_origin_product": product, "sku_name": sku, "usage_unit": unit, "is_serverless": serverless,
                "resource_type": rtype, "resource_id": rid, "resource_name": rname,
                "job_id": rid if rtype == "JOB" else None, "pipeline_id": rid if rtype == "PIPELINE" else None,
                "warehouse_id": rid if rtype == "SQL_WAREHOUSE" else None, "cluster_id": rid if rtype == "CLUSTER" else None,
                "endpoint_name": rname if rtype == "SERVING_ENDPOINT" else None, "app_name": rname if rtype == "APP" else None,
                "identity": ident, "identity_type": itype, "tag_business_unit": bu, "tag_department": dept,
                "tag_team": team, "tag_environment": env, "tag_project": project, "tag_cost_center": cc,
                "usage_quantity": round(list_cost / price, 3), "list_cost": round(list_cost, 2),
                "billed_cost": round(billed, 2), "discount_cost": round(list_cost - billed, 2), "collected_at": collected})
    out["cost_daily"] = daily

    hourly: list[dict] = []
    by_ws_prod: dict[tuple[str, str], float] = {}
    for r in daily:
        if r["usage_date"] == clock.day(1):
            k = (r["workspace_id"], r["billing_origin_product"])
            by_ws_prod[k] = by_ws_prod.get(k, 0.0) + r["list_cost"]
    for h in range(72, 0, -1):
        t = clock.anchor - dt.timedelta(hours=h)
        diurnal = 0.45 + 0.9 * max(0.0, 1 - abs(t.hour - 15) / 9)
        for (ws, product), day_list in sorted(by_ws_prod.items()):
            lc = day_list / 24 * diurnal * (0.9 + rnd.random() * 0.2)
            hourly.append({"usage_hour": t.isoformat() + "Z", "workspace_id": ws, "billing_origin_product": product,
                           "billed_cost": round(lc * (1 - DISCOUNT), 2), "list_cost": round(lc, 2), "collected_at": collected})
    out["cost_hourly"] = hourly

    stmts = [
        ("SELECT", "SELECT region, sum(paid_amount) FROM northwind_main.finance.gl_postings GROUP BY region", _email("hannah", "weiss")),
        ("SELECT", "SELECT * FROM northwind_clinical.patients.encounters e JOIN northwind_clinical.patients.lab_results l USING (encounter_id)", _email("grace", "kim")),
        ("MERGE", "MERGE INTO northwind_main.ops.site_kpis t USING staging.site_kpis s ON t.site_id = s.site_id", _uuid("sp/nwh-etl-prod")),
        ("SELECT", "SELECT patient_id, count(*) FROM northwind_clinical.trials.visits GROUP BY patient_id ORDER BY 2 DESC", _email("isla", "murphy")),
        ("INSERT", "INSERT INTO northwind_main.finance.ap_invoices SELECT * FROM landing.ap_invoices_raw", _uuid("sp/nwh-etl-prod")),
        ("SELECT", "SELECT date_trunc('week', usage_date), sum(billed_cost) FROM finance_views.spend GROUP BY 1", _email("sofia", "marin")),
    ]
    by_query: list[dict] = []
    for i in range(30):
        stype, text, who = stmts[i % len(stmts)]
        wh = "a1b2c3d4e5f60001" if i % 3 else "c1c2c3c4c5c60003"
        by_query.append({"statement_id": _uuid(f"stmt/{i}"), "usage_date": clock.day(i % 28), "workspace_id": WS_CLIN if wh.startswith("c1") else WS_PROD,
                         "warehouse_id": wh, "executed_by": who, "statement_type": stype, "query_preview": text[:300],
                         "duration_ms": 4000 + (i * 7919) % 900000, "read_bytes": (i + 1) * 3_100_000_000 % 900_000_000_000,
                         "attributed_list_cost": round(48.0 / (1 + i * 0.35), 2), "query_tags": _j({"team": "bi"} if i % 2 else {}),
                         "collected_at": collected})
    out["cost_by_query"] = by_query

    jobs = [
        ("880011223344", WS_PROD, "nightly-claims-load", _uuid("sp/nwh-etl-prod"), _email("ethan", "brooks"), "serverless", 30, 1, False),
        ("880022334455", WS_ML, "weekly-model-retrain", _uuid("sp/nwh-ml-training"), _email("omar", "farouk"), "job_cluster", 4, 1, False),
        ("880033445566", WS_CLIN, "trial-visits-etl", _email("isla", "murphy"), _email("isla", "murphy"), "serverless", 30, 6, False),
        ("880044556677", WS_PROD, "finance-close-report", _email("sofia", "marin"), _email("sofia", "marin"), "all_purpose", 22, 0, False),
        ("880055667788", WS_PROD, "gl-reconciliation", _uuid("sp/nwh-etl-prod"), _email("arjun", "patel"), "serverless", 30, 9, False),
        ("880066778899", WS_ML, "feature-backfill", _email("chloe", "tanaka"), _email("chloe", "tanaka"), "all_purpose", 8, 3, False),
        ("880011229999", WS_PROD, "pcc-sandbox-nightly", _uuid("sp/pcc-sandbox-etl-bot"), _email("ava", "chen"), "serverless", 30, 0, True),
    ]
    job_cost_rows = []
    for jid, ws, name, run_as, creator, kind, runs, failed, sandbox in jobs:
        spend = sum(r["billed_cost"] for r in daily if r["job_id"] == jid and r["usage_date"] >= clock.day(29))
        if not spend:
            spend = {"all_purpose": 640.0, "serverless": 85.0}.get(kind, 120.0) * (2 if failed else 1) if not sandbox else 1.2
        job_cost_rows.append({"job_id": jid, "workspace_id": ws, "job_name": name, "run_as": run_as, "creator": creator,
                              "compute_kind": kind, "runs": runs, "failed_runs": failed, "billed_cost": round(spend, 2),
                              "failed_run_cost": round(spend * failed / max(runs, 1), 2), "avg_duration_min": round(6 + (int(jid) % 90), 1),
                              "last_run_at": clock.ts(0 if runs >= 22 else 3, hours=-2), "is_sandbox": sandbox,
                              "collected_at": collected})
    out["job_cost"] = job_cost_rows

    spike_day = clock.day(SPIKE_DAYS_AGO)
    spike_actual = sum(r["billed_cost"] for r in daily if r["resource_id"] == SPIKE_RESOURCE and r["usage_date"] == spike_day)
    spike_expected = spike_actual / SPIKE_FACTOR
    ws_ml_actual = sum(r["billed_cost"] for r in daily if r["workspace_id"] == WS_ML and r["usage_date"] == spike_day)
    anomalies = []
    for scope_type, key, label, actual, expected, z, sev, drivers, d in [
        ("resource", SPIKE_RESOURCE, "Serving endpoint claims-triage-llm", spike_actual, spike_expected, 9.4, "critical",
         [{"key": "PREMIUM_SERVERLESS_REAL_TIME_INFERENCE_GPU_US_EAST", "delta_usd": round(spike_actual - spike_expected, 2)}], SPIKE_DAYS_AGO),
        ("workspace", WS_ML, "nwh-dev-ml", ws_ml_actual, ws_ml_actual - (spike_actual - spike_expected), 7.1, "critical",
         [{"key": SPIKE_RESOURCE, "delta_usd": round(spike_actual - spike_expected, 2)}], SPIKE_DAYS_AGO),
        ("product", "MODEL_SERVING", "Model serving", spike_actual, spike_expected, 8.8, "critical",
         [{"key": WS_ML, "delta_usd": round(spike_actual - spike_expected, 2)}], SPIKE_DAYS_AGO),
        ("identity", _email("grace", "kim"), "Grace Kim", 96.0, 41.0, 4.1, "medium",
         [{"key": "1101-120000-clinadhoc", "delta_usd": 55.0}], 12),
        ("sku", "PREMIUM_SQL_PRO_COMPUTE_US_EAST", "SQL Pro compute", 212.0, 118.0, 4.7, "high",
         [{"key": "c1c2c3c4c5c60003", "delta_usd": 94.0}], 19),
    ]:
        anomalies.append({"anomaly_id": _sha1(scope_type, key, clock.day(d)), "usage_date": clock.day(d), "scope_type": scope_type,
                          "scope_key": key, "scope_label": label, "actual_cost": round(actual, 2),
                          "expected_cost": round(expected, 2), "mad": round(max(expected * 0.08, 1.0), 2), "z_score": z,
                          "deviation_pct": round((actual - expected) / expected * 100, 1) if expected else None,
                          "severity": sev, "top_drivers": _j(drivers), "detected_at": clock.ts(d - 1, hours=1),
                          "collected_at": collected})
    out["cost_anomalies"] = anomalies

    # forecast: actual for the last 30 days + forecast to month end (dow-seasonal linear trend, 56-day fit)
    forecast: list[dict] = []
    month_start = clock.today.replace(day=1)
    next_month = (month_start + dt.timedelta(days=32)).replace(day=1)
    scopes = [("total", "total")] + [("workspace", w[0]) for w in WORKSPACES] + [
        ("product", p) for p in ("JOBS", "SQL", "ALL_PURPOSE", "MODEL_SERVING")]
    for scope_type, key in scopes:
        def match(r: dict) -> bool:
            return scope_type == "total" or (scope_type == "workspace" and r["workspace_id"] == key) or (
                scope_type == "product" and r["billing_origin_product"] == key)
        per_day: dict[str, float] = {}
        for r in daily:
            if match(r):
                per_day[r["usage_date"]] = per_day.get(r["usage_date"], 0.0) + r["billed_cost"]
        recent = [per_day.get(clock.day(k), 0.0) for k in range(1, 29)]
        level = sorted(recent)[len(recent) // 2] if recent else 0.0
        mtd = sum(v for dte, v in per_day.items() if dte >= month_start.isoformat())
        remaining_days = (next_month - clock.today).days - 1
        projected = mtd + level * remaining_days * 1.01
        for k in range(29, -1, -1):
            dte = clock.day(k)
            forecast.append({"scope_type": scope_type, "scope_key": key, "forecast_date": dte,
                             "actual_cost": round(per_day.get(dte, 0.0), 2), "forecast_cost": round(level, 2),
                             "p10": round(level * 0.86, 2), "p90": round(level * 1.16, 2),
                             "method": "dow-seasonal linear trend, 56-day fit", "month_to_date": round(mtd, 2),
                             "projected_month_end": round(projected, 2), "collected_at": collected})
        for k in range(1, remaining_days + 1):
            dte = (clock.today + dt.timedelta(days=k)).isoformat()
            f = level * (1 + 0.0007 * k)
            forecast.append({"scope_type": scope_type, "scope_key": key, "forecast_date": dte, "actual_cost": None,
                             "forecast_cost": round(f, 2), "p10": round(f * (0.86 - 0.004 * k), 2),
                             "p90": round(f * (1.16 + 0.006 * k), 2), "method": "dow-seasonal linear trend, 56-day fit",
                             "month_to_date": round(mtd, 2), "projected_month_end": round(projected, 2),
                             "collected_at": collected})
    out["cost_forecast"] = forecast

    spend30: dict[str, float] = {}
    for r in daily:
        if r["usage_date"] >= clock.day(29):
            spend30[r["resource_id"]] = spend30.get(r["resource_id"], 0.0) + r["billed_cost"]
    inventory = [
        ("CLUSTER", "1208-061500-nwhshared", "shared-analytics", WS_PROD, _email("ava", "chen"), "UI", "RUNNING", "i3.2xlarge", "i3.2xlarge", 2, 8, None, None, None, "14.3.x-scala2.12", False, False),
        ("CLUSTER", "1121-091200-gpudev", "gpu-dev-a100", WS_ML, _email("omar", "farouk"), "UI", "RUNNING", "p4d.24xlarge", "m5.2xlarge", 1, 2, 0, None, None, "15.4.x-gpu-ml-scala2.12", True, False),
        ("CLUSTER", "1101-120000-clinadhoc", "clinical-adhoc", WS_CLIN, _email("grace", "kim"), "UI", "TERMINATED", "r5.4xlarge", "r5.4xlarge", 4, 4, 240, None, None, "12.2.x-scala2.12", False, False),
        ("SQL_WAREHOUSE", "a1b2c3d4e5f60001", "nwh-bi-warehouse", WS_PROD, _email("liam", "okafor"), "API", "RUNNING", None, None, 1, 4, None, 10, "Medium", None, False, False),
        ("SQL_WAREHOUSE", "c1c2c3c4c5c60003", "clinical-large-wh", WS_CLIN, _email("emma", "novak"), "UI", "RUNNING", None, None, 1, 2, None, 120, "Large", None, False, False),
        ("SQL_WAREHOUSE", "a1b2c3d4e5f6sbx1", "platform-command-center-sandbox-wh", WS_PROD, _email("ava", "chen"), "API", "STOPPED", None, None, 1, 1, None, 30, "2X-Small", None, False, True),
        ("SERVING_ENDPOINT", "ep-claims-triage", "claims-triage-llm", WS_ML, _email("omar", "farouk"), "API", "READY", "GPU_LARGE", None, 1, 4, None, None, None, None, True, False),
        ("SERVING_ENDPOINT", "ep-policy-qa", "policy-qa-small", WS_ML, _email("chloe", "tanaka"), "API", "READY", "CPU", None, 0, 1, None, None, None, None, False, False),
        ("INSTANCE_POOL", "pool-0911-nwh-std", "nwh-standard-pool", WS_PROD, _email("liam", "okafor"), "API", "ACTIVE", "m5.xlarge", None, 2, 10, None, None, None, None, False, False),
        ("APP", "nwh-claims-portal", "nwh-claims-portal", WS_PROD, _email("sofia", "marin"), "API", "RUNNING", None, None, None, None, None, None, None, None, False, False),
        ("LAKEBASE_PROJECT", "nwh-ops-store", "nwh-ops-store", WS_PROD, _email("liam", "okafor"), "API", "READY", None, None, None, None, None, None, None, None, False, False),
    ]
    out["compute_inventory"] = [
        {"resource_key": f"{rtype}:{rid}", "resource_type": rtype, "resource_id": rid, "resource_name": name, "workspace_id": ws,
         "owner": owner, "cluster_source": src, "state": state, "node_type": node, "driver_node_type": driver,
         "min_workers": mn, "max_workers": mx, "autotermination_minutes": auto_t, "auto_stop_mins": auto_s,
         "warehouse_size": size, "dbr_version": dbr, "is_gpu": gpu,
         "tags": _j({"pcc_sandbox": "true"} if sandbox else ({} if rid == "1208-061500-nwhshared" else {"team": "nwh"})),
         "created_at": clock.ts(200 - i * 13), "last_state_change_at": clock.ts(i % 4, hours=-i),
         "billed_cost_30d": round(spend30.get(rid, 0.0), 2), "is_sandbox": sandbox, "collected_at": collected}
        for i, (rtype, rid, name, ws, owner, src, state, node, driver, mn, mx, auto_t, auto_s, size, dbr, gpu, sandbox)
        in enumerate(inventory)]
    util = {
        "1208-061500-nwhshared": (310.0, 9.5, 31.0, 22.0, None, 140.0, None),
        "1121-091200-gpudev": (168.0, 6.0, 18.0, 15.0, None, 120.0, None),
        "1101-120000-clinadhoc": (40.0, 42.0, 77.0, 51.0, None, 3.0, None),
        "a1b2c3d4e5f60001": (120.0, None, None, None, 18400, 22.0, None),
        "c1c2c3c4c5c60003": (168.0, None, None, None, 1200, 131.0, None),
        "a1b2c3d4e5f6sbx1": (2.0, None, None, None, 14, 1.5, None),
        "ep-claims-triage": (168.0, None, None, None, None, 61.0, 2100),
        "ep-policy-qa": (168.0, None, None, None, None, 166.0, 0),
        "pool-0911-nwh-std": (168.0, None, None, None, None, None, None),
        "nwh-claims-portal": (168.0, None, None, None, None, None, 5400),
        "nwh-ops-store": (96.0, None, None, None, None, None, None),
    }
    out["utilization"] = [
        {"resource_key": r["resource_key"], "resource_type": r["resource_type"], "running_hours": util[r["resource_id"]][0],
         "avg_cpu_pct": util[r["resource_id"]][1], "p95_cpu_pct": util[r["resource_id"]][2],
         "avg_mem_pct": util[r["resource_id"]][3], "query_count": util[r["resource_id"]][4],
         "idle_running_hours": util[r["resource_id"]][5], "requests": util[r["resource_id"]][6], "collected_at": collected}
        for r in out["compute_inventory"]]

    recs = [
        ("IDLE_CLUSTER", "high", "Cluster shared-analytics ran 140 idle hours in 7 days", "CLUSTER", "1208-061500-nwhshared", "shared-analytics", WS_PROD, _email("ava", "chen"),
         {"idle_running_hours_7d": 140, "avg_cpu_pct": 9.5}, 1420.0, "estimate: idle hours × node DBU rate × list price × 4.3 weeks, at billed discount",
         "cluster_set_autotermination", {"cluster_id": "1208-061500-nwhshared", "minutes": 30}, False),
        ("NO_AUTOTERMINATION", "high", "GPU cluster gpu-dev-a100 has auto-termination off", "CLUSTER", "1121-091200-gpudev", "gpu-dev-a100", WS_ML, _email("omar", "farouk"),
         {"autotermination_minutes": 0, "idle_running_hours_7d": 120, "is_gpu": True}, 3150.0, "estimate: idle GPU hours × DBU rate × list price × 4.3 weeks",
         "cluster_set_autotermination", {"cluster_id": "1121-091200-gpudev", "minutes": 45}, False),
        ("LONG_AUTOTERMINATION", "low", "Cluster clinical-adhoc auto-terminates after 240 min", "CLUSTER", "1101-120000-clinadhoc", "clinical-adhoc", WS_CLIN, _email("grace", "kim"),
         {"autotermination_minutes": 240}, 85.0, "estimate: average tail idle time × DBU rate", "cluster_set_autotermination",
         {"cluster_id": "1101-120000-clinadhoc", "minutes": 60}, False),
        ("WAREHOUSE_AUTOSTOP_HIGH", "low", "Sandbox warehouse auto-stops after 30 min (10 is enough)", "SQL_WAREHOUSE", "a1b2c3d4e5f6sbx1", "platform-command-center-sandbox-wh", WS_PROD, _email("ava", "chen"),
         {"auto_stop_mins": 30, "query_count_7d": 14}, 12.0, "estimate: idle minutes after the last query × warehouse DBU rate",
         "warehouse_set_autostop", {"warehouse_id": "a1b2c3d4e5f6sbx1", "auto_stop_mins": 10}, True),
        ("OVERSIZED_WAREHOUSE", "medium", "clinical-large-wh (Large) is idle 78% of its running hours", "SQL_WAREHOUSE", "c1c2c3c4c5c60003", "clinical-large-wh", WS_CLIN, _email("emma", "novak"),
         {"warehouse_size": "Large", "idle_running_hours_7d": 131, "query_count_7d": 1200, "auto_stop_mins": 120}, 1980.0,
         "estimate: (Large − Small) DBU/h × running hours × list price, at billed discount", "warehouse_resize",
         {"warehouse_id": "c1c2c3c4c5c60003", "cluster_size": "Small"}, False),
        ("ALL_PURPOSE_FOR_JOBS", "medium", "finance-close-report runs on all-purpose compute", "JOB", "880044556677", "finance-close-report", WS_PROD, _email("sofia", "marin"),
         {"compute_kind": "all_purpose", "runs_30d": 22}, 260.0, "estimate: (all-purpose − jobs) DBU rate × job DBUs", None, None, False),
        ("FAILED_JOB_SPEND", "medium", "gl-reconciliation spent on 9 failed runs in 30 days", "JOB", "880055667788", "gl-reconciliation", WS_PROD, _email("arjun", "patel"),
         {"failed_runs": 9, "runs": 30}, 70.0, "estimate: cost of failed runs (result_state ≠ SUCCEEDED)", None, None, False),
        ("IDLE_SERVING_ENDPOINT", "medium", "policy-qa-small served 0 requests in 7 days", "SERVING_ENDPOINT", "ep-policy-qa", "policy-qa-small", WS_ML, _email("chloe", "tanaka"),
         {"requests_7d": 0, "scale_to_zero": False}, 310.0, "estimate: provisioned concurrency hours × list price", "serving_scale_to_zero",
         {"endpoint_name": "policy-qa-small"}, False),
        ("OLD_RUNTIME", "low", "clinical-adhoc runs DBR 12.2 (end of support)", "CLUSTER", "1101-120000-clinadhoc", "clinical-adhoc", WS_CLIN, _email("grace", "kim"),
         {"dbr_version": "12.2.x-scala2.12"}, 0.0, "estimate: none (support / security risk)", None, None, False),
        ("UNTAGGED_SPEND", "medium", "18% of billed spend carries no business-unit tag", "OTHER", "untagged", "untagged spend", None, None,
         {"untagged_share_pct": 18, "resources": ["shared-analytics", "policy-docs-index"]}, 0.0,
         "estimate: none (allocation gap — showback cannot attribute it)", None, None, False),
    ]
    out["optimization_recs"] = [
        {"rec_id": _sha1(rtype, rid), "rec_type": rtype, "severity": sev, "title": title, "resource_type": res_t,
         "resource_id": rid, "resource_name": rname, "workspace_id": ws, "owner": owner, "evidence": _j(ev),
         "est_monthly_savings": savings, "savings_basis": basis, "action_type": action,
         "action_params": _j(params) if params is not None else None, "is_sandbox": sandbox,
         "first_seen_at": clock.ts(6 + i * 3), "collected_at": collected}
        for i, (rtype, sev, title, res_t, rid, rname, ws, owner, ev, savings, basis, action, params, sandbox) in enumerate(recs)]

    prov = [
        (1, WS_ML, _email("omar", "farouk"), "clusters.create", "CLUSTER", "1206-080000-gpux8", "gpu-burst-x8", "p4d.24xlarge × 8 workers", True, 262.0, True),
        (SPIKE_DAYS_AGO, WS_ML, _email("omar", "farouk"), "serving-endpoints.updateConfig", "SERVING_ENDPOINT", "ep-claims-triage", "claims-triage-llm", "GPU_LARGE × 4", True, 96.0, True),
        (3, WS_CLIN, _email("emma", "novak"), "databrickssql.editEndpoint", "SQL_WAREHOUSE", "c1c2c3c4c5c60003", "clinical-large-wh", "Large", False, 28.0, True),
        (4, WS_PROD, _email("liam", "okafor"), "databrickssql.startEndpoint", "SQL_WAREHOUSE", "a1b2c3d4e5f60001", "nwh-bi-warehouse", "Medium", False, 16.0, False),
        (6, WS_PROD, _email("arjun", "patel"), "clusters.create", "CLUSTER", "1202-101500-arjun", "arjun-dev", "m5.xlarge × 2 workers", False, 2.4, False),
        (9, WS_PROD, _email("sofia", "marin"), "apps.create", "APP", "nwh-claims-portal-v2", "nwh-claims-portal-v2", "Medium", False, 0.5, False),
        (12, WS_CLIN, _email("samir", "aziz"), "clusters.create", "CLUSTER", "1126-093000-samir", "samir-scratch", "r5.8xlarge × 12 workers", False, 31.0, True),
        (14, WS_PROD, _email("liam", "okafor"), "postgres.createProject", "LAKEBASE_PROJECT", "nwh-ops-store-dev", "nwh-ops-store-dev", "0.5–4 CU", False, 1.6, False),
        (17, WS_ML, _email("chloe", "tanaka"), "serving-endpoints.create", "SERVING_ENDPOINT", "ep-policy-qa", "policy-qa-small", "CPU small", False, 0.9, False),
        (20, WS_PROD, _email("ethan", "brooks"), "clusters.edit", "CLUSTER", "1208-061500-nwhshared", "shared-analytics", "i3.2xlarge × 2–8 workers", False, 9.8, False),
        (24, WS_PROD, _email("ava", "chen"), "databrickssql.createEndpoint", "SQL_WAREHOUSE", "a1b2c3d4e5f6sbx1", "platform-command-center-sandbox-wh", "2X-Small", False, 2.8, False),
        (27, WS_CLIN, _email("isla", "murphy"), "clusters.start", "CLUSTER", "1101-120000-clinadhoc", "clinical-adhoc", "r5.4xlarge × 4 workers", False, 8.2, False),
    ]
    out["provisioning_events"] = [
        {"event_id": _uuid(f"prov/{i}"), "event_time": clock.ts(d, hours=-(i % 9)), "workspace_id": ws, "actor": actor,
         "action_name": action, "resource_type": rtype, "resource_id": rid, "resource_name": rname, "size_label": size,
         "is_gpu": gpu, "est_hourly_cost": est, "is_unusual": unusual, "is_sandbox": rid == "a1b2c3d4e5f6sbx1",
         "collected_at": collected}
        for i, (d, ws, actor, action, rtype, rid, rname, size, gpu, est, unusual) in enumerate(prov)]

    labor = []
    months = sorted({(clock.today.replace(day=1) - dt.timedelta(days=31 * k)).strftime("%Y-%m") for k in range(3)})
    people = [(_ukey("ava", "chen"), "Ava Chen", "metastore_admin", 38.0), (_ukey("liam", "okafor"), "Liam Okafor", "workspace_admin", 52.0),
              (_ukey("sofia", "marin"), "Sofia Marin", "workspace_admin", 21.0), (_ukey("mia", "haddad"), "Mia Haddad", "workspace_admin", 17.5),
              (_ukey("zara", "iyer"), "Zara Iyer", "workspace_admin", 26.0), (_ukey("ethan", "brooks"), "Ethan Brooks", "operator", 33.0),
              (_ukey("arjun", "patel"), "Arjun Patel", "operator", 14.25)]
    for m_i, month in enumerate(months):
        for p_i, (pkey, pname, role, hours) in enumerate(people):
            h = round(hours * (0.85 + 0.1 * ((m_i + p_i) % 3)) * (0.5 if m_i == len(months) - 1 else 1), 2)
            labor.append({"month": month, "principal_key": pkey, "principal_name": pname, "role": role,
                          "active_hours": h, "action_count": int(h * 11 + p_i), "collected_at": collected})
    out["labor_activity"] = labor

    ws_spend = {w[0]: 0.0 for w in WORKSPACES}
    for r in daily:
        if r["usage_date"] >= clock.day(29):
            ws_spend[r["workspace_id"]] += r["billed_cost"]
    coverage_ws = {"system_tables": "live", "scim": "live", "workspace_acls": "live"}
    coverage_other = {"system_tables": "live", "scim": "not_available", "workspace_acls": "not_available"}
    out["workspaces"] = [
        {"workspace_id": wid, "workspace_name": name, "workspace_url": f"https://{name}.cloud.databricks.example",
         "status": "RUNNING", "is_monitored": True, "is_collector_workspace": own, "billed_cost_30d": round(ws_spend[wid], 2),
         "coverage": _j(coverage_ws if own else coverage_other), "collected_at": collected}
        for wid, name, own in WORKSPACES]
    total = round(sum(ws_spend.values()), 2)
    out["estate_summary"] = [{"workspaces_total": 5, "workspaces_with_spend_30d": 3, "account_billed_30d": total,
                              "collected_at": collected}]
    out["list_prices"] = [{"sku_name": sku, "cloud": "AWS", "usage_unit": unit, "price_usd": price, "collected_at": collected}
                          for sku, (unit, price) in sorted(SKU_PRICES.items())]


# ---------------------------------------------------------------------------------------------- platform tables

def _build_platform(out: dict[str, list[dict]], clock: _Clock, collected: str) -> None:
    counts = {k: len(v) for k, v in out.items()}
    cov = [
        ("scim_workspace", "security", "Workspace SCIM (users, groups, SPs)", "live", "Collector workspace only", counts.get("principals"), None),
        ("group_membership_account", "security", "Account-group membership", "partial",
         "Account groups not assigned to the workspace cannot be expanded", None, "account-level SCIM (account admin SP)"),
        ("account_admins", "security", "Account admins", "not_available", "is_account_admin is unknown, never guessed", None,
         "account API with an account-admin service principal"),
        ("uc_grants", "security", "Unity Catalog privileges + ownership", "live", "information_schema privileges, every catalog",
         counts.get("uc_grants"), None),
        ("workspace_acls", "security", "Workspace object permissions", "partial",
         "/Shared + first level and /Repos first level only (directory cap)", counts.get("workspace_acls"), None),
        ("audit_privilege_events", "security", "Privilege-relevant audit events", "live", "system.access.audit, 90 days",
         counts.get("privilege_events"), None),
        ("activity", "security", "Last activity per principal", "live", "audit + query history, 90 days", counts.get("activity"), None),
        ("data_classification", "security", "Data classification (PII)", "live", "system.data_classification.results",
         counts.get("sensitive_tables"), None),
        ("billing_cost", "cost", "Billed cost", "live", "system.billing.cost effective_cost", counts.get("cost_daily"), None),
        ("billing_cost_usage_join", "cost", "Cost ↔ usage metadata join", "partial", "match rate 97.4 % (unmatched rows count with null metadata)",
         None, None),
        ("cloud_infra_cost", "cost", "Cloud infrastructure cost (VM, storage, network)", "not_available",
         "system.billing.cloud_infra_cost is empty on this account", None, "AWS CUR / Azure Cost Management export"),
        ("attributed_cost", "cost", "Per-query attributed cost", "live", "system.billing.attributed_cost (list basis)",
         counts.get("cost_by_query"), None),
        ("node_timeline", "cost", "Cluster CPU / memory", "live", "system.compute.node_timeline, 7 days", None, None),
        ("query_history", "cost", "Warehouse query history", "live", "system.query.history, 30 days", None, None),
        ("itsm", "ops", "Support / ticket effort", "not_available", "labour estimates cover admin actions only", None,
         "ServiceNow / Jira integration"),
        ("idp_federation", "security", "IdP sign-in + MFA logs", "not_available", "Okta / Entra logs are not ingested", None,
         "Okta System Log / Entra sign-in logs"),
        ("cloud_iam", "security", "Cloud IAM behind instance profiles / storage credentials", "not_available",
         "AWS IAM roles are not inspected", None, "AWS IAM Access Analyzer export"),
        ("notifications", "ops", "Slack / email notifications", "partial", "in-app alerts only until a channel is configured", None,
         "Slack webhook or SMTP relay secret"),
    ]
    out["coverage"] = [
        {"source_key": key, "domain": dom, "label": label, "status": status, "detail": detail, "row_count": rows,
         "last_collected_at": collected if status != "not_available" else None, "integration_required": need,
         "docs_url": None, "collected_at": collected}
        for key, dom, label, status, detail, rows, need in cov]
    runs = []
    for k, (job, task, status, err) in enumerate([
        ("pcc-collect", "collect_security", "SUCCESS", None), ("pcc-collect", "collect_cost", "SUCCESS", None),
        ("pcc-collect", "analyze_security", "SUCCESS", None), ("pcc-collect", "load_serving", "SUCCESS", None),
        ("pcc-audit", "audit_events", "SUCCESS", None), ("pcc-audit", "cost_hourly", "SUCCESS", None),
        ("pcc-audit", "audit_events", "FAILED", "statement exceeded 300 s on workspace '0' window (retried next run)"),
        ("pcc-setup", "setup_uc", "SUCCESS", None),
    ]):
        started = clock.anchor - dt.timedelta(hours=k * 3)
        runs.append({"run_id": str(910000 + k), "job_name": job, "task": task, "started_at": started.isoformat() + "Z",
                     "finished_at": (started + dt.timedelta(minutes=4 + k)).isoformat() + "Z", "status": status,
                     "rows_written": _j({"rows": 1200 - k * 90}) if status == "SUCCESS" else _j({}), "error": err,
                     "snapshot_id": started.strftime("%Y%m%d%H%M%S"), "collected_at": collected})
    out["collector_runs"] = runs
    ledger = [
        ("UC_SCHEMA", SANDBOX, SANDBOX, "live-remediation sandbox schema"),
        ("UC_TABLE", f"{SANDBOX}.patients_pii_demo", "patients_pii_demo", "synthetic PII (classification-friendly)"),
        ("UC_TABLE", f"{SANDBOX}.finance_ledger_demo", "finance_ledger_demo", "synthetic ledger"),
        ("UC_TABLE", f"{SANDBOX}.ops_metrics_demo", "ops_metrics_demo", "synthetic metrics"),
        ("SERVICE_PRINCIPAL", _uuid("sp/pcc-sandbox-etl-bot"), "pcc-sandbox-etl-bot", "inert bot: MODIFY+SELECT on finance_ledger_demo"),
        ("SERVICE_PRINCIPAL", _uuid("sp/pcc-sandbox-contractor-bot"), "pcc-sandbox-contractor-bot", "inert bot: planted least-privilege finding"),
        ("SERVICE_PRINCIPAL", _uuid("sp/pcc-sandbox-reporting-bot"), "pcc-sandbox-reporting-bot", "inert bot: SELECT on ops_metrics_demo"),
        ("WORKSPACE_GROUP", "pcc-sandbox-ops", "pcc-sandbox-ops", "workspace-local group containing etl-bot"),
        ("SQL_WAREHOUSE", "a1b2c3d4e5f6sbx1", "platform-command-center-sandbox-wh", "2X-Small serverless, auto-stop 30 (planted rec)"),
        ("JOB", "880011229999", "pcc-sandbox-nightly", "no-op nightly job"),
    ]
    out["sandbox_resources"] = [
        {"resource_key": f"{rtype}:{rid}", "resource_type": rtype, "resource_id": rid, "resource_name": name,
         "created_by": _email("ava", "chen"), "created_at": clock.ts(24), "purpose": purpose, "collected_at": collected}
        for rtype, rid, name, purpose in ledger]
    out["app_settings"] = [
        {"key": "genie_space_title", "value": "Northwind Health (synthetic) · Cost & Access analytics",
         "updated_at": clock.ts(24), "collected_at": collected},
    ]


# ---------------------------------------------------------------------------------------------- public API

def _as_of_setting() -> str:
    try:
        from backend.core.config import get_settings

        return get_settings().synthetic_as_of
    except Exception:  # noqa: BLE001
        return "2026-12-08"


def estate() -> dict[str, list[dict]]:
    """Every fixture table (cached per anchor date)."""
    return _build(_as_of_setting())


def rows(table: str) -> list[dict]:
    """All synthetic rows of ``table`` ([] for an unknown table). Treat as read-only."""
    return estate().get(table, [])


def has(table: str) -> bool:
    return table in estate()


def tables() -> list[str]:
    return sorted(estate())


def as_of() -> str:
    """The estate's snapshot time (``collected_at`` of every row)."""
    return _Clock(_as_of_setting()).ts(0)


BUILDERS: dict[str, Callable[..., Any]] = {"estate": estate}
