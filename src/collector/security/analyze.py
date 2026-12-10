"""analyze_security — findings, privileged identities, capabilities and snapshot diffs from the current snapshot.

Reads the gold tables collect_security wrote (current + previous snapshot in hist_*) and privilege_events (audit
job); writes risk_findings, privileged_identities, principal_capabilities, perm_changes, perm_snapshots and fills
the derived columns of principals. Heavy filtering/aggregation runs in Spark; the rule logic is the pure, tested
code in rules.py / changes.py. READ-ONLY against the platform (only gold tables are written).
"""
import os
import sys

_d = os.path.dirname(os.path.abspath(sys.argv[0])) if sys.argv and sys.argv[0] else os.getcwd()
_ROOT = next((sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a == "--root"), None)
if _ROOT:
    sys.path.insert(0, os.path.join(_ROOT, "src"))
else:
    while _d != os.path.dirname(_d) and not os.path.isdir(os.path.join(_d, "collector", "common")):
        _d = os.path.dirname(_d)
    sys.path.insert(0, _d)

import datetime as _dt  # noqa: E402
import json  # noqa: E402
import time  # noqa: E402
from typing import Optional  # noqa: E402

from collector.common import spark_io  # noqa: E402
from collector.common.args import parse_args  # noqa: E402
from collector.security import changes as chg  # noqa: E402
from collector.security import model, rules  # noqa: E402

TASK = "analyze_security"
UTC = _dt.timezone.utc


def _extra(p):
    p.add_argument("--max-workspace-admins", dest="max_workspace_admins", type=int, default=10)
    p.add_argument("--dormant-days", dest="dormant_days", type=int, default=30)
    p.add_argument("--broad-group-min", dest="broad_group_min", type=int, default=500)
    p.add_argument("--prod-catalog-regex", dest="prod_catalog_regex", default=r"(?i)prod")
    p.add_argument("--activity-window-days", dest="activity_window_days", type=int, default=90)
    p.add_argument("--snapshot-id", dest="snapshot_id", default="")


def log(msg: str) -> None:
    print(f"[{TASK}] {_dt.datetime.now(tz=UTC).strftime('%H:%M:%S')} {msg}", flush=True)


def rows(df) -> list[dict]:
    return [r.asDict() for r in df.collect()]


def latest_snapshots(spark, args, override: str = "") -> tuple[str, Optional[str], Optional[_dt.datetime]]:
    """(current, previous, current collect started_at) from collector_runs + hist_uc_grants."""
    runs = spark_io.fq(args, "collector_runs")
    cur = override or None
    started = None
    if spark_io.table_exists(spark, runs) and not cur:
        r = spark.sql(f"SELECT snapshot_id, started_at FROM {runs} WHERE task = 'collect_security' AND status = 'ok' "
                      f"ORDER BY started_at DESC LIMIT 1").collect()
        if r:
            cur, started = r[0]["snapshot_id"], r[0]["started_at"]
    hist = spark_io.fq(args, "hist_uc_grants")
    if not spark_io.table_exists(spark, hist):
        raise RuntimeError("hist_uc_grants does not exist — run collect_security first")
    snaps = [r["snapshot_id"] for r in spark.sql(f"SELECT DISTINCT snapshot_id FROM {hist}").collect()]
    snaps.sort()
    if cur is None or cur not in snaps:
        cur = snaps[-1]
    older = [s for s in snaps if s < cur]
    return cur, (older[-1] if older else None), started


# ───────────────────────────────────────────────────────────────── diff ──
DIFF_SPECS = {
    # domain: (hist table, key expr, where, select of change-source columns)
    "uc_grant": ("hist_uc_grants", "grant_key", "inherited_from IS NULL AND NOT is_ownership",
                 "principal_key, grantee AS principal_name, securable_type, securable_full_name AS securable, "
                 "privilege, is_sensitive, is_sandbox"),
    "ownership": ("hist_uc_grants", "grant_key", "is_ownership",
                  "principal_key, grantee AS principal_name, securable_type, securable_full_name AS securable, "
                  "privilege, true AS is_sensitive, is_sandbox"),
    "workspace_acl": ("hist_workspace_acls", "acl_key", "NOT inherited",
                      "principal_key, principal_name, object_type AS securable_type, object_id AS securable, "
                      "permission_level AS privilege, is_sensitive, is_sandbox"),
    "group_membership": ("hist_group_members", "concat(group_key, '|', member_key)", "depth = 1",
                         "member_key AS principal_key, member_name AS principal_name, 'GROUP' AS securable_type, "
                         "group_name AS securable, 'MEMBER' AS privilege, group_name = 'admins' AS is_sensitive, "
                         "false AS is_sandbox"),
}


def spark_diff(spark, args, domain: str, prev: str, cur: str, detected_at: _dt.datetime) -> list[dict]:
    table, key, where, cols = DIFF_SPECS[domain]
    t = spark_io.fq(args, table)
    if not spark_io.table_exists(spark, t):
        return []
    base = f"SELECT {key} AS k, {cols} FROM {t} WHERE snapshot_id = '{{s}}' AND ({where})"
    c = spark.sql(base.format(s=cur))
    p = spark.sql(base.format(s=prev))
    out = []
    for ctype, a, b in (("ADDED", c, p), ("REMOVED", p, c)):
        for r in a.join(b.select("k"), "k", "left_anti").collect():
            out.append(chg.change_row(domain, ctype, r.asDict(), prev, cur, detected_at))
    return out


def principal_snapshot(spark, args, snap: str) -> list[dict]:
    t = spark_io.fq(args, "hist_principals")
    if not spark_io.table_exists(spark, t):
        return []
    return rows(spark.sql(f"SELECT principal_key, name, entitlements, is_workspace_admin, is_metastore_admin "
                          f"FROM {t} WHERE snapshot_id = '{snap}'"))


# ───────────────────────────────────────────────────────────────── main ──
def analyze(spark, args, snap: str) -> dict:
    t0 = time.time()
    now = spark_io.utcnow()
    prev = args.previous_snapshot
    snap_ts = spark_io.snapshot_ts(snap)
    ws_ids = spark_io.workspace_ids(args)
    self_ws = spark_io.current_workspace_id()
    T = {n: spark_io.fq(args, n) for n in ("principals", "group_members", "uc_grants", "workspace_acls", "activity",
                                           "unused_grants", "sensitive_tables", "privilege_events", "risk_findings",
                                           "perm_changes", "sandbox_resources", "perm_snapshots")}
    log(f"snapshot {snap} (previous {prev}); workspaces {ws_ids}")
    timings: dict[str, float] = {}

    # ── inputs (small) ──
    principals = rows(spark.table(T["principals"]))
    closure = rows(spark.table(T["group_members"]))
    activity = {r["principal_key"]: r for r in rows(spark.table(T["activity"]))} \
        if spark_io.table_exists(spark, T["activity"]) else {}
    ledger = rows(spark.table(T["sandbox_resources"])) if spark_io.table_exists(spark, T["sandbox_resources"]) else []
    ms_row = spark.sql(f"SELECT securable_full_name FROM {T['uc_grants']} WHERE securable_type = 'METASTORE' "
                       f"AND is_ownership LIMIT 1").collect()
    metastore_id = ms_row[0][0] if ms_row else ""

    # directory for resolving audit targets (same rules as collect)
    lookup = {}
    for p in principals:
        lookup.setdefault(str(p["name"] or "").lower(), (p["principal_key"], p["principal_type"], p["source"]))
        if p.get("display_name") and p["principal_type"] in (model.SP, model.USER):
            lookup.setdefault(str(p["display_name"]).lower(), (p["principal_key"], p["principal_type"], p["source"]))

    def resolve(s):
        return model.resolve_grantee(s, lookup)[0]

    sandbox_keys = set()
    for r in ledger:
        rt, rid, rname = str(r.get("resource_type") or "").upper(), r.get("resource_id"), r.get("resource_name")
        if rt == "SERVICE_PRINCIPAL" and rid:
            sandbox_keys.add(model.sp_key(rid))
        if rt == "WORKSPACE_GROUP" and rname:
            sandbox_keys.add(model.group_key(rname))
    prm = rules.Params(max_workspace_admins=args.max_workspace_admins, dormant_days=args.dormant_days,
                       broad_group_min=args.broad_group_min, prod_catalog_regex=args.prod_catalog_regex,
                       activity_window_days=args.activity_window_days, workspace_id=self_ws,
                       metastore_id=metastore_id, sandbox_prefix=f"{args.catalog}.{args.sandbox_schema}",
                       sandbox_principals=frozenset(sandbox_keys), now=now)
    ctx = rules.Ctx(principals, closure, activity, prm)

    # privilege_events (audit job) — may be absent on a fresh install
    events: list[dict] = []
    has_events = spark_io.table_exists(spark, T["privilege_events"])
    if has_events:
        lo = (spark_io.snapshot_ts(prev) if prev else snap_ts) - _dt.timedelta(hours=2)
        lo = min(lo, now - _dt.timedelta(days=prm.escalation_days))
        events = chg.explode_targets(rows(spark.sql(
            f"SELECT event_id, event_time, service_name, action_name, actor, target_principal, securable_type, "
            f"securable, privileges_added, privileges_removed, change_kind, status_code, is_sandbox "
            f"FROM {T['privilege_events']} WHERE event_time >= TIMESTAMP '{lo.strftime('%Y-%m-%d %H:%M:%S')}' "
            f"AND change_kind <> 'OTHER'")))
    timings["load_s"] = round(time.time() - t0, 1)

    # ── perm_changes: diff vs the previous snapshot + audit correlation ──
    tc = time.time()
    new_changes: list[dict] = []
    if prev:
        for dom in ("uc_grant", "ownership", "workspace_acl", "group_membership"):
            new_changes += spark_diff(spark, args, dom, prev, snap, snap_ts)
        pp, pc = principal_snapshot(spark, args, prev), principal_snapshot(spark, args, snap)
        new_changes += chg.diff(chg.admin_keys(pp, workspace_id=self_ws, metastore_id=metastore_id),
                                chg.admin_keys(pc, workspace_id=self_ws, metastore_id=metastore_id),
                                domain="admin", from_snapshot=prev, to_snapshot=snap, detected_at=snap_ts)
        new_changes += chg.diff(chg.entitlement_keys(pp), chg.entitlement_keys(pc), domain="entitlement",
                                from_snapshot=prev, to_snapshot=snap, detected_at=snap_ts)
        chg.correlate(new_changes, events, from_ts=spark_io.snapshot_ts(prev), to_ts=snap_ts, resolve=resolve)
    changes_ddl = ("change_id STRING, detected_at TIMESTAMP, change_type STRING, domain STRING, principal_key STRING, "
                   "principal_name STRING, securable_type STRING, securable STRING, privilege STRING, "
                   "from_snapshot STRING, to_snapshot STRING, actor STRING, event_time TIMESTAMP, "
                   "audit_event_id STRING, is_sensitive BOOLEAN, is_sandbox BOOLEAN")
    n_changes = spark_io.write_gold(spark, spark_io.rows_to_df(spark, new_changes, changes_ddl), args, "perm_changes",
                                    snapshot_id=snap, mode="merge", merge_keys=["change_id"],
                                    retain=("detected_at", 90))
    recent_changes = rows(spark.sql(
        f"SELECT * FROM {T['perm_changes']} WHERE detected_at >= current_timestamp() - INTERVAL "
        f"{prm.escalation_days} DAYS"))
    timings["perm_changes_s"] = round(time.time() - tc, 1)
    log(f"perm_changes: {len(new_changes)} new ({n_changes} merged), {len(recent_changes)} in the last "
        f"{prm.escalation_days} days")

    # ── rule inputs from uc_grants / workspace_acls (filtered in Spark) ──
    tr = time.time()
    uc = T["uc_grants"]
    cols = ("grant_key, securable_type, securable_full_name, catalog_name, schema_name, object_name, grantee, "
            "principal_key, grantee_type, privilege, is_ownership, inherited_from, grantor, is_sensitive, "
            "is_broad_grantee, data_sensitivity, is_sandbox")
    catalog_grants = rows(spark.sql(
        f"SELECT {cols} FROM {uc} WHERE securable_type = 'CATALOG' AND NOT is_ownership AND inherited_from IS NULL "
        f"AND privilege IN ('ALL_PRIVILEGES', 'MANAGE', 'MODIFY')"))
    pii_table_grants = rows(spark.sql(
        f"SELECT {cols} FROM {uc} WHERE securable_type = 'TABLE' AND data_sensitivity = 'pii' "
        f"AND privilege IN ('SELECT', 'ALL_PRIVILEGES') AND is_broad_grantee"))
    direct_user_grants = rows(spark.sql(
        f"SELECT {cols} FROM {uc} WHERE grantee_type = 'USER' AND securable_type IN ('CATALOG', 'SCHEMA') "
        f"AND inherited_from IS NULL AND NOT is_ownership"))
    metastore_grants = rows(spark.sql(f"SELECT {cols} FROM {uc} WHERE securable_type = 'METASTORE'"))
    orphan_grants = rows(spark.sql(
        f"SELECT {', '.join('g.' + c.strip() for c in cols.split(','))} FROM {uc} g JOIN {T['principals']} p "
        f"ON p.principal_key = g.principal_key WHERE g.inherited_from IS NULL AND "
        f"((p.active = false AND p.principal_type IN ('USER', 'SERVICE_PRINCIPAL')) OR "
        f"(p.principal_type = 'UNKNOWN' AND p.source <> 'system_group'))"))
    owner_rows = rows(spark.sql(
        f"SELECT {cols} FROM {uc} WHERE is_ownership AND securable_type IN ('CATALOG', 'EXTERNAL_LOCATION', "
        f"'STORAGE_CREDENTIAL', 'CREDENTIAL', 'METASTORE')"))
    catalog_owners = {r["securable_full_name"]: r["grantee"] for r in owner_rows if r["securable_type"] == "CATALOG"}
    unused = rows(spark.table(T["unused_grants"])) if spark_io.table_exists(spark, T["unused_grants"]) else []
    pii_names = sorted({r["securable_full_name"] for r in pii_table_grants})
    sensitive = {}
    if pii_names and spark_io.table_exists(spark, T["sensitive_tables"]):
        sensitive = {r["table_full_name"]: r for r in rows(spark.table(T["sensitive_tables"]).select(
            "table_full_name", "classes"))}
    acls = rows(spark.sql(f"SELECT * FROM {T['workspace_acls']} WHERE NOT inherited")) \
        if spark_io.table_exists(spark, T["workspace_acls"]) else []
    # per-principal holdings (direct only) + tier signals
    internal = internal_predicate()
    hold = {r["principal_key"]: r for r in rows(spark.sql(f"""
        SELECT principal_key,
               count_if(NOT is_ownership AND inherited_from IS NULL) AS uc_direct,
               count_if(is_ownership) AS uc_owned,
               count_if(NOT is_ownership AND inherited_from IS NULL AND privilege = 'MANAGE') AS uc_manage,
               count_if(NOT is_ownership AND inherited_from IS NULL AND is_sensitive) AS uc_sensitive,
               count_if(inherited_from IS NULL AND NOT {internal}) AS uc_holdings_not_managed
        FROM {uc} GROUP BY principal_key"""))}
    timings["rule_inputs_s"] = round(time.time() - tr, 1)
    log(f"inputs: catalog {len(catalog_grants)}, pii {len(pii_table_grants)}, direct-user {len(direct_user_grants)}, "
        f"metastore {len(metastore_grants)}, orphan {len(orphan_grants)}, owners {len(owner_rows)}, "
        f"unused {len(unused)}, acls {len(acls)}, events {len(events)}")

    holdings: dict[str, dict] = {}
    for k, h in hold.items():
        holdings[k] = {"direct_grant_count": int(h["uc_direct"]), "owned_object_count": int(h["uc_owned"]),
                       "manage": int(h["uc_manage"]), "sensitive": int(h["uc_sensitive"]),
                       "actionable": int(h["uc_holdings_not_managed"])}
    for a in acls:
        h = holdings.setdefault(a["principal_key"], {"direct_grant_count": 0, "owned_object_count": 0, "manage": 0,
                                                    "sensitive": 0, "actionable": 0})
        h["actionable"] = h.get("actionable", 0) + 1
        lvl = str(a["permission_level"] or "").upper()
        if lvl == "IS_OWNER":
            h["owned_object_count"] += 1
        else:
            h["direct_grant_count"] += 1
        if lvl in ("CAN_MANAGE", "MANAGE"):
            h["manage"] += 1
        if a.get("is_sensitive"):
            h["sensitive"] += 1

    # ── findings ──
    tf = time.time()
    sink = rules.FindingSink(ctx)
    rules.rules_admin(ctx, sink)
    rules.rules_uc(ctx, sink, catalog_grants=catalog_grants, pii_table_grants=pii_table_grants,
                   direct_user_grants=direct_user_grants, metastore_grants=metastore_grants,
                   orphan_grants=orphan_grants, owner_rows=owner_rows, unused=unused, sensitive_tables=sensitive,
                   catalog_owners=catalog_owners)
    rules.rules_workspace(ctx, sink, acls)
    rules.rules_identity(ctx, sink, holdings)
    rules.rules_escalation(ctx, sink, recent_changes, events, resolve)
    previous_first_seen = {}
    if spark_io.table_exists(spark, T["risk_findings"]):
        previous_first_seen = {r["finding_id"]: r["first_seen_at"] for r in
                               spark.table(T["risk_findings"]).select("finding_id", "first_seen_at").collect()}
    findings = rules.sort_findings(rules.carry_first_seen(list(sink.rows.values()), previous_first_seen, now))
    carried = sum(1 for f in findings if f["finding_id"] in previous_first_seen)
    timings["findings_s"] = round(time.time() - tf, 1)

    # ── privileged identities + capabilities ──
    tp = time.time()
    priv_h, cap_h = privilege_holdings(spark, uc, acls, principals, prm)
    grant_events = []
    if has_events:
        grant_events = chg.explode_targets(rows(spark.sql(
            f"SELECT target_principal, securable, securable_type, change_kind, max(event_time) AS event_time, "
            f"max_by(actor, event_time) AS actor FROM {T['privilege_events']} "
            f"WHERE change_kind IN ('GRANT', 'ADMIN_ADD', 'OWNER_CHANGE', 'ACL_CHANGE', 'GROUP_ADD') "
            f"AND (status_code IS NULL OR status_code < 400) AND target_principal IS NOT NULL "
            f"GROUP BY target_principal, securable, securable_type, change_kind")))
    grant_index = build_grant_index(grant_events, resolve, self_ws)
    privileged = rules.build_privileged(ctx, priv_h, grant_index)
    capabilities = rules.build_capabilities(ctx, cap_h)
    timings["privileged_s"] = round(time.time() - tp, 1)

    # ── principals derived columns ──
    member_of = ctx.member_of
    sev_by_principal: dict[str, list[str]] = {}
    for f in findings:
        if f.get("principal_key"):
            sev_by_principal.setdefault(f["principal_key"], []).append(f["severity"])
    for p in principals:
        k = p["principal_key"]
        h = holdings.get(k) or {}
        p["direct_grant_count"] = int(h.get("direct_grant_count") or 0)
        p["owned_object_count"] = int(h.get("owned_object_count") or 0)
        p["privilege_tier"] = rules.effective_tier(p, holdings, member_of.get(k, []), ctx.broad)
        if p["principal_type"] in (model.USER, model.SP):
            last = ctx.last_seen(k)
            p["last_activity_at"] = last
            p["dormant_days"] = rules.dormant_days_for(last, now)
        else:
            p["last_activity_at"], p["dormant_days"] = None, None
        p["risk_score"] = rules.risk_score(sev_by_principal.get(k, []))

    # ── writes ──
    tw = time.time()
    out = {}
    f_ddl = ("finding_id STRING, rule_id STRING, category STRING, severity STRING, title STRING, principal_key STRING, "
             "principal_type STRING, principal_name STRING, securable_type STRING, securable STRING, privilege STRING, "
             "permission_path STRING, evidence STRING, recommendation STRING, remediation_action STRING, "
             "remediation_params STRING, is_sandbox BOOLEAN, control_refs STRING, first_seen_at TIMESTAMP, "
             "last_seen_at TIMESTAMP")
    out["risk_findings"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, findings, f_ddl), args,
                                               "risk_findings", snapshot_id=snap)
    pi_ddl = ("priv_key STRING, principal_key STRING, principal_type STRING, principal_name STRING, "
              "privilege_kind STRING, target_type STRING, target STRING, source STRING, path STRING, "
              "last_activity_at TIMESTAMP, dormant_days INT, granted_at TIMESTAMP, granted_by STRING, "
              "is_sandbox BOOLEAN")
    out["privileged_identities"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, privileged, pi_ddl), args,
                                                       "privileged_identities", snapshot_id=snap)
    cap_ddl = "principal_key STRING, principal_type STRING, principal_name STRING, capability STRING, source STRING"
    out["principal_capabilities"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, capabilities, cap_ddl),
                                                        args, "principal_capabilities", snapshot_id=snap)
    p_ddl = ("principal_key STRING, principal_type STRING, scim_id STRING, name STRING, display_name STRING, "
             "application_id STRING, active BOOLEAN, source STRING, entitlements STRING, is_workspace_admin BOOLEAN, "
             "is_metastore_admin BOOLEAN, is_account_admin BOOLEAN, group_count INT, direct_grant_count INT, "
             "owned_object_count INT, privilege_tier STRING, last_activity_at TIMESTAMP, dormant_days INT, "
             "risk_score INT")
    out["principals"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, principals, p_ddl), args, "principals",
                                            snapshot_id=snap)
    out["perm_changes_new"] = len(new_changes)
    timings["writes_s"] = round(time.time() - tw, 1)

    # ── perm_snapshots ──
    by_sev: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_rule[f["rule_id"]] = by_rule.get(f["rule_id"], 0) + 1
    counts = spark.sql(f"""SELECT
        (SELECT count(*) FROM {uc}) AS uc_grants,
        (SELECT count_if(inherited_from IS NULL AND NOT is_ownership) FROM {uc}) AS uc_grants_direct,
        (SELECT count_if(is_ownership) FROM {uc}) AS ownership_rows,
        (SELECT count(*) FROM {T['workspace_acls']}) AS workspace_acls,
        (SELECT count(*) FROM {T['group_members']}) AS group_members""").collect()[0].asDict()
    ptypes: dict[str, int] = {}
    for p in principals:
        ptypes[p["principal_type"]] = ptypes.get(p["principal_type"], 0) + 1
    cov = {r["source_key"]: r["status"] for r in spark.sql(
        f"SELECT source_key, status FROM {spark_io.fq(args, 'coverage')} WHERE domain = 'security'").collect()}
    partial = sorted(k for k, v in cov.items() if v == "partial" and k not in ("group_membership_account",))
    priv_keys = {r["principal_key"] for r in privileged}
    pk_type = {p["principal_key"]: p["principal_type"] for p in principals}
    pk_dormant = {p["principal_key"]: p.get("dormant_days") for p in principals}
    dormant_priv = {k for k in priv_keys if pk_type.get(k) in (model.USER, model.SP)
                    and rules.is_dormant(pk_dormant.get(k), prm.dormant_days)}
    orphaned = {f["principal_key"] for f in findings if f["category"] == "ORPHANED_IDENTITY" and f.get("principal_key")}
    counts.update({"findings_total": len(findings), "findings_critical": by_sev.get("critical", 0),
                   "findings_high": by_sev.get("high", 0), "findings_medium": by_sev.get("medium", 0),
                   "findings_low": by_sev.get("low", 0),
                   "workspace_admins": sum(1 for p in principals if p.get("is_workspace_admin")
                                           and p["principal_type"] in (model.USER, model.SP)),
                   "metastore_admins": sum(1 for p in principals if p.get("is_metastore_admin") is True),
                   "dormant_privileged": len(dormant_priv), "orphaned": len(orphaned),
                   "privileged_identity_rows": len(privileged),
                   "suppressed_platform_managed": dict(sorted(sink.suppressed.items()))})
    counts.update({"principals": len(principals), "principals_by_type": ptypes,
                   "groups": ptypes.get(model.GROUP, 0), "findings": len(findings), "findings_by_severity": by_sev,
                   "findings_by_rule": by_rule, "privileged_identities": len(priv_keys),
                   "principal_capabilities": len(capabilities), "perm_changes": len(new_changes),
                   "first_seen_carried": carried, "activity": len(activity), "unused_grants": len(unused),
                   "privilege_events_used": len(events)})
    started = args.collect_started_at or snap_ts
    finished = spark_io.utcnow()
    notes = [f"previous snapshot {prev}" if prev else "first snapshot — no diff",
             f"{sum(sink.suppressed.values())} findings on Databricks-managed __databricks_internal* catalogs "
             f"not raised",
             f"{carried}/{len(findings)} findings carried first_seen_at from the previous run"]
    if not has_events:
        notes.append("privilege_events not available yet — escalation rules used snapshot diffs only")
    if partial:
        notes.append("partial sources: " + ", ".join(partial))
    snap_row = {"snapshot_id": snap, "collected_at": snap_ts, "finished_at": finished,
                "duration_s": round((finished - (started if started.tzinfo else started.replace(tzinfo=UTC))
                                     ).total_seconds(), 1),
                "counts": json.dumps(counts, default=str, sort_keys=True), "status": "partial" if partial else "ok",
                "notes": "; ".join(notes), "collected_by": current_user(spark)}
    s_ddl = ("snapshot_id STRING, collected_at TIMESTAMP, finished_at TIMESTAMP, duration_s DOUBLE, counts STRING, "
             "status STRING, notes STRING, collected_by STRING")
    out["perm_snapshots"] = spark_io.write_gold(spark, spark_io.rows_to_df(spark, [snap_row], s_ddl), args,
                                                "perm_snapshots", snapshot_id=snap, mode="merge",
                                                merge_keys=["snapshot_id"])
    timings["total_s"] = round(time.time() - t0, 1)
    log(f"findings by rule {json.dumps(by_rule, sort_keys=True)}; timings {json.dumps(timings)}")
    return {**out, "findings_by_severity": by_sev, "timings": timings}


def current_user(spark) -> Optional[str]:
    try:
        return spark.sql("SELECT current_user() AS u").collect()[0]["u"]
    except Exception:  # noqa: BLE001
        return None


def internal_predicate(col: str = "securable_full_name") -> str:
    """SQL: the securable sits in a Databricks-managed catalog (rules.INTERNAL_SECURABLE_PREFIXES)."""
    return "(" + " OR ".join(f"left(lower({col}), {len(x)}) = '{x}'" for x in rules.INTERNAL_SECURABLE_PREFIXES) + ")"


def privilege_holdings(spark, uc: str, acls: list[dict], principals: list[dict], prm: rules.Params
                       ) -> tuple[list[rules.Holding], list[rules.Holding]]:
    """Direct holdings for privileged_identities (one per target) and capabilities (aggregated per principal).

    Databricks-managed catalogs are excluded (their grants are platform-maintained; see rules.is_platform_managed).
    """
    H = rules.Holding
    priv: list[H] = []
    regex = spark_io.sql_str(prm.prod_catalog_regex)
    uc = f"(SELECT * FROM {uc} WHERE NOT {internal_predicate()})"
    for r in spark.sql(f"""
        SELECT principal_key, kind, securable_type, securable_full_name, privilege, is_sandbox FROM (
          SELECT *, 'CATALOG_OWNER' AS kind FROM {uc} WHERE is_ownership AND securable_type = 'CATALOG'
          UNION ALL SELECT *, 'METASTORE_PRIVILEGE' FROM {uc}
            WHERE securable_type = 'METASTORE' AND NOT is_ownership AND is_sensitive
          UNION ALL SELECT *, 'MANAGE_GRANT' FROM {uc}
            WHERE inherited_from IS NULL AND NOT is_ownership AND privilege = 'MANAGE'
          UNION ALL SELECT *, 'ALL_PRIVILEGES_CATALOG' FROM {uc}
            WHERE securable_type = 'CATALOG' AND inherited_from IS NULL AND privilege = 'ALL_PRIVILEGES')
        """).collect():
        priv.append(H(r["principal_key"], r["kind"], r["securable_type"], r["securable_full_name"],
                      f"{r['privilege']} on {r['securable_type']} {r['securable_full_name']}", bool(r["is_sandbox"])))
    cap: list[H] = []
    for r in spark.sql(f"""
        SELECT principal_key, cap, count(*) AS n, min(concat(privilege, ' on ', securable_type, ' ',
               securable_full_name)) AS sample, max(is_sandbox) AS sb FROM (
          SELECT *, 'CATALOG_OWNER' AS cap FROM {uc} WHERE is_ownership AND securable_type = 'CATALOG'
          UNION ALL SELECT *, 'GRANT_MANAGER' FROM {uc}
            WHERE inherited_from IS NULL AND (is_ownership OR privilege = 'MANAGE')
          UNION ALL SELECT *, 'BILLING_READER' FROM {uc}
            WHERE inherited_from IS NULL AND NOT is_ownership AND lower(catalog_name) = 'system'
              AND (schema_name IS NULL OR lower(schema_name) = 'billing') AND privilege IN ('SELECT', 'ALL_PRIVILEGES')
          UNION ALL SELECT *, 'AUDIT_READER' FROM {uc}
            WHERE inherited_from IS NULL AND NOT is_ownership AND lower(catalog_name) = 'system'
              AND (schema_name IS NULL OR lower(schema_name) = 'access') AND privilege IN ('SELECT', 'ALL_PRIVILEGES')
          UNION ALL SELECT *, 'EXTERNAL_DATA_ADMIN' FROM {uc}
            WHERE securable_type = 'METASTORE' AND NOT is_ownership
              AND privilege IN ('CREATE_EXTERNAL_LOCATION', 'CREATE_STORAGE_CREDENTIAL')
          UNION ALL SELECT *, 'PROD_DATA_WRITER' FROM {uc}
            WHERE securable_type = 'CATALOG' AND inherited_from IS NULL
              AND (is_ownership OR privilege IN ('MODIFY', 'ALL_PRIVILEGES')) AND catalog_name RLIKE {regex})
        GROUP BY principal_key, cap""").collect():
        n = int(r["n"])
        cap.append(H(r["principal_key"], r["cap"], "UC", f"{n} securable{'s' if n != 1 else ''}",
                     r["sample"] + (f" (+{n - 1} more)" if n > 1 else ""), bool(r["sb"])))
    # workspace ACL holdings
    agg: dict[tuple[str, str], list[dict]] = {}
    for a in acls:
        lvl = str(a.get("permission_level") or "").upper()
        ot = a["object_type"]
        obj = f"{ot} {a.get('object_name') or a['object_id']}"
        if ot == "secret_scope" and lvl == "MANAGE":
            priv.append(H(a["principal_key"], "SECRET_SCOPE_MANAGE", ot, a["object_id"], f"MANAGE on {obj}",
                          bool(a.get("is_sandbox"))))
            agg.setdefault((a["principal_key"], "SECRET_MANAGER"), []).append(a)
        elif ot == "tokens":
            if lvl == "CAN_MANAGE":
                priv.append(H(a["principal_key"], "TOKEN_ADMIN", ot, "authorization/tokens", "CAN_MANAGE on tokens"))
            if lvl in ("CAN_USE", "CAN_MANAGE"):
                agg.setdefault((a["principal_key"], "TOKEN_CREATOR"), []).append(a)
        elif ot != "passwords" and lvl in ("CAN_MANAGE", "IS_OWNER", "MANAGE"):
            priv.append(H(a["principal_key"], "WORKSPACE_OBJECT_MANAGE", ot, str(a["object_id"]), f"{lvl} on {obj}",
                          bool(a.get("is_sandbox"))))
        if ot == "job" and lvl in ("CAN_MANAGE", "IS_OWNER"):
            agg.setdefault((a["principal_key"], "JOB_MANAGER"), []).append(a)
    for (pk, capname), lst in agg.items():
        lst.sort(key=lambda x: str(x.get("object_name") or x["object_id"]))
        a0 = lst[0]
        n = len(lst)
        cap.append(H(pk, capname, "WORKSPACE", f"{n} object{'s' if n != 1 else ''}",
                     f"{a0['permission_level']} on {a0['object_type']} {a0.get('object_name') or a0['object_id']}"
                     + (f" (+{n - 1} more)" if n > 1 else ""), any(x.get("is_sandbox") for x in lst)))
    # entitlements (direct; groups expand to members in rules.expand_holdings)
    for p in principals:
        for e in rules._json_list(p.get("entitlements")):
            if e.get("value") == "allow-cluster-create" and e.get("via") is None:
                priv.append(H(p["principal_key"], "ENTITLEMENT_CLUSTER_CREATE", "ENTITLEMENT", "allow-cluster-create",
                              "entitlement allow-cluster-create"))
                cap.append(H(p["principal_key"], "COMPUTE_CREATOR", "ENTITLEMENT", "allow-cluster-create",
                             "entitlement allow-cluster-create"))
    return priv, cap


def build_grant_index(events: list[dict], resolve, workspace_id: str) -> dict[tuple[str, str], dict]:
    """(principal_key, target) → latest {granted_at, granted_by} from privilege_events."""
    idx: dict[tuple[str, str], dict] = {}
    for e in sorted(events, key=lambda x: str(x.get("event_time"))):
        kind = e.get("change_kind")
        if kind not in ("GRANT", "ADMIN_ADD", "OWNER_CHANGE", "ACL_CHANGE", "GROUP_ADD") or not e.get("target_principal"):
            continue
        pk = resolve(e["target_principal"])
        target = workspace_id if kind == "ADMIN_ADD" and str(e.get("securable_type") or "").upper() in (
            "WORKSPACE", "GROUP") else str(e.get("securable") or "")
        idx[(pk, target)] = {"granted_at": e.get("event_time"), "granted_by": e.get("actor")}
    return idx


def main() -> None:
    args = parse_args(_extra)
    spark = spark_io.get_spark()
    cur, prev, started = latest_snapshots(spark, args, args.snapshot_id)
    args.snapshot_id = cur
    args.previous_snapshot = prev
    args.collect_started_at = started
    spark_io.run_task(None, TASK, analyze, args, spark=spark)


if __name__ == "__main__" or globals().get("__file__") is None:
    main()
