#!/usr/bin/env python3
"""Generate ``app/backend/platform/data_model.json`` — the ER explorer model behind ``GET /api/data-model``.

Built ONLY from the shipped definitions, never from a live store:

* ``contracts/data_contract.md`` — every gold table (Delta, ``platform_cc``) and which ones are copied to Lakebase
  ``pcc_serving`` (``serve: yes``); column names + notes; ``hist_*`` history tables; column types from
  ``app/backend/core/catalog.py`` (which a core test keeps equal to the contract), else inferred from the name;
* ``contracts/app_store.md`` — the app's own Lakebase schema ``pcc``; column types and primary keys from the
  foundation migration ``001_core.sql`` plus this track's ``1NN_*.sql`` files;
* ``src/setup/setup_uc.py`` — the remediation sandbox tables (``SANDBOX_TABLES``, read with ``ast``, not imported).

Declared metadata lives here: the 8 business domains (every table in exactly one), the logical foreign keys
(documented joins — Delta / UC and the serving copy enforce none) and the level-0 architecture (system tables and
REST APIs outside the boundary, "read-only link"). Logical schema names are used (``platform_cc``, ``pcc_serving``,
``pcc``, ``platform_cc_sandbox``); the endpoint maps them onto the deployment's configured names at serve time.

    python3 scripts/build_data_model.py            # write the JSON
    python3 scripts/build_data_model.py --check    # exit 1 if the committed JSON is stale (the drift test does this)
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "app" / "backend" / "platform" / "data_model.json"
CONTRACT = ROOT / "contracts" / "data_contract.md"
APP_STORE = ROOT / "contracts" / "app_store.md"
MIGRATIONS = ROOT / "app" / "backend" / "core" / "migrations"
SETUP_UC = ROOT / "src" / "setup" / "setup_uc.py"

GOLD, SERVING, APP, SANDBOX = "platform_cc", "pcc_serving", "pcc", "platform_cc_sandbox"
LAYERS = {GOLD: "gold", SERVING: "serving", APP: "app", SANDBOX: "sandbox"}
PG_TYPE = {"STRING": "text", "BOOLEAN": "boolean", "INT": "integer", "BIGINT": "bigint", "DOUBLE": "double precision",
           "DATE": "date", "TIMESTAMP": "timestamptz"}

DOMAINS = [
    {"id": "identity", "name": "Identity & Access",
     "summary": "Every identity (users, groups, service principals), transitive group membership, activity, "
                "privileged identities and the capabilities the SoD engine pairs."},
    {"id": "grants", "name": "Grants & ACLs",
     "summary": "Every Unity Catalog privilege and ownership row (direct + inherited) and every workspace object "
                "permission, with 90-day history, unused grants and data-classification hits."},
    {"id": "risk", "name": "Risk & Findings",
     "summary": "Rule-based security findings with stable ids, permission paths, evidence and the remediation "
                "action each one maps to."},
    {"id": "audit", "name": "Audit & Change",
     "summary": "Privilege-relevant audit events (who changed what), snapshot-to-snapshot diffs and the snapshot log."},
    {"id": "cost", "name": "Cost & Usage",
     "summary": "Billed and list cost by day, hour, query and job; anomalies, forecasts, provisioning events, "
                "labour inputs, list prices and the workspace estate."},
    {"id": "optimisation", "name": "Optimisation",
     "summary": "Compute inventory, 7-day utilisation and the optimisation recommendations (savings are estimates)."},
    {"id": "platform", "name": "Platform",
     "summary": "Coverage of every telemetry source, collector runs, settings and the remediation sandbox ledger "
                "plus its synthetic tables (the only live-remediation targets)."},
    {"id": "app", "name": "App store (workflow)",
     "summary": "The app's own Lakebase state: roles, configuration, alerts, remediation requests, approvals, one-use "
                "tokens, certification campaigns and the hash-chained audit trail."},
]
DOMAIN_OF = {
    **{t: "identity" for t in ("principals", "group_members", "activity", "privileged_identities",
                               "principal_capabilities")},
    **{t: "grants" for t in ("uc_grants", "hist_uc_grants", "workspace_acls", "hist_workspace_acls", "unused_grants",
                             "sensitive_tables")},
    "risk_findings": "risk",
    **{t: "audit" for t in ("privilege_events", "perm_changes", "perm_snapshots")},
    **{t: "cost" for t in ("cost_daily", "cost_hourly", "cost_by_query", "job_cost", "cost_anomalies",
                           "cost_forecast", "labor_activity", "workspaces", "estate_summary", "list_prices",
                           "provisioning_events")},
    **{t: "optimisation" for t in ("compute_inventory", "utilization", "optimization_recs")},
    **{t: "platform" for t in ("coverage", "collector_runs", "sandbox_resources", "app_settings")},
}
FALLBACK_DOMAIN = "platform"

# logical FKs between collector tables (emitted for the gold AND the serving copy when both ends exist there)
LOGICAL = [
    ("group_members.group_key", "principals.principal_key", "group"),
    ("group_members.member_key", "principals.principal_key", "member"),
    ("uc_grants.principal_key", "principals.principal_key", "grantee"),
    ("uc_grants.securable_full_name", "sensitive_tables.table_full_name", "classified table (TABLE rows)"),
    ("workspace_acls.principal_key", "principals.principal_key", "ACL holder"),
    ("privileged_identities.principal_key", "principals.principal_key", "privileged identity"),
    ("principal_capabilities.principal_key", "principals.principal_key", "capability holder"),
    ("activity.principal_key", "principals.principal_key", "last seen"),
    ("risk_findings.principal_key", "principals.principal_key", "finding about"),
    ("unused_grants.grant_key", "uc_grants.grant_key", "unused grant"),
    ("unused_grants.principal_key", "principals.principal_key", "grant holder"),
    ("perm_changes.principal_key", "principals.principal_key", "change to"),
    ("perm_changes.audit_event_id", "privilege_events.event_id", "correlated audit event"),
    ("perm_changes.from_snapshot", "perm_snapshots.snapshot_id", "diffed from"),
    ("perm_changes.to_snapshot", "perm_snapshots.snapshot_id", "diffed to"),
    ("collector_runs.snapshot_id", "perm_snapshots.snapshot_id", "run of snapshot"),
    ("hist_uc_grants.grant_key", "uc_grants.grant_key", "history of grant"),
    ("hist_uc_grants.snapshot_id", "perm_snapshots.snapshot_id", "grant snapshot"),
    ("hist_workspace_acls.acl_key", "workspace_acls.acl_key", "history of ACL"),
    ("hist_workspace_acls.snapshot_id", "perm_snapshots.snapshot_id", "ACL snapshot"),
    ("privilege_events.workspace_id", "workspaces.workspace_id", "event in workspace"),
    ("cost_daily.workspace_id", "workspaces.workspace_id", "spend in workspace"),
    ("cost_daily.sku_name", "list_prices.sku_name", "priced by sku"),
    ("cost_hourly.workspace_id", "workspaces.workspace_id", "hourly spend in workspace"),
    ("cost_by_query.workspace_id", "workspaces.workspace_id", "query in workspace"),
    ("job_cost.workspace_id", "workspaces.workspace_id", "job in workspace"),
    ("compute_inventory.workspace_id", "workspaces.workspace_id", "resource in workspace"),
    ("utilization.resource_key", "compute_inventory.resource_key", "utilisation of"),
    ("optimization_recs.workspace_id", "workspaces.workspace_id", "recommendation in workspace"),
    ("provisioning_events.workspace_id", "workspaces.workspace_id", "provisioned in workspace"),
    ("labor_activity.principal_key", "principals.principal_key", "admin effort of"),
]
# app store ↔ app store / serving (fully qualified logical ends)
APP_RELATIONSHIPS = [
    (f"{APP}.finding_state.finding_id", f"{SERVING}.risk_findings.finding_id", "workflow state of finding"),
    (f"{APP}.rec_state.rec_id", f"{SERVING}.optimization_recs.rec_id", "workflow state of recommendation"),
    (f"{APP}.alert_event.alert_id", f"{APP}.alert.alert_id", "history of alert"),
    (f"{APP}.alert.request_id", f"{APP}.remediation_request.request_id", "remediated by"),
    (f"{APP}.notification.alert_id", f"{APP}.alert.alert_id", "notification of alert"),
    (f"{APP}.notification.channel_id", f"{APP}.notification_channel.channel_id", "sent on channel"),
    (f"{APP}.fast_lane_state.watch_id", f"{APP}.watch_item.watch_id", "poll state of watch item"),
    (f"{APP}.approval.request_id", f"{APP}.remediation_request.request_id", "approval of request"),
    (f"{APP}.action_token.request_id", f"{APP}.remediation_request.request_id", "one-use confirm token"),
    (f"{APP}.execution_log.request_id", f"{APP}.remediation_request.request_id", "execution step of"),
    (f"{APP}.remediation_request.rollback_of", f"{APP}.remediation_request.request_id", "rolls back"),
    (f"{APP}.cert_item.campaign_id", f"{APP}.cert_campaign.campaign_id", "item of campaign"),
    (f"{APP}.cert_item.request_id", f"{APP}.remediation_request.request_id", "revoke request"),
    (f"{APP}.cert_item.principal_key", f"{SERVING}.principals.principal_key", "certified principal"),
    (f"{APP}.monitored_workspace.workspace_id", f"{SERVING}.workspaces.workspace_id", "monitored workspace"),
]


# ---------------------------------------------------------------------------------------------- contract parsing

def _split_top(text: str) -> list[str]:
    """Split on commas outside (), `` ; stop at the first top-level sentence end."""
    parts, cur, depth, tick = [], "", 0, False
    for i, ch in enumerate(text):
        if ch == "`":
            tick = not tick
        elif not tick and ch == "(":
            depth += 1
        elif not tick and ch == ")":
            depth = max(0, depth - 1)
        if depth == 0 and not tick and ch == "." and (i + 1 == len(text) or text[i + 1].isspace()):
            parts.append(cur)
            return parts
        if depth == 0 and not tick and ch == ",":
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return parts


_IDENT = re.compile(r"^\s*\**([a-z_][a-z0-9_]*)\s*(.*)$", re.S)


def _note(rest: str) -> str:
    rest = rest.strip()
    m = re.match(r"^\((.*)\)\s*(.*)$", rest, re.S)
    text = m.group(1) if m else rest
    text = re.sub(r"\s+", " ", text.replace("`", "")).strip(" .")
    return "" if text.upper() in ("PK", "") else text


def parse_contract(text: str) -> dict[str, dict[str, Any]]:
    """``{table: {serve, description, columns: [(name, note)], pk: [...]}}`` for every ``### name (serve: …)``."""
    heads = list(re.finditer(r"^### (\w+)\s+\(serve: (yes|no)\)(.*)$", text, re.M))
    out: dict[str, dict[str, Any]] = {}
    for m in heads:
        name, serve, rest = m.group(1), m.group(2) == "yes", m.group(3)
        nxt = re.search(r"^#{2,3} ", text[m.end():], re.M)
        body = text[m.end(): m.end() + nxt.start()] if nxt else text[m.end():]
        desc = rest.strip().lstrip("—").strip()
        cols: list[tuple[str, str]] = []
        pk: list[str] = []
        lines = body.strip("\n").splitlines()
        if lines and lines[0].startswith("| column |"):
            for line in lines[2:]:
                if not line.startswith("|"):
                    break
                cells = [c.strip() for c in line.split("|")[1:-1]]
                names = [c.strip() for c in cells[0].split(",") if c.strip()]
                typ = cells[1] if len(cells) > 1 else ""
                note = cells[2] if len(cells) > 2 else ""
                for n in names:
                    cols.append((n, re.sub(r"\s+", " ", note.replace("`", "")).strip()))
                    if "PK" in typ.split():
                        pk.append(n)
        elif lines and lines[0].strip():
            para = []
            for line in lines:
                if not line.strip():
                    break
                para.append(line.strip())
            for piece in _split_top(" ".join(para)):
                mm = _IDENT.match(piece)
                if mm:
                    col, tail = mm.group(1), mm.group(2)
                    cols.append((col, _note(tail)))
                    if re.match(r"^PK\b", tail.strip()):
                        pk.append(col)
        else:
            grain, _, measures = rest.partition(":")
            grain_cols = [g.strip() for g in grain.split(",")[-1].split("×")]
            cols = [(c, "") for c in grain_cols + [c.strip(" .") for c in measures.split(",")] if c]
            desc = grain.split("—")[-1].split(":")[0].strip() if "—" in grain else desc
        if name == "cost_hourly":
            alias = {"hour": "usage_hour", "workspace": "workspace_id"}
            cols = [(alias.get(c, c), n) for c, n in cols]
            desc = "last 72 h, hour × workspace × product"
        if not any(c == "collected_at" for c, _ in cols):
            cols.append(("collected_at", "collector run start (UTC)"))
        out[name] = {"serve": serve, "description": desc, "columns": cols, "pk": pk, "body": body}
    for m in re.finditer(r"History: `(hist_\w+)`", text):
        base = m.group(1)[len("hist_"):]
        if base in out:
            out[m.group(1)] = {"serve": False, "description": f"{base} per snapshot (append-only, 90 days)",
                               "columns": out[base]["columns"] + [("snapshot_id", "collect run id yyyyMMddHHmmss")],
                               "pk": ["snapshot_id", *out[base]["pk"]], "body": ""}
    if "workspaces" in out and "estate_summary" in out["workspaces"]["body"] and "estate_summary" not in out:
        out["estate_summary"] = {"serve": True, "description": "account estate counts only (no other workspace names)",
                                 "columns": [], "pk": [], "body": ""}
    return out


def _infer_type(col: str) -> str:
    if col.endswith("_at") or col in ("event_time", "usage_hour", "latest_detected_time", "last_used_at"):
        return "TIMESTAMP"
    if col.startswith("is_") or col in ("active", "inherited"):
        return "BOOLEAN"
    if col.endswith("_date"):
        return "DATE"
    if col.endswith(("_count", "_days", "_hours")) or col in ("depth", "runs"):
        return "INT"
    return "STRING"


def _catalog() -> dict:
    sys.path.insert(0, str(ROOT / "app"))
    try:
        from backend.core import catalog

        return catalog.tables()
    except Exception:  # noqa: BLE001 — the script still builds from the contract alone
        return {}


# ---------------------------------------------------------------------------------------------- app store parsing

def _balanced(text: str, start: int) -> int:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def parse_app_store(text: str) -> dict[str, dict[str, Any]]:
    """``{table: {description, columns: [(name, note)], pk}}`` from the ``- `name(col, …)` — text`` bullets."""
    out: dict[str, dict[str, Any]] = {}
    sections = [(m.start(), m.group(1).strip()) for m in re.finditer(r"^## (.+)$", text, re.M)]
    for m in re.finditer(r"`([a-z_]+)\(", text):
        name = m.group(1)
        end = _balanced(text, m.end() - 1)
        inner = text[m.end(): end]
        after = text[end + 1:]
        section = next((h for pos, h in reversed(sections) if pos < m.start()), "App store")
        desc = ""
        dm = re.match(r"`?\s*[—-]\s*(.+?)(?:\n- |\n\n|\n#|$)", after, re.S)
        if dm:
            desc = re.sub(r"\s+", " ", dm.group(1).replace("`", "")).strip()
        desc = f"{section} — {desc}" if desc else section
        cols: list[tuple[str, str]] = []
        pk: list[str] = []
        for piece in _split_top(inner.replace("\n", " ")):
            mm = _IDENT.match(piece)
            if not mm:
                continue
            col, tail = mm.group(1), mm.group(2).strip()
            if tail.startswith("PK"):
                pk.append(col)
            cols.append((col, _note(re.sub(r"^PK\b", "", tail)).replace("UNIQUE", "unique").strip()))
        if name not in out:
            out[name] = {"description": desc[:400], "columns": cols, "pk": pk}
    return out


def parse_ddl(text: str) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for m in re.finditer(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\(", text):
        name = m.group(1)
        end = _balanced(text, m.end() - 1)
        body = text[m.end(): end]
        cols: dict[str, str] = {}
        pk: list[str] = []
        depth, cur, items = 0, "", []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                items.append(cur)
                cur = ""
            else:
                cur += ch
        items.append(cur)
        for it in items:
            it = " ".join(it.split())
            if not it or it.upper().startswith(("CONSTRAINT", "PRIMARY KEY", "UNIQUE", "CHECK", "--")):
                pm = re.search(r"PRIMARY KEY \(([^)]*)\)", it)
                if pm:
                    pk += [c.strip() for c in pm.group(1).split(",")]
                continue
            parts = it.split(" ")
            col = parts[0]
            typ = parts[1] if len(parts) > 1 else "text"
            if len(parts) > 2 and parts[2].startswith("("):
                typ += parts[2]
            cols[col] = typ.rstrip(",")
            if "PRIMARY KEY" in it.upper():
                pk.append(col)
        out[name] = {"columns": cols, "pk": pk}
    return out


def parse_sandbox(text: str) -> dict[str, dict[str, Any]]:
    tree = ast.parse(text)
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SANDBOX_TABLES" for t in node.targets):
            out = {}
            for k, v in zip(node.value.keys, node.value.values):  # type: ignore[attr-defined]
                name = k.value  # type: ignore[union-attr]
                ddl = v.elts[0].value  # type: ignore[attr-defined]
                comment = v.elts[2].value if len(v.elts) > 2 and isinstance(v.elts[2], ast.Constant) else ""  # type: ignore[attr-defined]
                cols = []
                for part in re.split(r",\s*(?![^()]*\))", ddl):
                    bits = part.strip().split(None, 1)
                    if len(bits) == 2:
                        cols.append((bits[0], bits[1].upper()))
                out[name] = {"columns": cols, "comment": comment}
            return out
    return {}


# ---------------------------------------------------------------------------------------------- assembly

def _infer_pk(cols: list[str]) -> list[str]:
    return [cols[0]] if cols and re.match(r"^[a-z0-9_]*_(id|key)$", cols[0]) else []


def _table(schema: str, name: str, comment: str, columns: list[dict], pk: list[str], pk_src: str | None,
           serve: bool | None = None) -> dict:
    names = {c["name"] for c in columns}
    pk = [c for c in pk if c in names]
    for c in columns:
        c["pk"] = c["name"] in pk
    return {"name": name, "table": f"{schema}.{name}", "schema": schema, "layer": LAYERS[schema],
            "store": "lakebase" if schema in (SERVING, APP) else "uc", "comment": comment, "columns": columns,
            "primary_key": pk, "primary_key_source": pk_src if pk else None,
            "domain": "app" if schema == APP else DOMAIN_OF.get(name, FALLBACK_DOMAIN),
            **({"serve": serve} if serve is not None else {}), "row_count": None}


def build() -> dict:
    contract = parse_contract(CONTRACT.read_text(encoding="utf-8"))
    cat = _catalog()
    gold, serving = [], []
    for name, spec in contract.items():
        cs = cat.get(name)
        col_names = [c for c, _ in spec["columns"]]
        if cs is not None:
            col_names = [c for c in cs.columns] + [c for c in col_names if c not in cs.columns]
        notes = dict(spec["columns"])
        types = dict(cs.columns) if cs is not None else {}
        cols_g = [{"name": c, "type": types.get(c) or _infer_type(c), "comment": notes.get(c, "")} for c in col_names]
        pk = list(cs.pk) if cs is not None and cs.pk else spec["pk"]
        src = "declared" if pk else None
        if not pk:
            pk, src = _infer_pk(col_names), "inferred"
        gold.append(_table(GOLD, name, spec["description"], cols_g, pk, src, spec["serve"]))
        if spec["serve"]:
            cols_s = [{"name": c["name"], "type": PG_TYPE.get(c["type"], "text"), "comment": c["comment"]} for c in cols_g]
            serving.append(_table(SERVING, name, spec["description"] + " (Lakebase serving copy)", cols_s, pk, src))
    # app store
    store = parse_app_store(APP_STORE.read_text(encoding="utf-8"))
    ddl: dict[str, dict[str, Any]] = {}
    files = sorted(p for p in MIGRATIONS.glob("*.sql") if p.name.startswith(("001_",)) or re.match(r"^1\d\d_", p.name))
    for f in files:
        ddl.update(parse_ddl(f.read_text(encoding="utf-8")))
    app_tables = []
    for name in sorted(set(store) | set(ddl)):
        s = store.get(name, {"description": "", "columns": [], "pk": []})
        d = ddl.get(name, {"columns": {}, "pk": []})
        notes = dict(s["columns"])
        names = list(d["columns"]) or [c for c, _ in s["columns"]]
        names += [c for c, _ in s["columns"] if c not in names]
        cols = [{"name": c, "type": d["columns"].get(c, "text"), "comment": notes.get(c, "")} for c in names]
        pk = d["pk"] or s["pk"]
        app_tables.append(_table(APP, name, s["description"] or f"app store table {name}", cols, pk,
                                 "declared" if pk else None))
    # sandbox
    sandbox = []
    if SETUP_UC.exists():
        for name, t in parse_sandbox(SETUP_UC.read_text(encoding="utf-8")).items():
            cols = [{"name": c, "type": typ, "comment": ""} for c, typ in t["columns"]]
            sandbox.append(_table(SANDBOX, name, t["comment"], cols, _infer_pk([c for c, _ in t["columns"]]), "inferred"))
            sandbox[-1]["domain"] = "platform"
    schemas = [
        {"name": GOLD, "layer": "gold", "store": "uc",
         "comment": "Gold Delta tables written by the collector jobs — current snapshot + hist_* history; every table "
                    "carries the pcc_reader() row filter.", "tables": gold},
        {"name": SERVING, "layer": "serving", "store": "lakebase",
         "comment": "Lakebase copy of every serve: yes gold table (DELETE + COPY in one transaction per table) — the "
                    "app's tier-1 read path.", "tables": serving},
        {"name": APP, "layer": "app", "store": "lakebase",
         "comment": "The app's own Lakebase schema (owned by the app service principal): roles, configuration, "
                    "alerts, remediation workflow, certification and the hash-chained audit trail.", "tables": app_tables},
        {"name": SANDBOX, "layer": "sandbox", "store": "uc",
         "comment": "Remediation sandbox: synthetic tables the app may change LIVE (ledger: sandbox_resources).",
         "tables": sandbox},
    ]
    all_tables = {t["table"]: t for s in schemas for t in s["tables"]}
    cols_of = {tid: {c["name"] for c in t["columns"]} for tid, t in all_tables.items()}

    rels = []

    def add(f: str, t: str, label: str, kind: str) -> None:
        ft, fc = f.rsplit(".", 1)
        tt, tc = t.rsplit(".", 1)
        if ft in cols_of and tt in cols_of and fc in cols_of[ft] and tc in cols_of[tt]:
            rels.append({"id": f"rel-{len(rels) + 1:03d}", "from": f, "to": t, "label": label, "from_table": ft,
                         "from_columns": [fc], "to_table": tt, "to_columns": [tc], "kind": kind, "enforced": False})

    for schema in (GOLD, SERVING):
        for f, t, label in LOGICAL:
            add(f"{schema}.{f}", f"{schema}.{t}", label, "within")
    for f, t, label in APP_RELATIONSHIPS:
        add(f, t, label, "lakebase" if f.split(".")[0] == t.split(".")[0] else "cross-store")

    domain_tables: dict[str, list[str]] = {d["id"]: [] for d in DOMAINS}
    for tid, t in all_tables.items():
        domain_tables[t["domain"]].append(tid)
    domains = [{**d, "tables": sorted(domain_tables[d["id"]]), "table_count": len(domain_tables[d["id"]])}
               for d in DOMAINS if domain_tables[d["id"]]]
    return {
        "title": "Platform Command Center — telemetry to decision",
        "boundary": "Databricks",
        "logical_schemas": {"gold": GOLD, "serving": SERVING, "app": APP, "sandbox": SANDBOX},
        "generated_from": ["contracts/data_contract.md", "contracts/app_store.md",
                           *[f"app/backend/core/migrations/{p.name}" for p in files], "src/setup/setup_uc.py"],
        "schemas": schemas,
        "domains": domains,
        "relationships": rels,
        "primary_keys": {tid: t["primary_key"] for tid, t in all_tables.items() if t["primary_key"]},
        "architecture": architecture(gold, serving, app_tables, sandbox),
        "totals": {"gold_tables": len(gold), "serving_tables": len(serving), "app_tables": len(app_tables),
                   "sandbox_tables": len(sandbox), "relationships": len(rels)},
    }


def architecture(gold: list[dict], serving: list[dict], app: list[dict], sandbox: list[dict]) -> dict:
    g = lambda *names: [f"{GOLD}.{n}" for n in names]  # noqa: E731

    def ext(nid: str, label: str, vendor: str, row: int, mono: str, reads: str, targets: list[str]) -> dict:
        return {"id": nid, "label": label, "vendor": vendor, "kind": "external", "zone": "outside", "col": 0, "row": row,
                "logo": "databricks", "mono": mono, "summary": "System of record — read-only link",
                "facts": [{"label": "Collector reads", "value": reads}, {"label": "Write-back", "value": "No"}],
                "targets": targets}

    nodes = [
        ext("sys_access", "system.access", "audit · table_lineage", 0, "AU",
            "privilege-relevant audit events (UC events are account-level, workspace_id '0'), activity, unused grants",
            g("privilege_events", "activity", "unused_grants", "provisioning_events")),
        ext("sys_info", "system.information_schema", "privileges · owners · classification", 1, "IS",
            "every *_privileges row (direct + inherited) and object owners; system.data_classification.results",
            g("uc_grants", "sensitive_tables")),
        ext("sys_billing", "system.billing", "cost · usage · list_prices · attributed_cost", 2, "BI",
            "billed (effective) and list cost, usage metadata, list prices, per-query attributed cost",
            g("cost_daily", "cost_hourly", "cost_by_query", "list_prices")),
        ext("sys_compute", "system.compute · lakeflow · query", "clusters · warehouses · jobs · node_timeline", 3, "CO",
            "latest SCD row per cluster / warehouse / job, node utilisation, query history",
            g("compute_inventory", "utilization", "job_cost")),
        ext("rest_apis", "Workspace REST APIs", "SCIM · Permissions · UC metastore", 4, "API",
            "users, groups, service principals (SCIM), workspace object ACLs (Permissions API), metastore owner",
            g("principals", "group_members", "workspace_acls")),
        {"id": "jobs", "label": "Collector jobs", "kind": "service", "zone": "inside", "col": 1, "row": 1,
         "products": ["lakeflow-jobs"], "summary": "setup · collect (reconciliation) · audit (near-real-time) — serverless",
         "facts": [{"label": "Runs as", "value": "the deployer (a workspace admin)"},
                   {"label": "Writes", "value": "gold Delta tables, then the Lakebase serving copy"}]},
        {"id": "uc_gold", "label": "UC gold (Delta, row-filtered)", "kind": "layer", "zone": "inside", "col": 2, "row": 1,
         "lane": "gold", "products": ["unity-catalog", "delta-lake"], "tables": len(gold), "schema": GOLD,
         "summary": "Current snapshot + append-only hist_* history; pcc_reader() row filter on every table",
         "facts": [{"label": "Tables", "value": str(len(gold))}]},
        {"id": "lakebase_serving", "label": "Lakebase pcc_serving", "kind": "store", "zone": "inside", "col": 3, "row": 1,
         "lane": "serving", "products": ["lakebase"], "tables": len(serving), "schema": SERVING,
         "summary": "DELETE + COPY per table in one transaction — readers never see an empty table",
         "facts": [{"label": "Tables", "value": str(len(serving))}, {"label": "App reads", "value": "tier 1"}]},
        {"id": "genie", "label": "Genie space", "kind": "consumer", "zone": "inside", "col": 3, "row": 0,
         "products": ["genie"], "summary": "Natural-language questions over the gold tables — answers, never acts",
         "facts": [{"label": "Acts", "value": "never"}]},
        {"id": "app", "label": "Databricks App (FastAPI)", "kind": "consumer", "zone": "inside", "col": 4, "row": 1,
         "products": ["databricks-apps"], "summary": "Reads serving → gold → labelled synthetic; writes only its own "
                                                     "state; every change approval-gated and audited",
         "facts": [{"label": "Read tiers", "value": "Lakebase pcc_serving → warehouse gold → synthetic (labelled)"},
                   {"label": "Writes", "value": "pcc only (+ live remediation on sandbox ledger objects)"}]},
        {"id": "lakebase_app", "label": "Lakebase pcc (app store)", "kind": "store", "zone": "inside", "col": 4, "row": 2,
         "lane": "app", "products": ["lakebase"], "tables": len(app), "schema": APP,
         "summary": "Roles, alerts, requests, approvals, one-use tokens, hash-chained audit",
         "facts": [{"label": "Tables", "value": str(len(app))}, {"label": "Owner", "value": "the app service principal"}]},
        {"id": "executor", "label": "Executor job (break-glass)", "kind": "service", "zone": "inside", "col": 4, "row": 3,
         "products": ["lakeflow-jobs"], "summary": "Sandbox identity actions only, after approval + a signed one-use token",
         "facts": [{"label": "Scope", "value": "sandbox ledger objects"}]},
        {"id": "sandbox", "label": "Remediation sandbox", "kind": "layer", "zone": "inside", "col": 3, "row": 3,
         "lane": "sandbox", "products": ["unity-catalog", "delta-lake"], "tables": len(sandbox), "schema": SANDBOX,
         "summary": "The only live-remediation targets (synthetic tables, inert service principals)",
         "facts": [{"label": "Tables", "value": str(len(sandbox))}]},
    ]
    E = [
        ("sys_access", "jobs", "read-only link (audit, lineage)", "read"),
        ("sys_info", "jobs", "read-only link (privileges, owners)", "read"),
        ("sys_billing", "jobs", "read-only link (billed + list cost)", "read"),
        ("sys_compute", "jobs", "read-only link (SCD latest row)", "read"),
        ("rest_apis", "jobs", "read-only link (SCIM, Permissions API)", "read"),
        ("jobs", "uc_gold", "snapshot + hist_* append", "flow"),
        ("uc_gold", "lakebase_serving", "load_serving: DELETE + COPY in one txn", "flow"),
        ("lakebase_serving", "app", "tier 1 reads", "publish"),
        ("uc_gold", "app", "tier 2 reads (SQL warehouse)", "publish"),
        ("uc_gold", "genie", "governed gold tables", "publish"),
        ("genie", "app", "Ask Genie (read-only)", "publish"),
        ("app", "lakebase_app", "own state + hash-chained audit", "write"),
        ("lakebase_app", "jobs", "monitored_workspace (read_config)", "read"),
        ("app", "executor", "run-now with a signed one-use token", "write"),
        ("executor", "sandbox", "identity actions (sandbox only)", "write"),
        ("app", "sandbox", "UC / ACL changes as the app SP (sandbox only)", "write"),
    ]
    have = {n["id"] for n in nodes}
    edges = [{"id": f"arch-{a}-{b}", "from": a, "to": b, "label": lab, "kind": k} for a, b, lab, k in E
             if a in have and b in have]
    return {"title": "Platform Command Center — system tables to decision", "boundary": "Databricks",
            "nodes": nodes, "edges": edges}


def render(model: dict) -> str:
    return json.dumps(model, indent=1, sort_keys=False, ensure_ascii=False) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if the committed JSON is stale")
    args = ap.parse_args()
    text = render(build())
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT.relative_to(ROOT)} is stale — run scripts/build_data_model.py", file=sys.stderr)
            return 1
        print("data model up to date")
        return 0
    OUT.write_text(text, encoding="utf-8")
    m = json.loads(text)
    print(f"wrote {OUT.relative_to(ROOT)}: {m['totals']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
