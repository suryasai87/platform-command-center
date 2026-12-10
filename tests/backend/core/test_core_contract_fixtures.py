"""The synthetic fixture + core.catalog cover EVERY ``serve: yes`` table of contracts/data_contract.md column-for-column,
and no shipped code carries a real identity (``suryasai`` or a real email address)."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from conftest import ROOT

CONTRACT = ROOT / "contracts" / "data_contract.md"
# Shorthand column names in the contract prose → the collector's real names (none left: cost_hourly now lists its columns).
SHORTHAND: dict[str, dict[str, str]] = {}
ALLOWED_EXTRA = {"collected_at"}          # "Every table has collected_at" (contract, Where things live)
IDENT = re.compile(r"^\s*\**([a-z_][a-z0-9_]*)")


def _split_top(text: str) -> list[str]:
    """Split on commas outside (), `` and stop at the first top-level sentence end ('. ' or a final '.')."""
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


def contract_tables() -> dict[str, list[str]]:
    text = CONTRACT.read_text(encoding="utf-8")
    heads = list(re.finditer(r"^### (\w+)\s+\(serve: yes\)(.*)$", text, re.M))
    out: dict[str, list[str]] = {}
    for idx, m in enumerate(heads):
        name, rest = m.group(1), m.group(2)
        nxt = re.search(r"^#{2,3} ", text[m.end():], re.M)
        body = text[m.end(): m.end() + nxt.start()] if nxt else text[m.end():]
        cols: list[str] = []
        lines = body.strip("\n").splitlines()
        if lines and lines[0].startswith("| column |"):
            for line in lines[2:]:
                if not line.startswith("|"):
                    break
                cell = line.split("|")[1]
                cols += [c.strip() for c in cell.split(",") if c.strip()]
        elif lines and lines[0].strip():
            para = []
            for line in lines:
                if not line.strip():
                    break
                para.append(line.strip())
            for piece in _split_top(" ".join(para)):
                mm = IDENT.match(piece)
                if mm:
                    cols.append(mm.group(1))
        else:   # grain + measures written in the heading
            grain, _, measures = rest.partition(":")
            grain = grain.split(",")[-1]
            cols = [g.strip() for g in grain.split("×")] + [c.strip(" .") for c in measures.split(",")]
        alias = SHORTHAND.get(name, {})
        out[name] = [alias.get(c, c) for c in cols if c]
    return out


def test_contract_parser_sees_every_served_table():
    tables = contract_tables()
    assert len(tables) >= 29
    assert tables["uc_grants"][:3] == ["grant_key", "securable_type", "securable_full_name"]
    assert "object_name" in tables["uc_grants"] and "first_seen_at" in tables["risk_findings"]
    assert tables["group_members"][-1] == "collected_at" and "path" in tables["group_members"]
    assert tables["cost_hourly"] == ["usage_hour", "workspace_id", "billing_origin_product", "billed_cost", "list_cost",
                                     "collected_at"]
    assert tables["workspaces"][-1] == "collected_at" and "estate_summary" not in tables["workspaces"]


@pytest.mark.parametrize("table", sorted(contract_tables()))
def test_catalog_and_fixture_cover_the_table_column_for_column(table):
    from backend.core import catalog
    from backend.data import fixtures

    want = contract_tables()[table]
    spec = catalog.spec(table)
    assert spec.serve, f"{table} is serve: yes in the contract"
    have = list(spec.columns)
    missing = [c for c in want if c not in have]
    assert not missing, f"core.catalog {table} lacks {missing}"
    extra = set(have) - set(want) - ALLOWED_EXTRA
    assert not extra, f"core.catalog {table} has columns the contract does not list: {extra}"
    rows = fixtures.rows(table)
    assert rows, f"no synthetic rows for {table}"
    for r in rows:
        assert list(r) == have or set(r) == set(have), f"fixture {table} row columns differ: {set(r) ^ set(have)}"


def test_every_catalog_table_has_fixture_rows_that_coerce_cleanly():
    from backend.core import catalog, reader
    from backend.data import fixtures

    for name, spec in catalog.tables().items():
        rows = reader.fixture_rows(name)
        assert rows and fixtures.has(name), name
        for col, typ in spec.columns.items():
            raw = [r[col] for r in fixtures.rows(name) if r.get(col) is not None]
            got = [r[col] for r in rows if r.get(col) is not None]
            assert len(raw) == len(got), f"{name}.{col} ({typ}) lost values on coercion"
            if typ.endswith("STRING") and col in {"path", "evidence", "permission_path", "entitlements", "counts",
                                                   "top_drivers", "coverage", "classes", "request_params"}:
                for v in got:
                    json.loads(v)          # JSON columns are valid JSON text


def test_fixture_is_deterministic_and_fictional():
    from backend.data import fixtures

    a = fixtures.estate()
    fixtures._build.cache_clear()  # noqa: SLF001
    b = fixtures.estate()
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    users = [p for p in a["principals"] if p["principal_type"] == "USER"]
    assert 20 <= len(users) <= 40 and all(p["name"].endswith("@northwind-health.example") for p in users)
    assert 35 <= len(a["principals"]) <= 60


def test_planted_stories_are_present():
    from backend.data import fixtures

    e = fixtures.estate()
    broad = [g for g in e["uc_grants"] if g["securable_type"] == "CATALOG" and g["is_broad_grantee"]
             and g["privilege"] == "ALL_PRIVILEGES"]
    assert broad and broad[0]["grantee"] == "account users"
    assert {f["category"] for f in e["risk_findings"]} >= {"ADMIN_SPRAWL", "PRIVILEGE_ESCALATION", "EXCESSIVE_ACCESS",
                                                          "ORPHANED_IDENTITY", "DORMANT_PRIVILEGED", "LEAST_PRIVILEGE",
                                                          "SENSITIVE_EXPOSURE", "CONFIG_RISK"}
    assert 18 <= len(e["risk_findings"]) <= 30 and any(f["is_sandbox"] for f in e["risk_findings"])
    assert all(json.loads(f["permission_path"]) for f in e["risk_findings"])
    days = sorted({r["usage_date"] for r in e["cost_daily"]})
    assert len(days) == 60 and len({r["workspace_id"] for r in e["cost_daily"]}) == 3
    assert any(a["severity"] == "critical" for a in e["cost_anomalies"])
    by_day: dict[str, float] = {}
    for r in e["cost_daily"]:
        if r["resource_id"] == "ep-claims-triage":
            by_day[r["usage_date"]] = r["billed_cost"]
    vals = sorted(by_day.values())
    assert vals[-1] > 4 * vals[len(vals) // 2]                       # the planted spike
    assert all(abs(r["list_cost"] - r["billed_cost"] - r["discount_cost"]) < 0.02 for r in e["cost_daily"])
    assert {c["source_key"] for c in e["coverage"]} >= {
        "scim_workspace", "group_membership_account", "account_admins", "uc_grants", "workspace_acls",
        "audit_privilege_events", "activity", "data_classification", "billing_cost", "billing_cost_usage_join",
        "cloud_infra_cost", "attributed_cost", "node_timeline", "query_history", "itsm", "idp_federation", "cloud_iam",
        "notifications"}
    assert all(p["is_account_admin"] is None for p in e["principals"])          # unknown, never guessed
    assert {r["resource_type"] for r in e["sandbox_resources"]} >= {"UC_SCHEMA", "UC_TABLE", "SERVICE_PRINCIPAL",
                                                                    "WORKSPACE_GROUP", "SQL_WAREHOUSE", "JOB"}
    assert all(r["savings_basis"].startswith("estimate") for r in e["optimization_recs"])
    future = [f for f in e["cost_forecast"] if f["actual_cost"] is None]
    assert future and all(f["method"] == "dow-seasonal linear trend, 56-day fit" for f in e["cost_forecast"])


# ---------------------------------------------------------------------------------------------- no real identities

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
FICTIONAL = (".example", "example.com", "example.org", "example.net", ".test", ".invalid", ".localhost")
TEXT = {".py", ".sql", ".md", ".txt", ".yml", ".yaml", ".json", ".ts", ".tsx", ".css", ".html", ".sh", ".svg", ".js"}


def _files(*roots: Path, skip: tuple[str, ...] = ()) -> list[Path]:
    out = []
    for root in roots:
        if root.is_file():
            out.append(root)
            continue
        for p in root.rglob("*"):
            rel = p.as_posix()
            if p.is_file() and p.suffix in TEXT and "node_modules" not in rel and "__pycache__" not in rel \
                    and not any(s in rel for s in skip):
                out.append(p)
    return out


def test_no_personal_identifier_in_shipped_code():
    roots = [ROOT / "app", ROOT / "frontend" / "src", ROOT / "frontend" / "index.html"]
    hits = [str(p.relative_to(ROOT)) for p in _files(*[r for r in roots if r.exists()])
            if "suryasai" in p.read_text(encoding="utf-8", errors="ignore").lower()]
    assert not hits, f"personal identifier in shipped code: {hits}"


def test_no_real_email_in_shipped_code():
    roots = [ROOT / "app", ROOT / "frontend" / "src", ROOT / "frontend" / "index.html"]
    bad = []
    for p in _files(*[r for r in roots if r.exists()], skip=("/app/static/",)):
        for m in EMAIL.finditer(p.read_text(encoding="utf-8", errors="ignore")):
            domain = m.group(1).lower()
            if not domain.endswith(FICTIONAL):
                bad.append(f"{p.relative_to(ROOT)}: {m.group(0)}")
    assert not bad, f"real-looking email addresses in shipped code: {bad}"
