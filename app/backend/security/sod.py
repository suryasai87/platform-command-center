"""Segregation-of-duties engine: ``principal_capabilities`` (collector) × enabled ``pcc.sod_rule`` (admin-editable).

A violation is one (rule, principal) pair where the principal holds BOTH capabilities of the rule, through any
route (the collector already expanded groups; each capability's routes are listed in ``source_a`` / ``source_b``).
Violations are also surfaced as findings ``SEC-SOD-<n>`` (rule ``SOD-001`` → ``SEC-SOD-001``) with a stable
``finding_id = sha1("SEC-SOD-<n>", principal_key, "", "", "")`` — the same id scheme as the collector's findings,
so the workflow overlay (``pcc.finding_state``) works on them too.

While the app store is unavailable the engine evaluates the shipped default rules (``DEFAULT_RULES`` — the seed of
migration 001 as amended by migration 101; a test keeps them in sync) and says so.

Broad routes are ignored: a capability held through ``account users``, ``users`` or any group above the policy's
``broad_grantees.group_member_threshold`` (default 500 transitive members) is a property of everyone, not a
segregation-of-duties conflict of one identity (``account users`` → SELECT on ``system`` makes AUDIT_READER /
BILLING_READER near-universal). Such rows — and capabilities held by the broad group itself — are excluded (the
policy-named groups already in SQL, the size-based ones in Python); ``/sod`` lists the groups treated as broad.
"""
from __future__ import annotations

import hashlib
import logging
from typing import Any

from backend.core import lakebase, reader
import re

from backend.security.common import aligned, empty_result, policy_value, step

log = logging.getLogger("pcc.security.sod")

CAPABILITIES = ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER", "GRANT_MANAGER",
                "SECRET_MANAGER", "JOB_MANAGER", "COMPUTE_CREATOR", "BILLING_READER", "AUDIT_READER",
                "TOKEN_CREATOR", "EXTERNAL_DATA_ADMIN", "PROD_DATA_WRITER")
DEFAULT_RULES: list[dict[str, Any]] = [
    {"rule_id": "SOD-001", "name": "Workspace admin and metastore admin", "capability_a": "WORKSPACE_ADMIN",
     "capability_b": "METASTORE_ADMIN", "severity": "high", "enabled": True,
     "description": "One identity controls both the workspace and the Unity Catalog metastore — no independent check on either."},
    {"rule_id": "SOD-002", "name": "Grant manager and audit reader", "capability_a": "GRANT_MANAGER",
     "capability_b": "AUDIT_READER", "severity": "high", "enabled": False,         # migration 101
     "description": "disabled by default: AUDIT_READER is universal through account users → SELECT on system; "
                    "enable after narrowing system grants"},
    {"rule_id": "SOD-003", "name": "Job manager and secret manager", "capability_a": "JOB_MANAGER",
     "capability_b": "SECRET_MANAGER", "severity": "medium", "enabled": True,
     "description": "Can change what a job runs and the secrets it runs with."},
    {"rule_id": "SOD-004", "name": "External data admin and grant manager", "capability_a": "EXTERNAL_DATA_ADMIN",
     "capability_b": "GRANT_MANAGER", "severity": "high", "enabled": True,
     "description": "Can create external locations / storage credentials and grant access to them."},
    {"rule_id": "SOD-005", "name": "Production data writer and workspace admin", "capability_a": "PROD_DATA_WRITER",
     "capability_b": "WORKSPACE_ADMIN", "severity": "medium", "enabled": True,
     "description": "Can modify production data and administer the workspace that runs it."},
    {"rule_id": "SOD-006", "name": "Billing reader and compute creator", "capability_a": "BILLING_READER",
     "capability_b": "COMPUTE_CREATOR", "severity": "low", "enabled": True,
     "description": "Informational: can create compute and read the bill it produces."},
]
SOD_CONTROLS = "SOC 2 CC6.3 · ISO 27001 A.5.3 · NIST 800-53 AC-5 · HIPAA 164.308(a)(4)"
RULE_COLUMNS = ("rule_id", "name", "capability_a", "capability_b", "severity", "enabled", "description", "updated_by",
                "updated_at", "version")


def sha1(*parts: Any) -> str:
    """sha1 over '|'-joined parts (None → '') — the collector's finding-id scheme."""
    return hashlib.sha1("|".join("" if p is None else str(p) for p in parts).encode("utf-8")).hexdigest()


def finding_rule_id(rule_id: str) -> str:
    r = str(rule_id or "")
    return "SEC-SOD-" + (r[4:] if r.upper().startswith("SOD-") else r)


def finding_id_for(rule_id: str, principal_key: str) -> str:
    return sha1(finding_rule_id(rule_id), principal_key, None, None, None)


def _rules_from_store() -> list[dict] | str:
    try:
        rows = lakebase.app_query(f"SELECT {', '.join(RULE_COLUMNS)} FROM sod_rule ORDER BY rule_id")
    except Exception as exc:  # noqa: BLE001
        return str(getattr(exc, "detail", exc))[:160]
    from backend.core.jsonutil import clean

    return clean(rows)


def load_rules(include_disabled: bool = False) -> tuple[list[dict], str | None]:
    """Rules from ``pcc.sod_rule`` (enabled only unless asked; cached 10 s, invalidated by admin writes) — or the
    shipped defaults, with a note."""
    from backend.security.common import invalidate_config, ttl_cached

    got = ttl_cached("sod_rules", 10.0, _rules_from_store)
    if isinstance(got, str):              # store down: never cache the failure
        invalidate_config("sod_rules")
        rules = [dict(r) for r in DEFAULT_RULES]
        return [r for r in rules if include_disabled or r["enabled"]], \
            f"SoD rules: app store unavailable ({got}) — evaluated the shipped default rules"
    return [dict(r) for r in got if include_disabled or r.get("enabled")], None


def capability_rows(principal_key: str | None = None, capabilities: list[str] | None = None) -> reader.ReadResult:
    where: dict[str, Any] = {}
    if principal_key:
        where["principal_key"] = principal_key
    if capabilities is not None:
        if not capabilities:
            return empty_result("principal_capabilities")
        where["capability"] = sorted(set(capabilities))
    return reader.read_table("principal_capabilities", where=where,
                             columns=["principal_key", "principal_type", "principal_name", "capability", "source",
                                      "collected_at"])


CAP_COLS = ("principal_key", "principal_type", "principal_name", "capability", "source", "collected_at")
CAP_TYPES = {"principal_key": "STRING", "principal_type": "STRING", "principal_name": "STRING", "capability": "STRING",
             "source": "STRING", "collected_at": "TIMESTAMP"}


def _broad_patterns(names: set[str]) -> list[str]:
    from backend.security.sqlq import like_pattern

    out = []
    for n in sorted(names):
        esc = like_pattern(n)[1:-1]
        out += [f"% → group {esc} → %", f"% → group {esc}", f"% via {esc}", f"% via group {esc}"]
    return out


def candidate_rows(capabilities: list[str], principal_key: str | None = None) -> reader.ReadResult:
    """SoD input pushed down: rows of the rules' capabilities, minus routes through the POLICY-named broad groups
    (``account users``, ``users``), for principals still holding ≥ 2 distinct such capabilities. A superset of what
    the Python ``via_broad`` filter keeps (that filter also knows the size-based broad groups), so the result is
    exact while the read stays small (live: ~14 K rows → the few hundred pair candidates)."""
    from backend.security import sqlq

    if not capabilities:
        return empty_result("principal_capabilities")
    names, _threshold = _broad_policy()
    pats = _broad_patterns(names)
    keys = [f"GROUP:{n}" for n in sorted(names)]

    def build(d: sqlq.Dialect) -> str:
        i = d.ident
        where = [d.any_of(i("capability"), sorted(set(capabilities))),
                 f"NOT coalesce({d.any_of(d.lower(i('principal_key')), [k.lower() for k in keys])}, FALSE)"]
        if pats:
            where.append("NOT (" + " OR ".join(f"lower(coalesce({i('source')}, '')) LIKE {d.bind(p)}" for p in pats) + ")")
        if principal_key:
            where.append(f"{i('principal_key')} = {d.bind(principal_key)}")
        cols = ", ".join(i(c) for c in CAP_COLS)
        c = f"SELECT {cols} FROM {d.table('principal_capabilities')} WHERE {' AND '.join(where)}"
        return (f"WITH c AS ({c}) SELECT {cols} FROM c WHERE {i('principal_key')} IN (SELECT {i('principal_key')} "
                f"FROM c GROUP BY {i('principal_key')} HAVING count(DISTINCT {i('capability')}) >= 2)")

    pg, wh = sqlq.Dialect("pg"), sqlq.Dialect("wh")
    pg_sql, wh_sql = build(pg), build(wh)

    def fixture() -> list[dict]:
        want = set(capabilities)
        rows = [r for r in reader.fixture_rows("principal_capabilities") if r.get("capability") in want
                and not via_broad(r, names) and (principal_key is None or r.get("principal_key") == principal_key)]
        held: dict[str, set[str]] = {}
        for r in rows:
            held.setdefault(r["principal_key"], set()).add(r["capability"])
        return [{c: r.get(c) for c in CAP_COLS} for r in rows if len(held[r["principal_key"]]) >= 2]

    res = reader.read_sql(sqlq._key("sod.candidates", pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql,  # noqa: SLF001
                          params=pg.params, fixture=fixture, types=CAP_TYPES)
    res.table = "principal_capabilities"
    return res


DEFAULT_BROAD = {"names": ["account users", "users"], "group_member_threshold": 500}
_VIA = re.compile(r"\bvia (?:group )?(.+?)\s*$", re.IGNORECASE)


def _broad_policy() -> tuple[set[str], int]:
    pol = policy_value("broad_grantees", DEFAULT_BROAD)
    pol = pol if isinstance(pol, dict) else DEFAULT_BROAD
    names = {str(n).strip().lower() for n in (pol.get("names") or DEFAULT_BROAD["names"])}
    try:
        threshold = int(pol.get("group_member_threshold") or 500)
    except (TypeError, ValueError):
        threshold = 500
    return names, threshold


def _group_sizes() -> reader.ReadResult:
    return reader.aggregate("group_members", group_by=["group_name"], measures={"n": ("count", "*")},
                            where={"member_type": ["USER", "SERVICE_PRINCIPAL"]})


def broad_groups(base: reader.ReadResult | None = None, sizes: reader.ReadResult | None = None
                 ) -> tuple[set[str], list[str]]:
    """Lower-cased names of broad groups: the policy's names + workspace groups above its member threshold."""
    names, threshold = _broad_policy()
    agg = sizes if sizes is not None else _group_sizes()
    notes: list[str] = []
    rows = agg.rows
    if base is not None:
        rows, note = aligned(base, agg, "group_members (broad-group sizes)")
        if note:
            notes.append(note)
    names |= {str(r["group_name"]).lower() for r in rows if int(r.get("n") or 0) > threshold and r.get("group_name")}
    return names, notes


def via_broad(row: dict, broad: set[str]) -> bool:
    """The capability row is held by a broad group, or its route passes through one."""
    key = str(row.get("principal_key") or "")
    if key.startswith("GROUP:") and key[6:].strip().lower() in broad:
        return True
    for seg in str(row.get("source") or "").split("→"):
        seg = seg.strip()
        if seg.lower().startswith("group ") and seg[6:].strip().lower() in broad:
            return True
        m = _VIA.search(seg)
        if m and m.group(1).strip().lower() in broad:
            return True
    return False


def violations(rules: list[dict], caps: list[dict]) -> list[dict]:
    """Every (enabled rule, principal) pair holding both capabilities, sorted by severity then principal."""
    by_principal: dict[str, dict[str, list[str]]] = {}
    meta: dict[str, dict] = {}
    for c in caps:
        k = c.get("principal_key")
        if not k or not c.get("capability"):
            continue
        by_principal.setdefault(k, {}).setdefault(c["capability"], []).append(str(c.get("source") or "unknown route"))
        meta.setdefault(k, c)
    out: list[dict] = []
    for r in rules:
        a, b = r.get("capability_a"), r.get("capability_b")
        if not r.get("enabled", True) or not a or not b:
            continue
        for k, held in by_principal.items():
            if a in held and b in held:
                m = meta[k]
                out.append({"rule_id": r["rule_id"], "rule_name": r.get("name"), "severity": r.get("severity"),
                            "description": r.get("description"), "principal_key": k,
                            "principal_type": m.get("principal_type"),
                            "principal_name": m.get("principal_name") or k.split(":", 1)[-1],
                            "capability_a": a, "source_a": "; ".join(sorted(set(held[a])))[:2000],
                            "capability_b": b, "source_b": "; ".join(sorted(set(held[b])))[:2000],
                            "collected_at": m.get("collected_at"),
                            "finding_id": finding_id_for(r["rule_id"], k)})
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    out.sort(key=lambda v: (rank.get(v["severity"], 9), v["rule_id"], str(v["principal_name"]), v["principal_key"]))
    return out


def as_finding(v: dict) -> dict:
    """A violation in the risk_findings row shape (+ decoded JSON fields)."""
    path = [step("principal", str(v["principal_name"])),
            step("grant", v["capability_a"], v["source_a"]),
            step("grant", v["capability_b"], v["source_b"])]
    return {
        "finding_id": v["finding_id"], "rule_id": finding_rule_id(v["rule_id"]), "category": "SOD_VIOLATION",
        "severity": v["severity"], "title": f"{v['principal_name']}: {v['rule_name']}",
        "principal_key": v["principal_key"], "principal_type": v["principal_type"],
        "principal_name": v["principal_name"], "securable_type": None, "securable": None,
        "privilege": f"{v['capability_a']} + {v['capability_b']}", "permission_path": path,
        "evidence": {"sod_rule_id": v["rule_id"], "capability_a": v["capability_a"], "source_a": v["source_a"],
                     "capability_b": v["capability_b"], "source_b": v["source_b"], "rule": v.get("description")},
        "recommendation": f"Split the duties: remove {v['capability_a']} or {v['capability_b']} from this identity "
                          "(or move one of them to a separate break-glass identity).",
        "remediation_action": "submit_for_review",
        "remediation_params": {"subject": v["finding_id"], "note": f"SoD {v['rule_id']}: {v['rule_name']}"},
        "is_sandbox": False, "control_refs": SOD_CONTROLS, "first_seen_at": None, "last_seen_at": v.get("collected_at"),
        "collected_at": v.get("collected_at"), "source": "sod_engine",
    }


LAST_STATS: dict[str, Any] = {}


def evaluate(base: reader.ReadResult | None = None, principal_key: str | None = None
             ) -> tuple[list[dict], reader.ReadResult, list[str]]:
    """(violations, capabilities ReadResult, notes). With ``base`` (the view's primary read), synthetic capability
    rows are dropped when ``base`` is real (never mix synthetic into a live view). Broad routes are excluded.
    The capability read and the group-size read run concurrently."""
    rules, rules_note = load_rules()
    needed = sorted({c for r in rules for c in (r.get("capability_a"), r.get("capability_b")) if c})
    out = reader.parallel({"caps": lambda: candidate_rows(needed, principal_key), "sizes": _group_sizes})
    caps: reader.ReadResult = out["caps"]
    notes = [n for n in (rules_note,) if n]
    rows = caps.rows
    if base is not None:
        rows, note = aligned(base, caps, "principal_capabilities (SoD input)")
        if note:
            notes.append(note)
    broad, broad_notes = broad_groups(base if base is not None else caps, out["sizes"])
    notes += broad_notes
    kept = [r for r in rows if not via_broad(r, broad)]
    LAST_STATS.update(candidate_rows=len(rows), broad_groups=sorted(broad))
    return violations(rules, kept), caps, notes


def align_sod(base: reader.ReadResult, caps: reader.ReadResult, rows: list[dict]) -> tuple[list[dict], str | None]:
    """Drop SoD results computed from synthetic capabilities when the view itself is live."""
    if caps.source == "synthetic" and base.source != "synthetic":
        return [], ("principal_capabilities (SoD input) not available on a live tier — omitted rather than mixed "
                    "with synthetic data")
    return rows, None
