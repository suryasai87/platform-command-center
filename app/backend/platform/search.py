"""Global search (``GET /api/search?q=``) across principals, groups, securables, workspace objects, findings, alerts,
remediation requests, compute resources and jobs — ≤ 25 results, ranked.

Every source is one statement: a PREFIX branch (``lower(col) LIKE 'q%'`` — index-friendly) unioned with a CONTAINS
branch (``ILIKE '%q%'``), each with its own small LIMIT, all sources run concurrently. Ranking (Python): exact match
100 · prefix 80 · word-start 60 · contains 40, + a per-kind weight, then the shorter label. Synthetic results are
never mixed with real ones: when any source answered from a live tier, synthetic-tier sources are dropped.
"""
from __future__ import annotations

import re
from typing import Callable

from backend.core import reader
from backend.security import sqlq
from backend.security.common import finding_route, principal_route, securable_route
from backend.security.sqlq import Dialect

MAX_RESULTS = 25
MIN_Q = 2
KIND_WEIGHT = {"principal": 10, "group": 9, "securable": 8, "finding": 7, "alert": 7, "request": 6, "job": 5,
               "resource": 5}
_WORD = re.compile(r"[\s._@:/-]")


def _clean(q: str | None) -> str:
    return " ".join((q or "").split())[:120]


def _both(build: Callable[[Dialect], str]) -> tuple[str, str, dict]:
    pg, wh = Dialect("pg"), Dialect("wh")
    a, b = build(pg), build(wh)
    if pg.params != wh.params:
        raise AssertionError("dialect parameter drift")
    return a, b, pg.params


def _two_branch(d: Dialect, table: str, cols: list[str], prefix_cols: list[str], contains_cols: list[str], q: str,
                extra: str = "TRUE", distinct: bool = False, n: int = 12) -> str:
    """Prefix branch ∪ contains branch. With no prefix columns, one contains scan (large tables: one pass, ranked in
    Python; ``LIMIT`` without DISTINCT stops the scan early on frequent matches)."""
    if not prefix_cols:
        sel = ", ".join(d.ident(c) for c in cols)
        sub = d.bind(sqlq.like_pattern(q))
        cw = " OR ".join(f"{d.ident(c)} ILIKE {sub}" for c in contains_cols)
        return f"SELECT {sel} FROM {d.table(table)} WHERE {extra} AND ({cw}) LIMIT {n * 10}"
    sel = ", ".join(d.ident(c) for c in cols)
    pfx = d.bind(sqlq.prefix_pattern(q))
    sub = d.bind(sqlq.like_pattern(q))
    pw = " OR ".join(f"lower({d.ident(c)}) LIKE {pfx}" for c in prefix_cols)
    cw = " OR ".join(f"{d.ident(c)} ILIKE {sub}" for c in contains_cols)
    dist = "DISTINCT " if distinct else ""
    t = d.table(table)
    return (f"SELECT * FROM (SELECT {dist}{sel} FROM {t} WHERE {extra} AND ({pw}) LIMIT {n}) a UNION ALL "
            f"SELECT * FROM (SELECT {dist}{sel} FROM {t} WHERE {extra} AND ({cw}) LIMIT {n * 2}) b")


def _py_two_branch(table: str, cols: list[str], prefix_cols: list[str], contains_cols: list[str], q: str,
                   keep: Callable[[dict], bool] = lambda r: True, n: int = 12, distinct: bool = False) -> list[dict]:
    ql = q.lower()
    rows = [r for r in reader.fixture_rows(table) if keep(r)]
    pfx = [r for r in rows if any(str(r.get(c) or "").lower().startswith(ql) for c in prefix_cols if r.get(c))]
    sub = [r for r in rows if any(ql in str(r.get(c) or "").lower() for c in contains_cols if r.get(c))]
    if not prefix_cols:                              # one contains scan, de-duplicated in Python
        out, seen = [], set()
        for r in sub[: n * 10]:
            k = tuple(r.get(c) for c in cols)
            if k not in seen:
                seen.add(k)
                out.append({c: r.get(c) for c in cols})
        return out

    def proj(rs: list[dict], limit: int) -> list[dict]:
        out, seen = [], set()
        for r in rs:
            row = {c: r.get(c) for c in cols}
            k = tuple(row.values())
            if distinct and k in seen:
                continue
            seen.add(k)
            out.append(row)
            if len(out) >= limit:
                break
        return out

    return proj(pfx, n) + proj(sub, n * 2)


def _serving(name: str, table: str, cols: list[str], prefix_cols: list[str], contains_cols: list[str], q: str,
             *, extra: Callable[[Dialect], str] | None = None, keep: Callable[[dict], bool] = lambda r: True,
             distinct: bool = False, n: int = 12) -> reader.ReadResult:
    """One source through the tiers (identical semantics on Postgres, Databricks SQL and the fixture)."""
    pg_sql, wh_sql, params = _both(lambda d: _two_branch(d, table, cols, prefix_cols, contains_cols, q,
                                                         extra(d) if extra else "TRUE", distinct, n))
    res = reader.read_sql(sqlq._key(f"search.{name}", pg_sql, wh_sql), pg_sql=pg_sql, wh_sql=wh_sql,  # noqa: SLF001
                          params=params,
                          fixture=lambda: _py_two_branch(table, cols, prefix_cols, contains_cols, q, keep, n, distinct))
    res.table = table
    return res


def _app(name: str, sql: str, params: dict) -> reader.ReadResult:
    res = reader.read_sql(f"sec.search.{name}", pg_sql=sql, wh_sql=None, params=params, fixture=[])
    res.table = name
    return res


def _sources(q: str) -> dict[str, Callable[[], reader.ReadResult]]:
    pfx, sub = sqlq.prefix_pattern(q), sqlq.like_pattern(q)
    return {
        "principals": lambda: _serving("principals", "principals",
                                       ["principal_key", "principal_type", "name", "display_name", "source",
                                        "privilege_tier"],
                                       ["name", "display_name"], ["name", "display_name", "application_id"], q, n=15),
        "securables": lambda: _serving("securables", "uc_grants", ["securable_type", "securable_full_name"],
                                       [], ["securable_full_name"], q,
                                       extra=lambda d: f"{d.ident('inherited_from')} IS NULL",
                                       keep=lambda r: r.get("inherited_from") is None, distinct=True, n=12),
        "objects": lambda: _serving("objects", "workspace_acls", ["object_type", "object_id", "object_name"],
                                    ["object_name"], ["object_name", "object_id"], q, distinct=True, n=8),
        "findings": lambda: _serving("findings", "risk_findings",
                                     ["finding_id", "rule_id", "severity", "title", "principal_name", "securable"],
                                     ["rule_id", "title"], ["title", "rule_id", "principal_name", "securable"], q, n=8),
        "resources": lambda: _serving("resources", "compute_inventory",
                                      ["resource_key", "resource_type", "resource_id", "resource_name", "owner"],
                                      ["resource_name", "resource_id"], ["resource_name", "resource_id"], q, n=8),
        "jobs": lambda: _serving("jobs", "job_cost", ["job_id", "job_name", "workspace_id", "run_as"],
                                 ["job_name", "job_id"], ["job_name"], q, distinct=True, n=8),
        "alerts": lambda: _app("alerts",
                               "SELECT * FROM (SELECT alert_id, category, severity, title, identity, resource, status "
                               "FROM alert WHERE lower(title) LIKE %(pfx)s LIMIT 8) a UNION ALL "
                               "SELECT * FROM (SELECT alert_id, category, severity, title, identity, resource, status "
                               "FROM alert WHERE title ILIKE %(sub)s OR identity ILIKE %(sub)s OR resource ILIKE %(sub)s "
                               "ORDER BY detected_at DESC LIMIT 16) b", {"pfx": pfx, "sub": sub}),
        "requests": lambda: _app("requests",
                                 "SELECT request_id, action_type, target_key, status, risk, requested_by "
                                 "FROM remediation_request WHERE request_id LIKE %(rid)s OR action_type ILIKE %(sub)s "
                                 "OR target_key ILIKE %(sub)s ORDER BY requested_at DESC LIMIT 8",
                                 {"rid": pfx, "sub": sub}),
    }


def _score(label: str, q: str, extra: list[str] = ()) -> int:
    ql = q.lower()
    best = 0
    for text in [label, *extra]:
        t = str(text or "").lower()
        if not t:
            continue
        if t == ql:
            best = max(best, 100)
        elif t.startswith(ql):
            best = max(best, 80)
        elif any(part.startswith(ql) for part in _WORD.split(t) if part):
            best = max(best, 60)
        elif ql in t:
            best = max(best, 40)
    return best


def _results(name: str, rows: list[dict], q: str) -> list[dict]:
    out: list[dict] = []
    for r in rows:
        if name == "principals":
            kind = "group" if r.get("principal_type") == "GROUP" else "principal"
            label = r.get("display_name") or r.get("name") or r["principal_key"]
            sub = " · ".join(x for x in ((r.get("principal_type") or "").replace("_", " ").lower(),
                                         r.get("name") if r.get("name") != label else None,
                                         r.get("privilege_tier")) if x)
            out.append({"kind": kind, "id": r["principal_key"], "label": label, "sublabel": sub,
                        "route": principal_route(r["principal_key"]),
                        "_s": _score(label, q, [r.get("name")])})
        elif name == "securables":
            n = r["securable_full_name"]
            out.append({"kind": "securable", "id": f"{r['securable_type']}:{n}", "label": n,
                        "sublabel": f"Unity Catalog {str(r['securable_type']).lower().replace('_', ' ')}",
                        "route": securable_route(r["securable_type"], n), "_s": _score(n, q, n.split("."))})
        elif name == "objects":
            label = r.get("object_name") or r["object_id"]
            out.append({"kind": "securable", "id": f"{r['object_type']}:{r['object_id']}", "label": label,
                        "sublabel": f"workspace {str(r['object_type']).replace('_', ' ')} · {r['object_id']}",
                        "route": securable_route(r["object_type"], r["object_id"]),
                        "_s": _score(label, q, [r["object_id"]])})
        elif name == "findings":
            out.append({"kind": "finding", "id": r["finding_id"], "label": r["title"],
                        "sublabel": f"{r['rule_id']} · {r['severity']}" + (f" · {r['principal_name']}"
                                                                          if r.get("principal_name") else ""),
                        "route": finding_route(r["finding_id"]),
                        "_s": _score(r["title"], q, [r["rule_id"], r.get("principal_name"), r.get("securable")]) - 5})
        elif name == "resources":
            label = r.get("resource_name") or r["resource_id"]
            out.append({"kind": "resource", "id": r["resource_key"], "label": label,
                        "sublabel": f"{str(r['resource_type']).replace('_', ' ').lower()} · {r['resource_id']}",
                        "route": f"/cost/explorer?resource={sqlq_quote(r['resource_key'])}",
                        "_s": _score(label, q, [r["resource_id"]])})
        elif name == "jobs":
            out.append({"kind": "job", "id": str(r["job_id"]), "label": r.get("job_name") or str(r["job_id"]),
                        "sublabel": f"job {r['job_id']}" + (f" · runs as {r['run_as']}" if r.get("run_as") else ""),
                        "route": f"/cost/explorer?job={sqlq_quote(str(r['job_id']))}",
                        "_s": _score(r.get("job_name") or "", q, [str(r["job_id"])])})
        elif name == "alerts":
            cost = r.get("category") == "cost"
            out.append({"kind": "alert", "id": r["alert_id"], "label": r["title"],
                        "sublabel": f"{r.get('severity')} · {r.get('status')}" + (f" · {r['identity']}"
                                                                                  if r.get("identity") else ""),
                        "route": ("/cost/anomalies?alert=" if cost else "/security/alerts?alert=")
                        + sqlq_quote(r["alert_id"]),
                        "_s": _score(r["title"], q, [r.get("identity"), r.get("resource")])})
        elif name == "requests":
            out.append({"kind": "request", "id": r["request_id"], "label": f"{r['action_type']} · {r['target_key']}",
                        "sublabel": f"{r.get('status')} · {r.get('risk')} · {r.get('requested_by')}",
                        "route": "/remediation?request=" + sqlq_quote(r["request_id"]),
                        "_s": _score(r["request_id"], q, [r["action_type"], r["target_key"]])})
    return out


def sqlq_quote(v: str) -> str:
    import urllib.parse

    return urllib.parse.quote(str(v), safe=":@")


def search(q: str | None) -> tuple[dict, reader.ReadResult]:
    qq = _clean(q)
    if len(qq) < MIN_Q:
        return {"results": [], "q": qq, "note": f"type at least {MIN_Q} characters"}, \
            reader.ReadResult([], "lakebase", None, None, None, "lakebase")
    out = reader.parallel(_sources(qq), max_workers=8)
    serving = {k: v for k, v in out.items() if k not in ("alerts", "requests")}
    any_real = any(r.source != "synthetic" for r in serving.values())
    used: list[reader.ReadResult] = []
    notes: list[str] = []
    results: list[dict] = []
    for name, res in out.items():
        if name in ("alerts", "requests"):
            if res.source == "lakebase":
                results += _results(name, res.rows, qq)
            continue
        if res.source == "synthetic" and any_real:
            notes.append(f"{res.table}: no live tier — skipped")
            continue
        used.append(res)
        results += _results(name, res.rows, qq)
    seen: set[tuple[str, str]] = set()
    unique = []
    for r in results:
        k = (r["kind"], r["id"])
        if k in seen:
            continue
        seen.add(k)
        unique.append(r)
    unique.sort(key=lambda r: (-(r["_s"] + KIND_WEIGHT.get(r["kind"], 0)), len(r["label"]), r["label"], r["id"]))
    final = [{k: v for k, v in r.items() if k != "_s"} for r in unique[:MAX_RESULTS]]
    res = reader.combine(*used) if used else reader.ReadResult([], "synthetic", None, "no source answered", None,
                                                              "lakebase")
    if notes:
        from backend.security.common import with_notes

        res = with_notes(res, *notes)
    return {"results": final, "q": qq}, res
