"""``GET /api/coverage`` — what is live, partial or not available (the collector's ``coverage`` table, every domain)."""
from __future__ import annotations

from backend.core import reader

STATUSES = ("live", "partial", "not_available")
DOMAIN_ORDER = {"security": 0, "cost": 1, "ops": 2, "platform": 3}


def coverage(domain: str | None = None) -> tuple[dict, reader.ReadResult]:
    where = {"domain": domain} if domain else None
    res = reader.read_table("coverage", where=where, order_by="source_key")
    items = sorted(res.rows, key=lambda r: (DOMAIN_ORDER.get(str(r.get("domain")), 9), str(r.get("source_key"))))
    summary = {s: sum(1 for r in items if r.get("status") == s) for s in STATUSES}
    by_domain: dict[str, dict[str, int]] = {}
    for r in items:
        d = by_domain.setdefault(str(r.get("domain")), {s: 0 for s in STATUSES})
        if r.get("status") in d:
            d[r["status"]] += 1
    gaps = [{"source_key": r["source_key"], "label": r.get("label"), "integration_required": r.get("integration_required")}
            for r in items if r.get("status") == "not_available"]
    return {"items": items, "summary": summary, "by_domain": by_domain, "integration_required": gaps}, res


def empty() -> dict:
    return {"items": [], "summary": {s: 0 for s in STATUSES}, "by_domain": {}, "integration_required": []}
