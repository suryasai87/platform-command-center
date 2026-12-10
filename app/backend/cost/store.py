"""App-store (Lakebase ``pcc``) access for the cost track — reads that never raise, one cached overlay read.

Every cost view needs some of the app's own state (active budgets, cost mappings, rec_state, cost-alert statuses).
``cost_state()`` reads all of it in ONE statement (one round trip), cached for the read-cache TTL and invalidated by
every cost write, so a view runs its overlay read in the same parallel stage as its data reads.

When the store is unreachable a view still answers from the collector tiers and says what it could not overlay
(``AppRead.note``) instead of failing. Writes go through ``core.writes`` (400 → 503 → 403 → 409) in their modules.
"""
from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from backend.core import lakebase
from backend.core.jsonutil import clean

log = logging.getLogger("pcc.cost.store")

STATE_TTL_S = 30.0
STATE_SQL = (
    "SELECT 'budget' AS kind, to_jsonb(b) AS doc FROM budget b WHERE b.active "
    "UNION ALL SELECT 'cost_mapping', to_jsonb(m) FROM cost_mapping m "
    "UNION ALL SELECT 'rec_state', to_jsonb(r) FROM rec_state r "
    "UNION ALL SELECT 'alert', jsonb_build_object('dedupe_key', a.dedupe_key, 'alert_id', a.alert_id, "
    "'status', a.status, 'detected_at', a.detected_at, 'rule_id', a.rule_id, 'severity', a.severity, 'title', a.title, "
    "'resource_type', a.resource_type, 'resource', a.resource, 'event_time', a.event_time, 'impact', a.impact) FROM alert a "
    "WHERE a.category = 'cost' AND a.detected_at >= now() - interval '120 days'")


@dataclass
class AppRead:
    rows: list[dict]
    ok: bool
    error: str | None = None
    table: str = ""

    @property
    def note(self) -> str | None:
        return None if self.ok else f"{self.table}: app store unavailable ({self.error})"


def app_read(table: str, sql: Any, params: Any = None) -> AppRead:
    """One read of the app schema; ``ok=False`` + the reason instead of an exception."""
    try:
        return AppRead([clean(r) for r in lakebase.app_query(sql, params)], True, None, table)
    except Exception as exc:
        detail = getattr(exc, "detail", None) or str(exc)
        log.info("app store read %s failed: %s", table, detail)
        return AppRead([], False, " ".join(str(detail).split())[:200], table)


@dataclass
class _Entry:
    at: float
    value: Any


@dataclass
class TtlCache:
    ttl_s: float = STATE_TTL_S
    _data: dict[str, _Entry] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def get(self, key: str, load: Callable[[], AppRead]) -> AppRead:
        from backend.core.config import get_settings

        now = time.time()
        ttl = min(self.ttl_s, get_settings().cache_ttl_s)
        with self._lock:
            hit = self._data.get(key)
        if hit and now - hit.at < ttl:
            return hit.value
        value = load()
        if value.ok:  # never cache an outage
            with self._lock:
                self._data[key] = _Entry(now, value)
        return value

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


CACHE = TtlCache()


def invalidate() -> None:
    CACHE.clear()


def cost_state() -> AppRead:
    """All overlay rows: ``[{"kind": "budget" | "cost_mapping" | "rec_state" | "alert", "doc": {...}}]``."""
    return CACHE.get("cost_state", lambda: app_read("cost_state", STATE_SQL))


def state_part(kind: str, table: str | None = None) -> AppRead:
    """One kind of ``cost_state`` as an AppRead of plain rows."""
    from backend.core.jsonutil import coerce

    st = cost_state()
    rows = []
    for r in st.rows:
        if r.get("kind") != kind or not isinstance(r.get("doc"), dict):
            continue
        doc = dict(r["doc"])
        for k, v in doc.items():
            if k.endswith("_at") and isinstance(v, str):
                doc[k] = coerce(v, "TIMESTAMP")
        rows.append(doc)
    return AppRead(rows, st.ok, st.error, table or kind)


def notes(*reads: AppRead | None) -> list[str]:
    out: list[str] = []
    for r in reads:
        if r is not None and r.note and r.note not in out:
            out.append(r.note)
    return out
