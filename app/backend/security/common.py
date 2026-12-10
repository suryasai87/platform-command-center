"""Shared helpers of the security views: tier alignment, permission paths, routes, policy values."""
from __future__ import annotations

import datetime as dt
import logging
import urllib.parse
from typing import Any, Iterable

from backend.core import reader
from backend.core.jsonutil import loads, parse_ts

log = logging.getLogger("pcc.security")

SEVERITIES = ("critical", "high", "medium", "low")
OPEN_STATES = ("open", "in_review", "remediating")          # a finding in these states still counts as open
ADMIN_KINDS = ("WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN")
ACCOUNT_USERS, USERS, ADMINS = "account users", "users", "admins"
DEFAULT_DORMANT_DAYS = 30
SYSTEM_GROUPS = (ACCOUNT_USERS, USERS, ADMINS)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def empty_result(table: str | None = None, reason: str | None = None) -> reader.ReadResult:
    return reader.ReadResult([], "synthetic", None, reason, table, "lakebase")


def aligned(base: reader.ReadResult, other: reader.ReadResult, what: str) -> tuple[list[dict], str | None]:
    """Rows of a secondary read that may be merged into a view whose primary read is ``base``.

    Synthetic rows are never mixed into a view built from real telemetry: when ``base`` is real (Lakebase or
    warehouse) and ``other`` fell back to the synthetic tier, the secondary rows are dropped and a note says why."""
    if other.source == "synthetic" and base.source != "synthetic":
        why = other.degraded_reason or "not available"
        return [], f"{what} not available on a live tier ({why}) — omitted rather than mixed with synthetic data"
    return other.rows, None


def with_notes(res: reader.ReadResult, *notes: str | None) -> reader.ReadResult:
    extra = [n for n in notes if n]
    if not extra:
        return res
    reason = "; ".join([*(res.degraded_reason.split("; ") if res.degraded_reason else []), *extra])
    return reader.ReadResult(res.rows, res.source, res.as_of, reason, res.table, res.home)


def is_real(res: reader.ReadResult) -> bool:
    return res.source != "synthetic"


def name_of_key(key: str | None) -> str:
    return (key or "").split(":", 1)[1] if key and ":" in key else (key or "")


def type_of_key(key: str | None) -> str:
    prefix = (key or "").split(":", 1)[0]
    return {"USER": "USER", "GROUP": "GROUP", "SP": "SERVICE_PRINCIPAL"}.get(prefix, "UNKNOWN")


def group_key(name: str) -> str:
    return f"GROUP:{name}"


def principal_route(key: str) -> str:
    return "/security/access?principal=" + urllib.parse.quote(key, safe=":@")


def securable_route(securable_type: str, name: str) -> str:
    return ("/security/access?type=" + urllib.parse.quote(securable_type or "", safe="")
            + "&name=" + urllib.parse.quote(name or "", safe=".@:"))


def finding_route(finding_id: str) -> str:
    return "/security/findings?finding=" + urllib.parse.quote(finding_id, safe="")


# ---------------------------------------------------------------------------------------------- permission paths

def step(kind: str, label: str, detail: str | None = None) -> dict:
    out = {"kind": kind, "label": label}
    if detail:
        out["detail"] = detail
    return out


def normalize_path(value: Any) -> list[dict]:
    """A permission path as ``[{kind, label, detail?}]`` whatever the producer wrote: a JSON array of step objects
    (risk_findings) or of strings (privileged_identities: ``["a@b", "group x", "MANAGE on CATALOG c"]``)."""
    raw = loads(value, None) if isinstance(value, str) else value
    if not isinstance(raw, list):
        return []
    out: list[dict] = []
    n = len(raw)
    for i, s in enumerate(raw):
        if isinstance(s, dict):
            label = str(s.get("label") or "")
            if label:
                out.append(step(str(s.get("kind") or "grant"), label, s.get("detail")))
            continue
        text = str(s)
        low = text.lower()
        if i == 0:
            out.append(step("principal", text))
        elif low.startswith("group "):
            out.append(step("group", text[6:]))
        elif low in ("workspace admin", "account admin", "metastore admin"):
            out.append(step("admin", text))
        elif low.startswith("metastore owner") or low.startswith("owner of") or low.startswith("owner "):
            out.append(step("owner", text))
        elif low.startswith("entitlement"):
            out.append(step("entitlement", text))
        elif low.startswith("inherited") or low.startswith("inherit "):
            out.append(step("inherit", text))
        else:
            out.append(step("grant" if i == n - 1 else "group", text))
    return out


def membership_steps(group_names: list[str], *, implicit: str | None = None) -> list[dict]:
    """``["platform-ops", "admins"]`` (member's direct parent first, contract ``group_members.path``) → group steps."""
    if implicit:
        return [step("group", group_names[-1] if group_names else implicit, implicit)]
    steps = []
    for i, g in enumerate(group_names):
        steps.append(step("group", g, "direct member" if i == 0 else f"contains {group_names[i - 1]}"))
    return steps


def ancestor_type(inherited_from: str | None, metastore_ids: Iterable[str] = ()) -> str:
    """The securable type an inherited UC row comes from (``demo_catalog`` → CATALOG, ``a.b`` → SCHEMA)."""
    if not inherited_from:
        return ""
    if inherited_from in set(metastore_ids) or (len(inherited_from) == 36 and inherited_from.count("-") == 4):
        return "METASTORE"
    dots = inherited_from.count(".")
    return "CATALOG" if dots == 0 else "SCHEMA" if dots == 1 else "SECURABLE"


def grant_steps(domain: str, securable_type: str, securable: str, privilege: str, *, inherited_from: str | None,
                is_ownership: bool) -> list[dict]:
    if is_ownership:
        return [step("owner", f"OWNER of {securable_type} {securable}")]
    if inherited_from:
        if domain == "uc":
            src_type = ancestor_type(inherited_from)
            return [step("grant", f"{privilege} on {src_type} {inherited_from}".replace("  ", " ")),
                    step("inherit", f"{securable_type} {securable}", f"inherited from {inherited_from}")]
        return [step("grant", f"{privilege} on {inherited_from}"),
                step("inherit", f"{securable_type} {securable}", f"inherited from {inherited_from}")]
    return [step("grant", f"{privilege} on {securable_type} {securable}")]


# ---------------------------------------------------------------------------------------------- misc

def ts_days_ago(value: Any, now: dt.datetime | None = None) -> int | None:
    t = parse_ts(value)
    if t is None:
        return None
    now = (now or now_utc()).astimezone(dt.timezone.utc).replace(tzinfo=None)
    return max(0, (now - t).days)


def facet_dict(values: Iterable[Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        k = "null" if v is None else ("true" if v is True else "false" if v is False else str(v))
        out[k] = out.get(k, 0) + 1
    return out


def merge_facets(*parts: dict[str, dict[str, int]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for p in parts:
        for f, vals in (p or {}).items():
            tgt = out.setdefault(f, {})
            for v, n in vals.items():
                tgt[v] = tgt.get(v, 0) + int(n)
    return out


_ttl_lock = __import__("threading").Lock()
_ttl: dict[str, tuple[float, Any]] = {}
CONFIG_TTL_S = 15.0


def ttl_cached(key: str, ttl_s: float, fn: Any) -> Any:
    """Process-wide TTL cache for rarely-changing app-store configuration (policy, SoD rules). Admin writes call
    ``invalidate_config()`` (the app runs one process), so an edit is visible on the next request."""
    import time

    now = time.time()
    with _ttl_lock:
        hit = _ttl.get(key)
        if hit and now - hit[0] < ttl_s:
            return hit[1]
    value = fn()
    with _ttl_lock:
        _ttl[key] = (now, value)
    return value


def invalidate_config(prefix: str = "") -> None:
    with _ttl_lock:
        for k in [k for k in _ttl if k.startswith(prefix)]:
            _ttl.pop(k, None)


_MISSING = object()


def policy_value(key: str, default: Any) -> Any:
    """A ``pcc.policy`` value (JSON) — ``default`` while the app store is unavailable (failures are not cached)."""
    def load() -> Any:
        from backend.core import lakebase

        try:
            rows = lakebase.app_query("SELECT value FROM policy WHERE key = %s", (key,))
        except Exception as exc:  # noqa: BLE001 — policy reads fall back to the documented default
            log.debug("policy %s unavailable: %s", key, exc)
            return _MISSING
        if not rows:
            return None
        v = rows[0]["value"]
        return loads(v, v) if isinstance(v, str) else v

    v = ttl_cached(f"policy:{key}", CONFIG_TTL_S, load)
    if v is _MISSING:
        invalidate_config(f"policy:{key}")
        return default
    return default if v is None else v


def dormant_threshold() -> int:
    v = policy_value("dormant_days", DEFAULT_DORMANT_DAYS)
    try:
        return max(1, int(v))
    except (TypeError, ValueError):
        return DEFAULT_DORMANT_DAYS
