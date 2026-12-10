"""``scope_check(target, ctx)`` — LIVE only on sandbox ledger objects, dry-run everywhere else (contracts/actions.md).

Evaluated by the app at plan time AND again by the executor notebook right before the call (same code). Pure.

Order of the rules (first hit wins, the reason says which):

1. **Hard deny list** — always dry-run, even if someone adds the object to the ledger: the ``admins`` group and the
   other system groups (``account users``, ``users``), the metastore owner, account / metastore admins we know of,
   the app's own service principal and the deployer. Never delete identities (there is no delete action at all).
2. ``PCC_EXECUTION_MODE=dry_run`` → dry-run everywhere.
3. The ledger could not be read from a real tier (Lakebase / warehouse) → dry-run (a synthetic ledger never counts).
4. EVERY object the change touches must be a ledger object: the securable (UC table/schema under
   ``${catalog}.${sandbox_schema}``), the workspace object (sandbox warehouse / job / cluster), the identity
   (sandbox service principal) and the group (sandbox workspace group). A UC change on a sandbox table for a
   principal that is not a sandbox identity is dry-run.
5. Otherwise live.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable

SYSTEM_GROUPS = frozenset({"admins", "account users", "users"})   # never a group-membership target
ALWAYS_DENIED_PRINCIPALS = frozenset({"admins"})                    # never the principal of any change
HARD_DENY_REASON = "hard deny list"


def _scim_from_purpose(purpose: str | None) -> str | None:
    m = re.search(r"scim id\s*[:=]?\s*(\d+)", purpose or "", re.IGNORECASE)
    return m.group(1) if m else None


@dataclass(frozen=True)
class Ledger:
    """The ownership ledger (``pcc_serving.sandbox_resources``) — the ONLY live-remediation targets."""

    rows: tuple[dict, ...] = ()
    source: str = "none"            # lakebase | warehouse | none (synthetic is never accepted)
    error: str | None = None

    @classmethod
    def from_rows(cls, rows: Iterable[dict], source: str, error: str | None = None) -> "Ledger":
        if source not in ("lakebase", "warehouse"):
            return cls((), "none", error or f"ledger not available from a real tier (source {source})")
        return cls(tuple(dict(r) for r in rows), source, error)

    @property
    def usable(self) -> bool:
        return self.source in ("lakebase", "warehouse")

    def _of(self, *types: str) -> list[dict]:
        return [r for r in self.rows if str(r.get("resource_type") or "").upper() in types]

    def uc_objects(self) -> set[str]:
        return {str(r.get("resource_id") or "").lower() for r in self._of("UC_TABLE", "UC_SCHEMA")}

    def sp(self, application_id: str) -> dict | None:
        a = (application_id or "").strip().lower()
        for r in self._of("SERVICE_PRINCIPAL"):
            if str(r.get("resource_id") or "").lower() == a:
                return {"application_id": r.get("resource_id"), "name": r.get("resource_name"),
                        "scim_id": _scim_from_purpose(r.get("purpose")), "resource_key": r.get("resource_key")}
        return None

    def sp_by_scim(self, scim_id: str) -> dict | None:
        for r in self._of("SERVICE_PRINCIPAL"):
            if _scim_from_purpose(r.get("purpose")) == str(scim_id):
                return self.sp(str(r.get("resource_id")))
        return None

    def sps(self) -> list[dict]:
        return [x for x in (self.sp(str(r.get("resource_id"))) for r in self._of("SERVICE_PRINCIPAL")) if x]

    def group(self, name_or_id: str) -> dict | None:
        n = (name_or_id or "").strip().lower()
        for r in self._of("WORKSPACE_GROUP"):
            if n in (str(r.get("resource_id") or "").lower(), str(r.get("resource_name") or "").lower()):
                return {"scim_id": r.get("resource_id"), "name": r.get("resource_name"), "resource_key": r.get("resource_key")}
        return None

    def object_ids(self, *types: str) -> set[str]:
        return {str(r.get("resource_id") or "") for r in self._of(*types)}

    def principal_names(self) -> set[str]:
        """Every ledger identity as UC / ACL APIs name it (SP application ids, group names) — lower-cased."""
        out = {str(r.get("resource_id") or "").lower() for r in self._of("SERVICE_PRINCIPAL")}
        out |= {str(r.get("resource_name") or "").lower() for r in self._of("WORKSPACE_GROUP")}
        return {x for x in out if x}

    def types_present(self) -> set[str]:
        return {str(r.get("resource_type") or "").upper() for r in self.rows}

    def name_of(self, principal: str) -> str | None:
        p = (principal or "").strip().lower()
        for r in self.rows:
            if str(r.get("resource_id") or "").lower() == p:
                return r.get("resource_name")
        return None


@dataclass(frozen=True)
class ScopeContext:
    execution_mode: str                       # sandbox_live | dry_run
    catalog: str
    sandbox_schema: str
    ledger: Ledger
    protected_principals: frozenset[str] = field(default_factory=frozenset)   # lower-cased names / ids
    protected_groups: frozenset[str] = SYSTEM_GROUPS
    denied_principals: frozenset[str] = ALWAYS_DENIED_PRINCIPALS

    @property
    def sandbox_prefix(self) -> str:
        return f"{self.catalog}.{self.sandbox_schema}".lower()


@dataclass(frozen=True)
class Target:
    """Everything one change touches."""

    kind: str                                  # uc | ws | identity | group | cluster | warehouse | job | serving | none
    securable_type: str | None = None
    securable: str | None = None
    object_type: str | None = None             # Permissions API segment (sql/warehouses, jobs, clusters …)
    object_id: str | None = None
    principals: tuple[str, ...] = ()           # UC / ACL principal names or SP application ids
    group: str | None = None                   # group display name or SCIM id
    label: str = ""


@dataclass(frozen=True)
class Verdict:
    mode: str                                  # live | dry_run
    reason: str
    denied: bool = False

    def as_dict(self) -> dict:
        return {"mode": self.mode, "reason": self.reason, "denied": self.denied}


_WS_LEDGER_TYPE = {"sql/warehouses": "SQL_WAREHOUSE", "jobs": "JOB", "clusters": "CLUSTER"}


def deny_reason(target: Target, ctx: ScopeContext) -> str | None:
    """Why this target is on the hard deny list (None = not denied)."""
    for p in target.principals:
        pl = (p or "").strip().lower()
        if pl in ctx.denied_principals:
            return f"{HARD_DENY_REASON}: the '{p}' group is never changed by the app"
        if pl in ctx.protected_principals:
            return f"{HARD_DENY_REASON}: '{p}' is a protected identity (metastore owner, account/metastore admin, the app itself or the deployer)"
    if target.group is not None and target.group.strip().lower() in ctx.protected_groups:
        return f"{HARD_DENY_REASON}: the '{target.group}' group is never changed by the app"
    if target.kind == "uc" and (target.securable_type or "").upper() == "METASTORE":
        return f"{HARD_DENY_REASON}: metastore-level changes are never executed by the app"
    return None


def scope_check(target: Target, ctx: ScopeContext) -> Verdict:
    """Live only for ledger objects in sandbox_live mode — see the module docstring for the rule order."""
    denied = deny_reason(target, ctx)
    if denied:
        return Verdict("dry_run", denied, denied=True)
    if target.kind in ("none", "serving"):
        return Verdict("dry_run", "no live executor for this target type — dry-run (recorded calls + CLI)")
    if ctx.execution_mode != "sandbox_live":
        return Verdict("dry_run", f"execution mode is {ctx.execution_mode} — nothing is changed anywhere")
    if not ctx.ledger.usable:
        return Verdict("dry_run", f"sandbox ledger unavailable ({ctx.ledger.error or 'not read'}) — dry-run until it can be read")
    led = ctx.ledger
    if target.kind == "uc":
        name = (target.securable or "").lower()
        if not (name == ctx.sandbox_prefix or name.startswith(ctx.sandbox_prefix + ".")):
            return Verdict("dry_run", f"{target.securable} is outside the sandbox schema {ctx.sandbox_prefix}")
        if name not in led.uc_objects():
            return Verdict("dry_run", f"{target.securable} is not in the sandbox ledger")
    elif target.kind in ("ws", "cluster", "warehouse", "job"):
        ltype = _WS_LEDGER_TYPE.get(target.object_type or "")
        if ltype is None or str(target.object_id) not in led.object_ids(ltype):
            return Verdict("dry_run", f"{target.object_type}/{target.object_id} is not a sandbox ledger object")
    elif target.kind == "identity":
        pass                                      # checked through principals below
    elif target.kind == "group":
        if target.group is None or led.group(target.group) is None:
            return Verdict("dry_run", f"group '{target.group}' is not a sandbox ledger group")
    else:
        return Verdict("dry_run", f"unknown target kind {target.kind!r}")
    names = led.principal_names()
    for p in target.principals:
        if (p or "").strip().lower() not in names:
            return Verdict("dry_run", f"principal '{p}' is not a sandbox ledger identity")
    if target.kind == "identity" and not target.principals:
        return Verdict("dry_run", "no identity given")
    return Verdict("live", f"sandbox ledger object(s) in {ctx.execution_mode} mode — LIVE")


def protected_set(*names: Any) -> frozenset[str]:
    out = set()
    for n in names:
        if isinstance(n, (list, tuple, set, frozenset)):
            out |= {str(x).strip().lower() for x in n if x}
        elif n:
            out.add(str(n).strip().lower())
    return frozenset(out)
