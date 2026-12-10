"""Blast-radius facts from the serving tables (Lakebase ``pcc_serving`` → warehouse gold). App side only.

A synthetic answer is NEVER used for a real plan: if the read falls through to the synthetic tier the fact is
reported as unknown ("not available") instead of borrowing numbers from the fictional estate.
"""
from __future__ import annotations

import logging

from backend.core import reader

log = logging.getLogger("pcc.remediation.facts")


def _real(res: reader.ReadResult) -> list[dict] | None:
    return None if res.source == "synthetic" else res.rows


class ServingFacts:
    """``planner.Facts`` over ``uc_grants`` / ``group_members`` (cached per instance = per plan)."""

    def __init__(self) -> None:
        self._groups: dict[str, int | None] = {}

    def uc_access(self, securable: str, principal: str) -> dict | None:
        """Direct grants of ``principal`` on ``securable`` + every other path in the latest snapshot: inherited rows,
        broad groups (``account users`` / ``users``) and the workspace groups the principal belongs to."""
        groups: list[str] = []
        groups_note = None
        try:
            gm = reader.read_table("group_members", columns=["group_name", "member_name"], where={"member_name": principal})
            if gm.source == "synthetic":
                groups_note = "group memberships not checked (group_members not available)"
            else:
                groups = sorted({str(r["group_name"]) for r in gm.rows if r.get("group_name")})
        except Exception as exc:  # noqa: BLE001
            groups_note = f"group memberships not checked ({type(exc).__name__})"
        grantees = [principal, "account users", "users", *groups][:200]
        names = [f"g{i}" for i in range(len(grantees))]
        params = {"s": securable, **dict(zip(names, grantees))}
        try:
            res = reader.read_sql(
                "remediation.uc_access",
                pg_sql="SELECT grantee, privilege, inherited_from, is_ownership, collected_at FROM {serving}.uc_grants "
                       "WHERE securable_full_name = %(s)s AND grantee IN (" + ", ".join(f"%({n})s" for n in names) + ")",
                wh_sql="SELECT grantee, privilege, inherited_from, is_ownership, collected_at FROM {uc}.uc_grants "
                       "WHERE securable_full_name = :s AND grantee IN (" + ", ".join(f":{n}" for n in names) + ")",
                params=params)
        except Exception as exc:  # noqa: BLE001 — a blast radius never fails a plan
            log.info("uc_access failed: %s", exc)
            return None
        rows = _real(res)
        if rows is None:
            return {"basis": f"not available ({res.degraded_reason or 'serving tables unavailable'})", "direct": [], "residual": []}
        direct, residual = [], []
        for r in rows:
            mine = str(r.get("grantee") or "").lower() == principal.lower()
            if mine and not r.get("inherited_from"):
                direct.append(r.get("privilege"))
            else:
                via = r.get("grantee") if not mine else "inheritance"
                frm = f" (inherited from {r['inherited_from']})" if r.get("inherited_from") else ""
                residual.append({"privilege": r.get("privilege"), "via": f"{via}{frm}", "grantee": r.get("grantee"),
                                 "inherited_from": r.get("inherited_from")})
        basis = f"uc_grants snapshot ({res.source}, as of {res.as_of})" + (f"; {groups_note}" if groups_note else "")
        return {"basis": basis, "direct": sorted({d for d in direct if d}), "residual": residual}

    def group_size(self, group: str) -> int | None:
        if group in self._groups:
            return self._groups[group]
        size = None
        try:
            res = reader.aggregate("group_members", group_by=["group_name"], measures={"n": ("count", "*")},
                                   where={"group_name": group})
            rows = _real(res)
            if rows:
                size = int(rows[0].get("n") or 0)
        except Exception as exc:  # noqa: BLE001
            log.info("group_size failed: %s", exc)
        self._groups[group] = size
        return size

    def objects_under(self, securable_type: str, name: str) -> int | None:
        if securable_type not in ("CATALOG", "SCHEMA"):
            return None
        try:
            res = reader.read_sql(
                "remediation.objects_under",
                pg_sql="SELECT count(DISTINCT securable_full_name) AS n FROM {serving}.uc_grants "
                       "WHERE securable_full_name LIKE %(prefix)s",
                wh_sql="SELECT count(DISTINCT securable_full_name) AS n FROM {uc}.uc_grants WHERE securable_full_name LIKE :prefix",
                params={"prefix": f"{name}.%"})
        except Exception as exc:  # noqa: BLE001
            log.info("objects_under failed: %s", exc)
            return None
        rows = _real(res)
        return int(rows[0]["n"]) if rows else None

