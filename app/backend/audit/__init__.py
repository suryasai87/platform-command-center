"""``/api/audit/*`` — read, verify and export the tamper-evident audit chain (``core.audit`` writes it).

Auditors / platform admins see every entry; any other signed-in user sees only their own. Verify recomputes the hash
chain; every CSV export is itself evidence (``pcc.export_log`` + an ``export.csv`` audit row).
"""
from __future__ import annotations

REQUIRED = ["audit_log_append_only", "audit_log_no_truncate", "audit_log_hash_uq"]
