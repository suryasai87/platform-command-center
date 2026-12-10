"""Near-real-time alerts (contracts/api.md → Alerts) — backend-workflow track.

* ``poller``   — the leader-elected background poller (``pg_try_advisory_lock``): fast-lane API diffs of every
                 watch item, new privilege / provisioning events from ``pcc_serving``, cost-alert candidates,
                 notifications, plus the remediation sweeps (expiry, executor runs).
* ``fastlane`` — fetch + fingerprint + diff of one watch item (SCIM admins group / SP entitlements / group members,
                 UC permissions, workspace ACLs).
* ``rules``    — ``pcc.policy.alert_rules`` evaluation (first match wins).
* ``store``    — alert upsert (dedupe_key), events, enrichment, notifications.
* ``verify``   — after a live remediation: poll the target now and move the alert to ``remediated`` with evidence.
* ``simulate`` — the sandbox-only "Simulate privilege escalation" demo changes.
"""
from __future__ import annotations

REQUIRED = ["alert_dedupe_key_key", "alert_open_status_idx", "watch_item_target_uq", "alert_match_idx"]
