"""``backend.security`` — security visibility: posture, principals, effective access (user- and object-centric),
privileged identities, findings (+ the SoD engine and the workflow overlay), history, events and compliance.

Reads go through ``core.reader`` (Lakebase ``pcc_serving`` → warehouse gold → synthetic, labelled) via the small
three-dialect DSL in ``backend.security.sqlq``; nothing here ever writes the collector's tables. ``REQUIRED`` lists
the app-store indexes migration 100 adds (``/api/health`` reports any that are missing).
"""

REQUIRED = ["finding_state_status_idx", "alert_identity_lower_idx", "remediation_request_pending_idx",
            "cert_campaign_status_idx", "sod_rule_pair_uq"]
