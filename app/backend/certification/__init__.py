"""Access certification (contracts/api.md → Certification) — backend-workflow track.

A campaign materialises DIRECT Unity Catalog grants (no ownership rows, no inherited rows — those are certified on
the securable that grants them) from the serving tables by scope (securable prefix, privilege tier, principal type,
sensitive only, privileged only). Reviewers decide keep / revoke / modify; a revoke opens a remediation request
(origin ``certification``) through the same governed workflow. Every step is audited.
"""
from __future__ import annotations

REQUIRED = ["cert_item_campaign_grant_uq"]
