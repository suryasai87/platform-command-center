"""``backend.admin`` — in-app administration: roles (wrapping ``core.roles``), the user picker (``pcc.user_seen`` +
SCIM), policy, approval policy (with security floors), SoD rules, monitored workspaces, the fast-lane watch list,
notification channels and job status / governed run-now. Every write is validated, guarded (400 → 503 → 403 → 409)
and audited in the same transaction."""

REQUIRED = ["user_seen_email_pattern_idx", "user_seen_name_pattern_idx"]
