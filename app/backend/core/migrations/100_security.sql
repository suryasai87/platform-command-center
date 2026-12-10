-- =====================================================================================================================
-- 100_security — backend-security additions to the app store (additive + idempotent; indexes on pcc tables only).
-- The serving schema (pcc_serving) belongs to the collector; its indexes are requested from the collector track.
-- =====================================================================================================================

-- findings workflow overlay: status filters / counts on every findings read
CREATE INDEX IF NOT EXISTS finding_state_status_idx ON finding_state (status, updated_at DESC);

-- principal 360 + finding detail: open alerts of one identity (case-insensitive identity match)
CREATE INDEX IF NOT EXISTS alert_identity_lower_idx ON alert (lower(identity))
    WHERE status IN ('open', 'acknowledged', 'in_review', 'remediating');
-- global search: prefix match on alert titles
CREATE INDEX IF NOT EXISTS alert_title_pattern_idx ON alert (lower(title) text_pattern_ops);

-- executive overview: pending approvals
CREATE INDEX IF NOT EXISTS remediation_request_pending_idx ON remediation_request (requested_at DESC)
    WHERE status = 'pending_approval';

-- compliance: certification campaigns closed in the last 90 days
CREATE INDEX IF NOT EXISTS cert_campaign_status_idx ON cert_campaign (status, updated_at DESC);

-- admin user picker: prefix match on e-mail / display name of signed-in users
CREATE INDEX IF NOT EXISTS user_seen_email_pattern_idx ON user_seen (lower(email) text_pattern_ops);
CREATE INDEX IF NOT EXISTS user_seen_name_pattern_idx ON user_seen (lower(display_name) text_pattern_ops);

-- SoD rules: one ENABLED rule per capability pair (in either order) — the admin API answers 409 on a duplicate
CREATE UNIQUE INDEX IF NOT EXISTS sod_rule_pair_uq ON sod_rule (least(capability_a, capability_b),
                                                                greatest(capability_a, capability_b)) WHERE enabled;
