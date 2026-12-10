-- =====================================================================================================================
-- 203_alert_suppressions — known-automation suppressions for audit-path alerts (lead, 2026-12-09). Additive.
--   alert_suppressions = {"actors": [{"actor": "<email | application id>", "reason": "…", "change_kinds": [...]?}]}
--   An event whose actor is listed (and, if given, whose change kind is listed) never becomes an alert; it stays in
--   the privilege-event timeline and the suppression reason is counted in the poller cycle. Admin-editable in
--   Admin → Policies (audited). Admin grants (ADMIN_ADD) are never suppressed.
-- =====================================================================================================================
INSERT INTO policy (key, value, updated_by) VALUES
    ('alert_suppressions', '{"actors": []}'::jsonb, 'system')
ON CONFLICT (key) DO NOTHING;
