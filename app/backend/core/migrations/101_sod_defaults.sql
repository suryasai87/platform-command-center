-- =====================================================================================================================
-- 101_sod_defaults — backend-security: GRANT_MANAGER × AUDIT_READER is noise on a real estate.
-- `account users` holds SELECT on the `system` catalog, so AUDIT_READER is near-universal and the rule would flag
-- thousands of principals. Disabled by default (only while it still carries its seeded version 1 — an admin's later
-- edit is never overwritten; idempotent: the version moves to 2).
-- =====================================================================================================================
UPDATE sod_rule
   SET enabled = false,
       description = 'disabled by default: AUDIT_READER is universal through account users → SELECT on system; '
                     'enable after narrowing system grants',
       version = version + 1, updated_by = 'system', updated_at = now()
 WHERE rule_id = 'SOD-002' AND version = 1 AND enabled
   AND capability_a = 'GRANT_MANAGER' AND capability_b = 'AUDIT_READER';
