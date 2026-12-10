-- =====================================================================================================================
-- 202_alert_tuning — alert rule tuning 2026-12-09 (backend-workflow). Additive and idempotent.
--   * new policy keys (never overwrite an existing key):
--       alert_lookback_hours  24   — events older than this never become alerts (historical backfills)
--       alert_relevance            — account-level non-UC events alert only for workspace principals / relevant groups
--   * the seeded alert_rules are tuned ONLY while they are still the system default (never an admin's edit):
--       ALR-SEC-006 GROUP_ADD → only for a relevant group (privileged / watched / sandbox): when += group_relevant
--       ALR-SEC-007 → ADMIN_REMOVE only, severity low (identity deactivation = routine offboarding → no alert)
-- =====================================================================================================================
INSERT INTO policy (key, value, updated_by) VALUES
    ('alert_lookback_hours', '24'::jsonb, 'system'),
    ('alert_relevance', '{"account_level_non_uc": "workspace_principals_or_privileged_groups",
      "exempt_change_kinds": ["ADMIN_ADD"],
      "privileged_group_capabilities": ["WORKSPACE_ADMIN", "METASTORE_ADMIN", "ACCOUNT_ADMIN", "CATALOG_OWNER",
                                        "GRANT_MANAGER", "SECRET_MANAGER", "EXTERNAL_DATA_ADMIN", "PROD_DATA_WRITER"]}'::jsonb,
     'system')
ON CONFLICT (key) DO NOTHING;

UPDATE policy
SET value = jsonb_set(value, '{rules}', (
        SELECT jsonb_agg(
            CASE r ->> 'rule_id'
                WHEN 'ALR-SEC-006' THEN jsonb_set(r, '{when}', (r -> 'when') || '{"group_relevant": true}'::jsonb)
                    || '{"title": "Principal added to a privileged / watched group"}'::jsonb
                WHEN 'ALR-SEC-007' THEN r || '{"title": "Admin role removed (workspace / account)", "severity": "low",
                                               "when": {"change_kind": ["ADMIN_REMOVE"]}}'::jsonb
                ELSE r
            END ORDER BY ord)
        FROM jsonb_array_elements(value -> 'rules') WITH ORDINALITY AS t (r, ord))),
    version = version + 1, updated_by = 'system:migration-202', updated_at = now()
WHERE key = 'alert_rules'
  AND updated_by IN ('system', 'system:migration-200')
  AND NOT (value -> 'rules') @> '[{"when": {"group_relevant": true}}]'::jsonb;
