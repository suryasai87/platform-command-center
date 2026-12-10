-- =====================================================================================================================
-- 201_fast_lane_coverage — per-watch-item coverage of the fast lane (backend-workflow). Additive and idempotent.
--   mode               fast_lane (API state) | audit_only (no trustworthy API route for the app identity — covered by
--                      pcc_serving.privilege_events + the collector snapshot instead; NOT an error)
--   coverage           full | service_principals (non-admin ServicePrincipals-list route) | none
--   mode_reason        why, in plain words (shown on the poller page)
--   primary_denied_at  when the primary API last answered PermissionDenied (retried at most every 30 min)
--   primary_denial     that exact denial
-- =====================================================================================================================
ALTER TABLE fast_lane_state ADD COLUMN IF NOT EXISTS mode              text NOT NULL DEFAULT 'fast_lane';
ALTER TABLE fast_lane_state ADD COLUMN IF NOT EXISTS coverage          text;
ALTER TABLE fast_lane_state ADD COLUMN IF NOT EXISTS mode_reason       text;
ALTER TABLE fast_lane_state ADD COLUMN IF NOT EXISTS primary_denied_at timestamptz;
ALTER TABLE fast_lane_state ADD COLUMN IF NOT EXISTS primary_denial    text;
DO $do$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
                   WHERE c.conname = 'fast_lane_state_mode_chk' AND n.nspname = {app_schema_literal}) THEN
        ALTER TABLE fast_lane_state ADD CONSTRAINT fast_lane_state_mode_chk CHECK (mode IN ('fast_lane', 'audit_only'));
    END IF;
END
$do$;
