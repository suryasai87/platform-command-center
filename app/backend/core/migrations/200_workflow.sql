-- =====================================================================================================================
-- 200_workflow — backend-workflow additions (alerts poller, remediation executor, certification, audit). Additive and
-- idempotent; runs with search_path = <app_schema>, public (no parameters).
-- =====================================================================================================================

-- ------------------------------------------------------------------------------------------------ remediation requests
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS token_jti   text;          -- the consumed confirm token
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS job_run_id  text;          -- privileged_job run
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS executed_by text;
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS executor    text;          -- app_sp | privileged_job | dry_run | none
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS domain      text;          -- security | cost | both
ALTER TABLE remediation_request ADD COLUMN IF NOT EXISTS expires_at  timestamptz;   -- pending approval → expired (72 h)
CREATE UNIQUE INDEX IF NOT EXISTS remediation_request_token_jti_uq ON remediation_request (token_jti) WHERE token_jti IS NOT NULL;
CREATE INDEX IF NOT EXISTS remediation_request_executing_idx ON remediation_request (updated_at) WHERE status = 'executing';
CREATE INDEX IF NOT EXISTS remediation_request_pending_idx ON remediation_request (expires_at) WHERE status = 'pending_approval';
CREATE INDEX IF NOT EXISTS remediation_request_rollback_idx ON remediation_request (rollback_of) WHERE rollback_of IS NOT NULL;
CREATE INDEX IF NOT EXISTS execution_log_job_run_idx ON execution_log (job_run_id) WHERE job_run_id IS NOT NULL;

-- review items: link to the request they review (submit_for_review / break-glass post-hoc review)
ALTER TABLE review_item ADD COLUMN IF NOT EXISTS request_id text REFERENCES remediation_request (request_id);
ALTER TABLE review_item ADD COLUMN IF NOT EXISTS kind text NOT NULL DEFAULT 'review';
DO $do$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace
                   WHERE c.conname = 'review_item_kind_chk' AND n.nspname = {app_schema_literal}) THEN
        ALTER TABLE review_item ADD CONSTRAINT review_item_kind_chk CHECK (kind IN ('review', 'break_glass'));
    END IF;
END
$do$;
CREATE INDEX IF NOT EXISTS review_item_request_idx ON review_item (request_id) WHERE request_id IS NOT NULL;
-- at most one open break-glass review per request
CREATE UNIQUE INDEX IF NOT EXISTS review_item_break_glass_uq ON review_item (request_id) WHERE kind = 'break_glass' AND status = 'open';

-- ------------------------------------------------------------------------------------------------ alerts
CREATE INDEX IF NOT EXISTS alert_request_idx ON alert (request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alert_match_idx ON alert (lower(identity), resource, privilege, detected_at DESC);
CREATE INDEX IF NOT EXISTS alert_pending_actor_idx ON alert (detected_at DESC)
    WHERE source = 'fast_lane' AND granting_actor = 'pending audit correlation';
ALTER TABLE poller_status ADD COLUMN IF NOT EXISTS state        jsonb NOT NULL DEFAULT '{}'::jsonb;  -- cursors + last cycle
ALTER TABLE poller_status ADD COLUMN IF NOT EXISTS interval_s   int;
ALTER TABLE poller_status ADD COLUMN IF NOT EXISTS leader_since timestamptz;
INSERT INTO poller_status (name, runs) VALUES ('alerts', 0) ON CONFLICT (name) DO NOTHING;

-- ------------------------------------------------------------------------------------------------ certification
CREATE UNIQUE INDEX IF NOT EXISTS cert_item_campaign_grant_uq
    ON cert_item (campaign_id, principal_key, coalesce(securable_type, ''), coalesce(securable, ''), coalesce(privilege, ''));
CREATE INDEX IF NOT EXISTS cert_item_request_idx ON cert_item (request_id) WHERE request_id IS NOT NULL;
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS reviewer   text;
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS source     text;     -- tier the items were materialised from
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS as_of      text;     -- snapshot time of those rows
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS closed_by  text;
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS closed_at  timestamptz;
ALTER TABLE cert_campaign ADD COLUMN IF NOT EXISTS activated_at timestamptz;
ALTER TABLE cert_item ADD COLUMN IF NOT EXISTS principal_type text;
ALTER TABLE cert_item ADD COLUMN IF NOT EXISTS is_sensitive   boolean;
ALTER TABLE cert_item ADD COLUMN IF NOT EXISTS is_sandbox     boolean;
ALTER TABLE cert_item ADD COLUMN IF NOT EXISTS grant_key      text;

-- ------------------------------------------------------------------------------------------------ executor read access
-- The break-glass executor job (deployer) re-verifies the request, its approvals and the consumed token before it acts.
DO $do$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pcc_collector_reader') THEN
        BEGIN
            GRANT SELECT ON approval, action_token, approval_policy TO pcc_collector_reader;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'pcc_collector_reader grants (approval, action_token, approval_policy) skipped: %', SQLERRM;
        END;
    END IF;
END
$do$;

-- ------------------------------------------------------------------------------------------------ alert rules
-- Two rules the workflow raises (only while the seeded default is unchanged — an admin's edit always wins):
--   ALR-SEC-009 (critical) grant-management privilege (MANAGE / ALL_PRIVILEGES / OWNER) on PII data — before ALR-SEC-003
--   ALR-SEC-010 (high)     an entitlement (allow-cluster-create …) added to an identity (fast-lane SCIM diff)
UPDATE policy
SET value = jsonb_set(value, '{rules}',
        (SELECT jsonb_agg(r ORDER BY ord) FROM (
            SELECT e AS r, (i * 10) AS ord FROM jsonb_array_elements(value -> 'rules') WITH ORDINALITY AS t (e, i)
            UNION ALL
            SELECT '{"rule_id": "ALR-SEC-009", "title": "Grant-management privilege on PII data (MANAGE / ALL_PRIVILEGES / OWNER)",
                     "severity": "critical",
                     "when": {"change_kind": ["GRANT"], "privileges_any": ["MANAGE", "ALL_PRIVILEGES", "OWNER"],
                              "data_sensitivity": ["pii"]}}'::jsonb, 25
            UNION ALL
            SELECT '{"rule_id": "ALR-SEC-010", "title": "Entitlement added to an identity (allow-cluster-create …)",
                     "severity": "high", "when": {"change_kind": ["ENTITLEMENT_ADD"]}}'::jsonb, 100000
        ) AS x)),
    version = version + 1, updated_by = 'system:migration-200', updated_at = now()
WHERE key = 'alert_rules' AND updated_by = 'system' AND version = 1
  AND NOT (value -> 'rules') @> '[{"rule_id": "ALR-SEC-009"}]'::jsonb;
