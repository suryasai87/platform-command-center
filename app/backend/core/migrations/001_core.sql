-- =====================================================================================================================
-- 001_core — the COMPLETE app store schema `pcc` (contracts/app_store.md). Owned by the app service principal.
-- Runs with search_path = <app_schema>, public; placeholders are rendered by core/migrations.py (no parameters,
-- so a literal % needs no escaping). Idempotent: every object is IF NOT EXISTS / ON CONFLICT DO NOTHING.
-- Ids are text (uuid4 hex); timestamps timestamptz; every mutable table carries version + updated_at.
-- Later tracks ADD to this schema in their own number range (100–199 security, 200–299 workflow, 300–399 cost).
-- =====================================================================================================================

-- ------------------------------------------------------------------------------------------------ identity & roles
CREATE TABLE IF NOT EXISTS app_role_grant (
    grant_id      text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    email         text NOT NULL,
    role          text NOT NULL,
    granted_by    text NOT NULL,
    granted_at    timestamptz NOT NULL DEFAULT now(),
    reason        text NOT NULL,
    revoked_by    text,
    revoked_at    timestamptz,
    revoke_reason text,
    version       int NOT NULL DEFAULT 1,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT app_role_grant_role_chk CHECK (role IN ('platform_admin', 'security_admin', 'finops_admin', 'approver', 'auditor')),
    CONSTRAINT app_role_grant_email_chk CHECK (position('@' IN email) > 1),
    CONSTRAINT app_role_grant_reason_chk CHECK (length(btrim(reason)) > 0),
    CONSTRAINT app_role_grant_revoke_chk CHECK ((revoked_at IS NULL) = (revoked_by IS NULL)
                                               AND (revoked_at IS NULL OR length(btrim(coalesce(revoke_reason, ''))) > 0))
);
CREATE UNIQUE INDEX IF NOT EXISTS app_role_grant_active_uq ON app_role_grant (lower(email), role) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS app_role_grant_email_idx ON app_role_grant (lower(email), granted_at DESC);

CREATE TABLE IF NOT EXISTS user_seen (
    email         text PRIMARY KEY,
    display_name  text,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS user_seen_last_idx ON user_seen (last_seen_at DESC);

-- ------------------------------------------------------------------------------------------------ configuration
CREATE TABLE IF NOT EXISTS monitored_workspace (
    workspace_id   text PRIMARY KEY,
    workspace_name text,
    added_by       text NOT NULL,
    added_at       timestamptz NOT NULL DEFAULT now(),
    enabled        boolean NOT NULL DEFAULT true,
    note           text,
    version        int NOT NULL DEFAULT 1,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT monitored_workspace_id_chk CHECK (workspace_id ~ '^[0-9]+$')
);

CREATE TABLE IF NOT EXISTS policy (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    version    int NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS approval_policy (
    risk               text PRIMARY KEY,
    approvals_required int NOT NULL,
    allow_break_glass  boolean NOT NULL DEFAULT false,
    allow_self         boolean NOT NULL DEFAULT false,
    updated_by         text NOT NULL DEFAULT 'system',
    version            int NOT NULL DEFAULT 1,
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT approval_policy_risk_chk CHECK (risk IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT approval_policy_required_chk CHECK (approvals_required BETWEEN 0 AND 5)
);

CREATE TABLE IF NOT EXISTS sod_rule (
    rule_id      text PRIMARY KEY,
    name         text NOT NULL,
    capability_a text NOT NULL,
    capability_b text NOT NULL,
    severity     text NOT NULL,
    enabled      boolean NOT NULL DEFAULT true,
    description  text,
    updated_by   text NOT NULL DEFAULT 'system',
    version      int NOT NULL DEFAULT 1,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT sod_rule_severity_chk CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT sod_rule_pair_chk CHECK (capability_a <> capability_b)
);

CREATE TABLE IF NOT EXISTS watch_item (
    watch_id    text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    kind        text NOT NULL,
    target_type text NOT NULL,
    target      text NOT NULL,
    label       text,
    added_by    text NOT NULL,
    added_at    timestamptz NOT NULL DEFAULT now(),
    enabled     boolean NOT NULL DEFAULT true,
    version     int NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT watch_item_kind_chk CHECK (kind IN ('uc_permissions', 'ws_acl', 'group_members', 'sp_entitlements', 'admins_group'))
);
CREATE UNIQUE INDEX IF NOT EXISTS watch_item_target_uq ON watch_item (kind, target_type, target);

CREATE TABLE IF NOT EXISTS budget (
    budget_id   text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    name        text NOT NULL,
    scope_type  text NOT NULL,
    scope_value text,
    period      text NOT NULL DEFAULT 'month',
    amount_usd  numeric(14, 2) NOT NULL,
    thresholds  jsonb NOT NULL DEFAULT '[50, 80, 100]'::jsonb,
    owner_email text,
    created_by  text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    active      boolean NOT NULL DEFAULT true,
    version     int NOT NULL DEFAULT 1,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT budget_scope_chk CHECK (scope_type IN ('account', 'workspace', 'business_unit', 'team', 'product', 'tag')),
    CONSTRAINT budget_scope_value_chk CHECK (scope_type = 'account' OR scope_value IS NOT NULL),
    CONSTRAINT budget_period_chk CHECK (period = 'month'),
    CONSTRAINT budget_amount_chk CHECK (amount_usd >= 0),
    CONSTRAINT budget_thresholds_chk CHECK (jsonb_typeof(thresholds) = 'array')
);
CREATE INDEX IF NOT EXISTS budget_scope_idx ON budget (scope_type, scope_value) WHERE active;

CREATE TABLE IF NOT EXISTS cost_mapping (
    mapping_id text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    kind       text NOT NULL,
    key        text NOT NULL,
    value      text NOT NULL,
    updated_by text NOT NULL,
    version    int NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cost_mapping_kind_chk CHECK (kind IN ('workspace_bu', 'workspace_env', 'tag_alias'))
);
CREATE UNIQUE INDEX IF NOT EXISTS cost_mapping_kind_key_uq ON cost_mapping (kind, key);

CREATE TABLE IF NOT EXISTS rate_card (
    role            text PRIMARY KEY,
    hourly_rate_usd numeric(10, 2) NOT NULL,
    currency        text NOT NULL DEFAULT 'USD',
    source_note     text,
    updated_by      text NOT NULL,
    version         int NOT NULL DEFAULT 1,
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT rate_card_rate_chk CHECK (hourly_rate_usd >= 0)
);

CREATE TABLE IF NOT EXISTS notification_channel (
    channel_id text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    kind       text NOT NULL,
    target     text,
    enabled    boolean NOT NULL DEFAULT false,
    secret_ref text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    version    int NOT NULL DEFAULT 1,
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT notification_channel_kind_chk CHECK (kind IN ('in_app', 'email', 'slack_webhook'))
);

-- ------------------------------------------------------------------------------------------------ alerts
CREATE TABLE IF NOT EXISTS alert (
    alert_id          text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    dedupe_key        text NOT NULL,
    category          text NOT NULL,
    rule_id           text,
    severity          text NOT NULL,
    title             text NOT NULL,
    identity          text,
    identity_type     text,
    resource_type     text,
    resource          text,
    privilege         text,
    granting_actor    text,
    event_time        timestamptz,
    detected_at       timestamptz NOT NULL DEFAULT now(),
    source            text NOT NULL,
    permission_source text,
    risk_class        text,
    impact            text,
    evidence          jsonb NOT NULL DEFAULT '{}'::jsonb,
    status            text NOT NULL DEFAULT 'open',
    assignee          text,
    request_id        text,
    is_sandbox        boolean NOT NULL DEFAULT false,
    version           int NOT NULL DEFAULT 1,
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT alert_dedupe_key_key UNIQUE (dedupe_key),
    CONSTRAINT alert_category_chk CHECK (category IN ('security', 'cost')),
    CONSTRAINT alert_severity_chk CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT alert_source_chk CHECK (source IN ('fast_lane', 'audit', 'snapshot_diff', 'cost_rule', 'budget', 'provisioning')),
    CONSTRAINT alert_status_chk CHECK (status IN ('open', 'acknowledged', 'in_review', 'remediating', 'remediated',
                                                  'dismissed', 'false_positive'))
);
CREATE INDEX IF NOT EXISTS alert_open_status_idx ON alert (status)
    WHERE status IN ('open', 'acknowledged', 'in_review', 'remediating');
CREATE INDEX IF NOT EXISTS alert_detected_idx ON alert (detected_at DESC);
CREATE INDEX IF NOT EXISTS alert_category_severity_idx ON alert (category, severity, detected_at DESC);

CREATE TABLE IF NOT EXISTS alert_event (
    event_id bigserial PRIMARY KEY,
    alert_id text NOT NULL REFERENCES alert (alert_id) ON DELETE CASCADE,
    at       timestamptz NOT NULL DEFAULT now(),
    actor    text NOT NULL,
    kind     text NOT NULL,
    detail   jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT alert_event_kind_chk CHECK (kind IN ('created', 'enriched', 'status', 'comment', 'linked_request', 'notified'))
);
CREATE INDEX IF NOT EXISTS alert_event_alert_idx ON alert_event (alert_id, at);

CREATE TABLE IF NOT EXISTS fast_lane_state (
    watch_id    text PRIMARY KEY REFERENCES watch_item (watch_id) ON DELETE CASCADE,
    fingerprint text,
    state       jsonb,
    polled_at   timestamptz,
    error       text
);

CREATE TABLE IF NOT EXISTS poller_status (
    name        text PRIMARY KEY,
    last_run_at timestamptz,
    last_ok_at  timestamptz,
    last_error  text,
    runs        bigint NOT NULL DEFAULT 0,
    leader      text
);

CREATE TABLE IF NOT EXISTS notification (
    notification_id text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    alert_id        text REFERENCES alert (alert_id) ON DELETE CASCADE,
    channel_id      text REFERENCES notification_channel (channel_id),
    at              timestamptz NOT NULL DEFAULT now(),
    status          text NOT NULL,
    error           text,
    CONSTRAINT notification_status_chk CHECK (status IN ('queued', 'sent', 'failed', 'skipped'))
);
CREATE INDEX IF NOT EXISTS notification_alert_idx ON notification (alert_id, at);

-- ------------------------------------------------------------------------------------------------ remediation workflow
CREATE TABLE IF NOT EXISTS remediation_request (
    request_id     text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    origin_type    text NOT NULL,
    origin_id      text,
    action_type    text NOT NULL,
    params         jsonb NOT NULL DEFAULT '{}'::jsonb,
    target_key     text NOT NULL,
    risk           text NOT NULL,
    mode           text NOT NULL DEFAULT 'dry_run',
    scope_reason   text,
    plan           jsonb,
    plan_hash      text,
    status         text NOT NULL DEFAULT 'draft',
    requested_by   text NOT NULL,
    requested_at   timestamptz NOT NULL DEFAULT now(),
    reason         text,
    version        int NOT NULL DEFAULT 1,
    executed_at    timestamptz,
    result         jsonb,
    rollback_of    text REFERENCES remediation_request (request_id),
    rolled_back_by text,
    stale          boolean NOT NULL DEFAULT false,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT remediation_request_origin_chk CHECK (origin_type IN ('alert', 'finding', 'recommendation', 'certification', 'manual', 'rollback')),
    CONSTRAINT remediation_request_risk_chk CHECK (risk IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT remediation_request_mode_chk CHECK (mode IN ('live', 'dry_run')),
    CONSTRAINT remediation_request_status_chk CHECK (status IN ('draft', 'pending_approval', 'approved', 'rejected', 'cancelled',
                                                               'expired', 'executing', 'executed', 'failed', 'rolled_back',
                                                               'in_review', 'closed')),
    CONSTRAINT remediation_request_plan_hash_chk CHECK (plan_hash IS NULL OR plan_hash ~ '^[0-9a-f]{64}$')
);
CREATE UNIQUE INDEX IF NOT EXISTS remediation_request_active_uq ON remediation_request (target_key, action_type)
    WHERE status IN ('draft', 'pending_approval', 'approved', 'executing');
CREATE INDEX IF NOT EXISTS remediation_request_status_idx ON remediation_request (status, requested_at DESC);
CREATE INDEX IF NOT EXISTS remediation_request_origin_idx ON remediation_request (origin_type, origin_id);

CREATE TABLE IF NOT EXISTS approval (
    approval_id text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    request_id  text NOT NULL REFERENCES remediation_request (request_id),
    approver    text NOT NULL,
    decision    text NOT NULL,
    reason      text,
    break_glass boolean NOT NULL DEFAULT false,
    at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT approval_decision_chk CHECK (decision IN ('approve', 'reject')),
    CONSTRAINT approval_break_glass_reason_chk CHECK (NOT break_glass OR length(btrim(coalesce(reason, ''))) >= 20)
);
CREATE UNIQUE INDEX IF NOT EXISTS approval_request_approver_uq ON approval (request_id, lower(approver));

-- approver ≠ requester unless break-glass (where the risk's policy allows it) or the policy allows self-approval
CREATE OR REPLACE FUNCTION pcc_approval_sod_check() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE
    req_by  text;
    req_risk text;
    pol     record;
BEGIN
    SELECT r.requested_by, r.risk INTO req_by, req_risk FROM {app_schema}.remediation_request r WHERE r.request_id = NEW.request_id;
    SELECT p.allow_self, p.allow_break_glass INTO pol FROM {app_schema}.approval_policy p WHERE p.risk = req_risk;
    IF NEW.break_glass AND NOT coalesce(pol.allow_break_glass, false) THEN
        RAISE EXCEPTION 'break-glass approval is not allowed for % risk requests', req_risk USING ERRCODE = '23514';
    END IF;
    IF lower(NEW.approver) = lower(req_by) AND NOT NEW.break_glass AND NOT coalesce(pol.allow_self, false) THEN
        RAISE EXCEPTION 'the requester cannot approve their own % risk request', req_risk USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END
$fn$;
DROP TRIGGER IF EXISTS approval_sod_check ON approval;
CREATE TRIGGER approval_sod_check BEFORE INSERT OR UPDATE ON approval
    FOR EACH ROW EXECUTE FUNCTION pcc_approval_sod_check();

CREATE TABLE IF NOT EXISTS action_token (
    jti        text PRIMARY KEY,
    request_id text NOT NULL REFERENCES remediation_request (request_id),
    actor      text NOT NULL,
    plan_hash  text NOT NULL,
    issued_at  timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz,
    result     jsonb,
    CONSTRAINT action_token_expiry_chk CHECK (expires_at > issued_at)
);
CREATE UNIQUE INDEX IF NOT EXISTS action_token_one_use_uq ON action_token (request_id) WHERE used_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS action_token_request_idx ON action_token (request_id, issued_at DESC);

CREATE TABLE IF NOT EXISTS execution_log (
    log_id      text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    request_id  text NOT NULL REFERENCES remediation_request (request_id),
    executor    text NOT NULL,
    step        text,
    method      text,
    path        text,
    body        jsonb,
    status_code int,
    response    jsonb,
    latency_ms  numeric(12, 1),
    at          timestamptz NOT NULL DEFAULT now(),
    job_run_id  text,
    CONSTRAINT execution_log_executor_chk CHECK (executor IN ('app_sp', 'privileged_job', 'dry_run'))
);
CREATE INDEX IF NOT EXISTS execution_log_request_idx ON execution_log (request_id, at);

CREATE TABLE IF NOT EXISTS review_item (
    review_id    text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    subject_type text NOT NULL,
    subject_id   text NOT NULL,
    queue        text NOT NULL,
    note         text,
    opened_by    text NOT NULL,
    opened_at    timestamptz NOT NULL DEFAULT now(),
    status       text NOT NULL DEFAULT 'open',
    closed_by    text,
    closed_at    timestamptz,
    outcome      text,
    version      int NOT NULL DEFAULT 1,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT review_item_queue_chk CHECK (queue IN ('security', 'finops')),
    CONSTRAINT review_item_status_chk CHECK (status IN ('open', 'closed')),
    CONSTRAINT review_item_closed_chk CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS review_item_open_idx ON review_item (queue, opened_at DESC) WHERE status = 'open';

-- ------------------------------------------------------------------------------------------------ access certification
CREATE TABLE IF NOT EXISTS cert_campaign (
    campaign_id   text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    name          text NOT NULL,
    scope         jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_by    text NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    due_at        timestamptz,
    status        text NOT NULL DEFAULT 'draft',
    item_count    int NOT NULL DEFAULT 0,
    decided_count int NOT NULL DEFAULT 0,
    version       int NOT NULL DEFAULT 1,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cert_campaign_status_chk CHECK (status IN ('draft', 'active', 'closed')),
    CONSTRAINT cert_campaign_counts_chk CHECK (decided_count BETWEEN 0 AND item_count)
);

CREATE TABLE IF NOT EXISTS cert_item (
    item_id        text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    campaign_id    text NOT NULL REFERENCES cert_campaign (campaign_id) ON DELETE CASCADE,
    principal_key  text NOT NULL,
    principal_name text,
    securable_type text,
    securable      text,
    privilege      text,
    path           jsonb,
    reviewer       text,
    decision       text NOT NULL DEFAULT 'pending',
    decided_by     text,
    decided_at     timestamptz,
    comment        text,
    request_id     text REFERENCES remediation_request (request_id),
    version        int NOT NULL DEFAULT 1,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT cert_item_decision_chk CHECK (decision IN ('pending', 'keep', 'revoke', 'modify')),
    CONSTRAINT cert_item_decided_chk CHECK ((decision = 'pending') = (decided_at IS NULL))
);
CREATE INDEX IF NOT EXISTS cert_item_campaign_idx ON cert_item (campaign_id, decision);
CREATE INDEX IF NOT EXISTS cert_item_reviewer_idx ON cert_item (lower(reviewer)) WHERE decision = 'pending';

-- ------------------------------------------------------------------------------------------------ audit trail (tamper-evident)
CREATE TABLE IF NOT EXISTS audit_log (
    seq          bigserial PRIMARY KEY,
    at           timestamptz NOT NULL,
    actor        text NOT NULL,
    actor_roles  text[] NOT NULL DEFAULT '{}',
    action       text NOT NULL,
    subject_type text NOT NULL,
    subject_id   text NOT NULL,
    detail       jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip           text,
    user_agent   text,
    prev_hash    text NOT NULL,
    hash         text NOT NULL,
    CONSTRAINT audit_log_hash_uq UNIQUE (hash),
    CONSTRAINT audit_log_hash_chk CHECK (hash ~ '^[0-9a-f]{64}$' AND prev_hash ~ '^[0-9a-f]{64}$')
);
CREATE INDEX IF NOT EXISTS audit_log_at_idx ON audit_log (at DESC);
CREATE INDEX IF NOT EXISTS audit_log_subject_idx ON audit_log (subject_type, subject_id, seq DESC);
CREATE INDEX IF NOT EXISTS audit_log_actor_idx ON audit_log (actor, seq DESC);

CREATE OR REPLACE FUNCTION pcc_audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % refused', TG_OP USING ERRCODE = '42501';
END
$fn$;
DROP TRIGGER IF EXISTS audit_log_append_only ON audit_log;
CREATE TRIGGER audit_log_append_only BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION pcc_audit_append_only();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION pcc_audit_append_only();
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC;

-- ------------------------------------------------------------------------------------------------ misc
CREATE TABLE IF NOT EXISTS finding_state (
    finding_id text PRIMARY KEY,
    status     text NOT NULL DEFAULT 'open',
    note       text,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    request_id text,
    expires_at timestamptz,
    version    int NOT NULL DEFAULT 1,
    CONSTRAINT finding_state_status_chk CHECK (status IN ('open', 'accepted_risk', 'in_review', 'remediating', 'remediated', 'false_positive'))
);

CREATE TABLE IF NOT EXISTS rec_state (
    rec_id     text PRIMARY KEY,
    status     text NOT NULL DEFAULT 'open',
    note       text,
    updated_by text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    request_id text,
    version    int NOT NULL DEFAULT 1,
    CONSTRAINT rec_state_status_chk CHECK (status IN ('open', 'accepted_risk', 'in_review', 'remediating', 'remediated',
                                                    'false_positive', 'dismissed'))
);

CREATE TABLE IF NOT EXISTS export_log (
    export_id text PRIMARY KEY DEFAULT replace(gen_random_uuid()::text, '-', ''),
    at        timestamptz NOT NULL DEFAULT now(),
    actor     text NOT NULL,
    kind      text NOT NULL,
    filters   jsonb NOT NULL DEFAULT '{}'::jsonb,
    row_count int,
    CONSTRAINT export_log_rows_chk CHECK (row_count IS NULL OR row_count >= 0)
);
CREATE INDEX IF NOT EXISTS export_log_at_idx ON export_log (at DESC);

-- ------------------------------------------------------------------------------------------------ collector / executor read access
-- The collector (read_config) and the executor job run as the deployer and READ pcc.monitored_workspace /
-- pcc.remediation_request through this NOLOGIN role; grant_app adds the deployer to it. If the app SP may not
-- create roles, the grant is skipped (logged as a NOTICE) and grant_app reports it — never fails the migration.
DO $do$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pcc_collector_reader') THEN
        BEGIN
            CREATE ROLE pcc_collector_reader NOLOGIN;
        EXCEPTION WHEN insufficient_privilege OR duplicate_object THEN
            RAISE NOTICE 'pcc_collector_reader not created: %', SQLERRM;
        END;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pcc_collector_reader') THEN
        BEGIN
            GRANT USAGE ON SCHEMA {app_schema} TO pcc_collector_reader;
            GRANT SELECT ON monitored_workspace, remediation_request TO pcc_collector_reader;
        EXCEPTION WHEN insufficient_privilege THEN
            RAISE NOTICE 'pcc_collector_reader grants skipped: %', SQLERRM;
        END;
    END IF;
END
$do$;

-- ------------------------------------------------------------------------------------------------ seeds (defaults; admin-editable, audited)
INSERT INTO approval_policy (risk, approvals_required, allow_break_glass, allow_self) VALUES
    ('critical', 1, false, false),
    ('high',     1, false, false),
    ('medium',   1, true,  false),
    ('low',      1, false, true)
ON CONFLICT (risk) DO NOTHING;

INSERT INTO sod_rule (rule_id, name, capability_a, capability_b, severity, description) VALUES
    ('SOD-001', 'Workspace admin and metastore admin', 'WORKSPACE_ADMIN', 'METASTORE_ADMIN', 'high',
     'One identity controls both the workspace and the Unity Catalog metastore — no independent check on either.'),
    ('SOD-002', 'Grant manager and audit reader', 'GRANT_MANAGER', 'AUDIT_READER', 'high',
     'Can grant access and also read (and so curate) the evidence trail of those grants.'),
    ('SOD-003', 'Job manager and secret manager', 'JOB_MANAGER', 'SECRET_MANAGER', 'medium',
     'Can change what a job runs and the secrets it runs with.'),
    ('SOD-004', 'External data admin and grant manager', 'EXTERNAL_DATA_ADMIN', 'GRANT_MANAGER', 'high',
     'Can create external locations / storage credentials and grant access to them.'),
    ('SOD-005', 'Production data writer and workspace admin', 'PROD_DATA_WRITER', 'WORKSPACE_ADMIN', 'medium',
     'Can modify production data and administer the workspace that runs it.'),
    ('SOD-006', 'Billing reader and compute creator', 'BILLING_READER', 'COMPUTE_CREATOR', 'low',
     'Informational: can create compute and read the bill it produces.')
ON CONFLICT (rule_id) DO NOTHING;

INSERT INTO policy (key, value, updated_by) VALUES
    ('sensitive_privileges', '{"privileges": ["OWNER", "MANAGE", "ALL_PRIVILEGES", "CREATE_CATALOG",
      "CREATE_EXTERNAL_LOCATION", "CREATE_STORAGE_CREDENTIAL", "CREATE_CONNECTION", "EXTERNAL_USE_SCHEMA",
      "EXTERNAL_USE_LOCATION", "WRITE_FILES", "CREATE_SHARE", "CREATE_RECIPIENT", "CREATE_PROVIDER", "SET_SHARE_PERMISSION"],
      "scoped": [{"privilege": "MODIFY", "securable_types": ["METASTORE", "CATALOG"]}],
      "workspace_permission_levels": ["CAN_MANAGE", "IS_OWNER", "MANAGE"]}'::jsonb, 'system'),
    ('broad_grantees', '{"names": ["account users", "users"], "group_member_threshold": 500}'::jsonb, 'system'),
    ('dormant_days', '30'::jsonb, 'system'),
    ('max_workspace_admins', '10'::jsonb, 'system'),
    ('alert_rules', '{"first_match_wins": true, "rules": [
      {"rule_id": "ALR-SEC-001", "title": "Admin role granted (workspace / metastore / account)", "severity": "critical",
       "when": {"change_kind": ["ADMIN_ADD"]}},
      {"rule_id": "ALR-SEC-002", "title": "Sensitive privilege granted to a broad grantee", "severity": "critical",
       "when": {"change_kind": ["GRANT"], "is_sensitive": true, "broad_grantee": true}},
      {"rule_id": "ALR-SEC-003", "title": "Sensitive privilege granted (OWNER / MANAGE / ALL_PRIVILEGES …)", "severity": "high",
       "when": {"change_kind": ["GRANT"], "is_sensitive": true}},
      {"rule_id": "ALR-SEC-004", "title": "Ownership changed", "severity": "high",
       "when": {"change_kind": ["OWNER_CHANGE"]}},
      {"rule_id": "ALR-SEC-005", "title": "Sensitive workspace ACL change (CAN_MANAGE / IS_OWNER)", "severity": "high",
       "when": {"change_kind": ["ACL_CHANGE"], "is_sensitive": true}},
      {"rule_id": "ALR-SEC-006", "title": "Principal added to a group", "severity": "medium",
       "when": {"change_kind": ["GROUP_ADD"]}},
      {"rule_id": "ALR-SEC-007", "title": "Admin removed or identity deactivated", "severity": "medium",
       "when": {"change_kind": ["ADMIN_REMOVE", "IDENTITY_DEACTIVATE"]}},
      {"rule_id": "ALR-SEC-008", "title": "Personal access token created", "severity": "low",
       "when": {"change_kind": ["TOKEN_CREATE"]}}]}'::jsonb, 'system'),
    ('cost_alert_thresholds', '{"anomaly_min_severity": "high", "budget_thresholds_pct": [50, 80, 100],
      "provisioning_unusual": true, "provisioning_gpu_severity": "high", "daily_spend_usd": null}'::jsonb, 'system'),
    ('fast_lane_interval_s', '120'::jsonb, 'system')
ON CONFLICT (key) DO NOTHING;

INSERT INTO rate_card (role, hourly_rate_usd, currency, source_note, updated_by) VALUES
    ('platform_admin',   120, 'USD', 'default estimate — edit in Admin', 'system'),
    ('security_analyst',  95, 'USD', 'default estimate — edit in Admin', 'system'),
    ('finops_analyst',    90, 'USD', 'default estimate — edit in Admin', 'system'),
    ('operator',          75, 'USD', 'default estimate — edit in Admin', 'system')
ON CONFLICT (role) DO NOTHING;

INSERT INTO notification_channel (channel_id, kind, target, enabled, created_by) VALUES
    ('in_app', 'in_app', 'app', true, 'system')
ON CONFLICT (channel_id) DO NOTHING;

-- the collector's own workspace (skipped when the id is unknown at render time; migrations.py then seeds it via the SDK)
INSERT INTO monitored_workspace (workspace_id, workspace_name, added_by, enabled, note)
SELECT {workspace_id_literal}, nullif({workspace_name_literal}, ''), 'system', true, 'the collector''s own workspace (seeded)'
WHERE {workspace_id_literal} ~ '^[0-9]+$'
ON CONFLICT (workspace_id) DO NOTHING;

-- fast-lane watch list: admins group, every SP's entitlements, the monitored catalog, the sandbox schema + tables.
-- The ledger's sandbox SPs / warehouse / job are added by the alerts poller from pcc_serving.sandbox_resources.
INSERT INTO watch_item (kind, target_type, target, label, added_by) VALUES
    ('admins_group', 'group', 'admins', 'Workspace admins group', 'system'),
    ('sp_entitlements', 'service_principal', '*', 'Entitlements of every service principal', 'system')
ON CONFLICT (kind, target_type, target) DO NOTHING;
INSERT INTO watch_item (kind, target_type, target, label, added_by)
SELECT 'uc_permissions', t.target_type, t.target, t.label, 'system'
FROM (VALUES
    ('catalog', {catalog_literal}, 'Monitored catalog'),
    ('schema', {catalog_literal} || '.' || {sandbox_schema_literal}, 'Remediation sandbox schema'),
    ('table', {catalog_literal} || '.' || {sandbox_schema_literal} || '.patients_pii_demo', 'Sandbox table (synthetic PII)'),
    ('table', {catalog_literal} || '.' || {sandbox_schema_literal} || '.finance_ledger_demo', 'Sandbox table'),
    ('table', {catalog_literal} || '.' || {sandbox_schema_literal} || '.ops_metrics_demo', 'Sandbox table')
) AS t (target_type, target, label)
WHERE {catalog_literal} <> ''
ON CONFLICT (kind, target_type, target) DO NOTHING;
