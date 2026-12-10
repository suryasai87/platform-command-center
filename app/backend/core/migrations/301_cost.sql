-- backend-cost (range 300–399) — additive and idempotent.

-- one ACTIVE budget per name (case-insensitive); deleted (inactive) budgets keep their names as evidence.
-- Skipped with a NOTICE if duplicate active names already exist (then /api/health reports it missing).
DO $do$
BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS budget_name_active_uq ON budget (lower(name)) WHERE active;
EXCEPTION WHEN unique_violation THEN
    RAISE NOTICE 'budget_name_active_uq not created: duplicate active budget names exist (%)', SQLERRM;
END
$do$;

-- export evidence is listed per kind, newest first
CREATE INDEX IF NOT EXISTS export_log_kind_at_idx ON export_log (kind, at DESC);
