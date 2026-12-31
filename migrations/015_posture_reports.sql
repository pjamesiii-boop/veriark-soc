-- D5 — scheduled exec/posture reporting. A posture report is a per-client, period-level security summary
-- (incidents + outcomes, SLA compliance, detections raised, governed response, alerting) SEALED as a
-- recomputable hash and anchored to Raptor's ledger — the recurring, tamper-evident MSSP deliverable.
-- Tenant-scoped (RLS, same fail-open-when-unset policy as incidents); cascades with the institution.

-- Per-engagement cadence for auto-generation. NULL / 'off' = on-demand only.
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS report_cadence text;

CREATE TABLE IF NOT EXISTS posture_reports (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  period_start   timestamptz NOT NULL,
  period_end     timestamptz NOT NULL,
  cadence        text NOT NULL DEFAULT 'on_demand',  -- on_demand | weekly | monthly
  content        jsonb NOT NULL,                       -- the exact structure the hash is computed over
  hash           text NOT NULL,
  anchored       boolean NOT NULL DEFAULT false,
  anchor_note    text,
  generated_by   text,                                 -- analyst username, or 'scheduler'
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS posture_reports_inst_idx ON posture_reports (institution_id, period_end DESC);

ALTER TABLE posture_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE posture_reports FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS posture_reports_tenant_scope ON posture_reports;
CREATE POLICY posture_reports_tenant_scope ON posture_reports USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
