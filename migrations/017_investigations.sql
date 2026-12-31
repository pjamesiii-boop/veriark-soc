-- B7 — Governed agentic SOC. An AI investigation is an immutable, governed analysis artifact:
-- authorized by Raptor before it runs, every source it read recorded, its reasoning sealed as a
-- recomputable hash anchored to the ledger, and it NEVER acts (its recommendation pre-fills the human
-- gate). The row is written ONCE at completion — INSERT-only, like the evidence package it mirrors.

CREATE TABLE IF NOT EXISTS investigations (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  incident_id    uuid NOT NULL REFERENCES incidents(id)    ON DELETE CASCADE,
  exec_id        uuid NOT NULL,                       -- Raptor execution id (governance + anchor trail)
  status         text NOT NULL,                       -- 'complete' | 'failed' | 'denied'
  disposition    text,                                -- contain|monitor|dismiss_false_positive|run_playbook|inconclusive
  confidence     numeric,                             -- 0..1 (agent's stated confidence)
  assessment     jsonb NOT NULL,                      -- full structured output (summary/timeline/scope/rationale/recommendedAction)
  tool_calls     jsonb NOT NULL DEFAULT '[]'::jsonb,  -- recorded read-tool log (what the AI looked at)
  evidence_hash  text,                                -- sha256 of the recomputable investigation evidence
  anchored       boolean NOT NULL DEFAULT false,      -- sealed to Raptor's ledger (verify vs Raptor, not this flag)
  anchor_note    text,
  reasoner       text NOT NULL,                       -- which brain: 'stub' | 'anthropic:<model>' (honesty)
  created_by     text,                                -- operator who triggered it
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS investigations_incident_idx ON investigations (incident_id, created_at DESC);
CREATE INDEX IF NOT EXISTS investigations_inst_idx     ON investigations (institution_id, created_at DESC);

-- Tenant RLS (same model as incidents/posture_reports): fail-open when the app.institution GUC is unset
-- (operators see all), scoped when the client portal sets it via withInstitution. FORCE so the table
-- owner is not exempt. The app role runs NOSUPERUSER NOBYPASSRLS.
ALTER TABLE investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE investigations FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS investigations_tenant_scope ON investigations;
CREATE POLICY investigations_tenant_scope ON investigations USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
