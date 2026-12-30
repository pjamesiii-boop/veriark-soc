-- B6 — governed response playbooks (SOAR). A run is a sequence of steps against one incident; each step
-- carries its OWN governance decision, human approval, executed action, and recomputable evidence — so a
-- multi-step response is a chain of individually-gated, individually-evidenced actions. Tenant-scoped
-- (RLS, same fail-open-when-unset policy as incidents); cascades with the incident/institution.

CREATE TABLE IF NOT EXISTS playbook_runs (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id   uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  incident_id      uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  playbook_key     text NOT NULL,
  playbook_name    text NOT NULL,
  playbook_version integer NOT NULL,
  status           text NOT NULL DEFAULT 'running',   -- running | completed | aborted
  created_by       text,                               -- analyst username who started the run
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS playbook_runs_incident_idx ON playbook_runs (incident_id, created_at DESC);

CREATE TABLE IF NOT EXISTS playbook_steps (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id              uuid NOT NULL REFERENCES playbook_runs(id) ON DELETE CASCADE,
  institution_id      uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  seq                 integer NOT NULL,
  action              text NOT NULL,
  title               text NOT NULL,
  operation           text NOT NULL,                  -- the Raptor operation authorized for this step
  auto_safe           boolean NOT NULL DEFAULT false,  -- read-only/non-consequential ⇒ auto-executes
  status              text NOT NULL DEFAULT 'pending', -- pending|held|approving|done|denied|failed|skipped
  exec_id             uuid,                            -- Raptor execution id (assigned when the step activates)
  decision            jsonb,
  approval            jsonb,
  action_result       jsonb,
  evidence            jsonb,
  approver_analyst_id uuid REFERENCES analysts(id) ON DELETE SET NULL,
  detail              text,                            -- skip reason / failure note
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, seq)
);
CREATE INDEX IF NOT EXISTS playbook_steps_run_idx ON playbook_steps (run_id, seq);

ALTER TABLE playbook_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE playbook_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS playbook_runs_tenant_scope ON playbook_runs;
CREATE POLICY playbook_runs_tenant_scope ON playbook_runs USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);

ALTER TABLE playbook_steps ENABLE ROW LEVEL SECURITY;
ALTER TABLE playbook_steps FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS playbook_steps_tenant_scope ON playbook_steps;
CREATE POLICY playbook_steps_tenant_scope ON playbook_steps USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
