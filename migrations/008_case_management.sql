-- Case management: assignment + an append-only analyst notes/activity log.
-- These are OPERATIONAL (operator-console only) — never part of the client report or the anchored
-- evidence package. Assignment is mutable metadata; notes are append-only commentary (immutability
-- invariant: evidence is immutable+anchored, operational notes are append-only and NOT anchored).

-- Who owns the case (nullable; reassignable). Not part of the evidence content → no hash impact.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS assigned_analyst_id uuid REFERENCES analysts(id) ON DELETE SET NULL;

-- Append-only analyst notes. Tenant-scoped (RLS, same fail-open-when-unset policy as incidents),
-- cascades with the incident (and so with the institution) for retention/erasure.
CREATE TABLE IF NOT EXISTS case_notes (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  incident_id       uuid NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  institution_id    uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  author_analyst_id uuid REFERENCES analysts(id) ON DELETE SET NULL,
  author_name       text NOT NULL,
  body              text NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS case_notes_incident_idx ON case_notes (incident_id, created_at);

ALTER TABLE case_notes ENABLE ROW LEVEL SECURITY;
ALTER TABLE case_notes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS case_notes_tenant_scope ON case_notes;
CREATE POLICY case_notes_tenant_scope ON case_notes USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
