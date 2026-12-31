-- C8 (RBAC depth) + C9 (on-call / escalation / routing).
-- C8: add a read-only 'viewer' role below junior, and per-client SCOPING (an analyst restricted to
--     assigned institutions; no scope rows = unscoped = all clients, the existing default).
-- C9: a global on-call pointer (soc_settings) + per-incident escalation state, so a held incident that is
--     breaching routes to a responder instead of waiting.

-- viewer role (read-only). Drop the inline CHECK by its conventional name, re-add with the widened set.
DO $$
DECLARE cc text;
BEGIN
  SELECT conname INTO cc FROM pg_constraint
   WHERE conrelid = 'analysts'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) ILIKE '%role%';
  IF cc IS NOT NULL THEN EXECUTE format('ALTER TABLE analysts DROP CONSTRAINT %I', cc); END IF;
END $$;
ALTER TABLE analysts ADD CONSTRAINT analysts_role_check CHECK (role IN ('viewer','junior','senior','lead'));

-- Per-analyst client scope. Absence of ALL rows for an analyst = unscoped (every client).
CREATE TABLE IF NOT EXISTS analyst_scopes (
  analyst_id     uuid NOT NULL REFERENCES analysts(id) ON DELETE CASCADE,
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  PRIMARY KEY (analyst_id, institution_id)
);

-- Global SOC config (key/value). Used for the current on-call pointer; extensible for future settings.
CREATE TABLE IF NOT EXISTS soc_settings (
  key        text PRIMARY KEY,
  value      jsonb NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Per-incident escalation state (C9). escalated_at set once when a breaching, still-held incident is
-- routed up; the note records why/to whom.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS escalated_at timestamptz;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS escalation_note text;
