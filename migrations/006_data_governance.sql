-- Veriark SOC — Phase 6: per-engagement data governance + least-privilege access logging.
-- The DPA terms live on the institution (set at onboarding); the access_log records every incident/
-- report access for review; retention is enforced by a purge of incidents past the contracted window
-- (a contracted data-lifecycle deletion — itself logged — NOT tampering; the tamper-evident hash chain
-- in Raptor's ledger is a separate system and retention).

ALTER TABLE institutions ADD COLUMN IF NOT EXISTS data_residency   text    NOT NULL DEFAULT 'Ghana';
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS access_scope     text    NOT NULL DEFAULT 'security telemetry and incident metadata only';
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS retention_days   integer NOT NULL DEFAULT 365;
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS dpa_version      text;
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS dpa_accepted_at  timestamptz;

CREATE TABLE IF NOT EXISTS access_log (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  actor_kind     text NOT NULL CHECK (actor_kind IN ('analyst','client','system')),
  actor          text NOT NULL,              -- username / label, for review
  incident_id    uuid,                        -- the incident accessed (null for list/purge)
  action         text NOT NULL,               -- viewed_report | listed | purge | engagement_set
  detail         text,
  at             timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS access_log_inst_idx ON access_log (institution_id, at DESC);
