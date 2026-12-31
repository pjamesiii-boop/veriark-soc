-- A4 — detection / correlation. Raw security EVENTS (auth failures, connections, logins, egress) that are
-- not individually incidents. The SOC's own correlation rules run over a recent window of these and, when a
-- threshold is crossed, RAISE a governed incident — so Veriark produces findings, not just relays upstream
-- alerts. Tenant-scoped (RLS, same fail-open-when-unset policy as incidents). Higher volume than incidents,
-- so they carry their own retention sweep.
CREATE TABLE IF NOT EXISTS events (
  id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  event_type     text NOT NULL,                 -- auth_failure | auth_success | connection | egress | ...
  data           jsonb NOT NULL DEFAULT '{}'::jsonb,  -- source_ip, actor, dest_ip, dest_port, country, bytes, ...
  observed_at    timestamptz NOT NULL DEFAULT now(),
  created_at     timestamptz NOT NULL DEFAULT now()
);
-- The detection working-set index: rules scan recent events of one type for one institution.
CREATE INDEX IF NOT EXISTS events_detect_idx ON events (institution_id, event_type, observed_at DESC);

ALTER TABLE events ENABLE ROW LEVEL SECURITY;
ALTER TABLE events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS events_tenant_scope ON events;
CREATE POLICY events_tenant_scope ON events USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
