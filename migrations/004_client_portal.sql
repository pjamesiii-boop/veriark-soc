-- Veriark SOC — Phase 5: client trust portal. Client-institution users (each scoped to ONE
-- institution), their sessions, and DB-level RLS as DEFENSE-IN-DEPTH.
--
-- RLS binds ONLY under a NON-BYPASSING connection role; a superuser/owner connection silently
-- bypasses it (the hard lesson from Raptor's RLS work). So the PRIMARY isolation remains the
-- app-level per-session scope (client routes derive institution_id from the session and only ever
-- query that). The GUC `app.institution`, when SET (client requests via withInstitution), restricts
-- incidents to that institution; when UNSET (operator/maintenance requests), it is unrestricted.

CREATE TABLE IF NOT EXISTS client_users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  username       text NOT NULL UNIQUE,          -- email-style, globally unique
  display_name   text NOT NULL,
  password_hash  text NOT NULL,
  password_salt  text NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS client_sessions (
  token_hash     text PRIMARY KEY,
  client_user_id uuid NOT NULL REFERENCES client_users(id) ON DELETE CASCADE,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS client_sessions_expiry_idx ON client_sessions (expires_at);

-- Row-level security scope on incidents (defense-in-depth; see note above on the connection role).
ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS incidents_tenant_scope ON incidents;
CREATE POLICY incidents_tenant_scope ON incidents USING (
  -- NULLIF so an unset/empty GUC yields NULL (unrestricted) and the ::uuid cast never sees ''
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
