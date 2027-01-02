-- Analyst invitations — a lead invites a new analyst (e.g. a college-grad hire) from the console instead
-- of the CLI. The system issues a SINGLE-USE, EXPIRING invite whose opaque token is stored ONLY as a
-- SHA-256 hash (the plaintext lives in the invite link, shown to the lead once). The invitee opens the
-- link, sees their assigned username/role, and sets their OWN password — the account is created at accept
-- time, at the invited role + scope, and the whole lifecycle is audited (logAccess).
--
-- NOT tenant-scoped (analysts are operator-global) → no institution_id, no RLS. MUTABLE by design (status
-- pending → accepted | revoked), so — unlike the append-only evidence tables — it keeps the default grant
-- (no REVOKE). scope_slugs are the client scopes to apply to the new analyst on accept ([] = all clients).

CREATE TABLE IF NOT EXISTS analyst_invites (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash          text NOT NULL UNIQUE,                 -- sha256 of the opaque token; plaintext never stored
  username            text NOT NULL,                        -- the analyst username to create on accept
  display_name        text NOT NULL,
  role                text NOT NULL CHECK (role IN ('viewer','junior','senior','lead')),
  scope_slugs         text[] NOT NULL DEFAULT '{}',          -- client scopes applied on accept ([] = all)
  invited_by          text NOT NULL,                        -- the lead's username (audit)
  status              text NOT NULL DEFAULT 'pending',       -- pending | accepted | revoked
  expires_at          timestamptz NOT NULL,
  created_at          timestamptz NOT NULL DEFAULT now(),
  accepted_at         timestamptz,
  accepted_analyst_id uuid REFERENCES analysts(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS analyst_invites_status_idx ON analyst_invites (status, created_at DESC);
