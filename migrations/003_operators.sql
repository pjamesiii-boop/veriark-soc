-- Veriark SOC — Phase 3: operators. Veriark SOC analysts (cross-institution), their sessions, the
-- role that gates authority, and the QA sign-off attestation. Operator auth closes the Phase-1/2
-- gap where any caller could drive the console. (Per-institution DB RLS is intentionally a Phase-5
-- client-portal concern — the operator is legitimately cross-institution, so per-tenant RLS would
-- fight the operator model; see the memory note.)

CREATE TABLE IF NOT EXISTS analysts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  username      text NOT NULL UNIQUE,
  display_name  text NOT NULL,
  password_hash text NOT NULL,          -- scrypt(password, salt)
  password_salt text NOT NULL,
  role          text NOT NULL CHECK (role IN ('junior','senior','lead')),
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS analyst_sessions (
  token_hash  text PRIMARY KEY,         -- sha256 of the opaque session token (plaintext never stored)
  analyst_id  uuid NOT NULL REFERENCES analysts(id) ON DELETE CASCADE,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS analyst_sessions_expiry_idx ON analyst_sessions (expires_at);

-- who approved (for separation-of-duties on QA) + the QA sign-off attestation. QA is append-only
-- commentary referencing the evidence hash — it NEVER mutates the immutable evidence package.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS approver_analyst_id uuid REFERENCES analysts(id);
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS qa jsonb;  -- { reviewer, reviewerName, reviewerId, at }
