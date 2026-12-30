-- Codify the hardened production state in source (it had been set manually in a prior session but
-- never written to a migration — so a rebuild-from-migrations would have been weaker than prod).
--
-- ENABLE ROW LEVEL SECURITY (004) does NOT apply the policy to the table OWNER. The app connects as a
-- NON-OWNER, non-bypassing role, so ENABLE alone already enforces RLS for it — but FORCE makes the
-- tenant policy unconditional and owner-proof, so enforcement survives a rebuild and any future change
-- that might make the app role an owner. Idempotent (no-op if already forced).
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;
