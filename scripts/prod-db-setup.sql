-- Run ONCE by a DB admin (superuser/owner) against the PRODUCTION Veriark SOC database.
-- Creates the app's NON-BYPASSING role. Connecting the app as this role ACTIVATES the Phase-5 RLS,
-- which is dormant under a superuser/owner connection. The app connects via VERIARK_SOC_DB.
--
-- This role gets DML only (no DDL): migrations run separately as the owner (`npm run migrate`), then the
-- app boots with SOC_SKIP_MIGRATE=1 connected as this role.

DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'veriark_soc_app') THEN
    CREATE ROLE veriark_soc_app NOSUPERUSER NOBYPASSRLS LOGIN;
  END IF;
END $$;

-- Set a real password out-of-band (do not commit it):
--   ALTER ROLE veriark_soc_app PASSWORD '<strong-random>';

GRANT USAGE ON SCHEMA public TO veriark_soc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO veriark_soc_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO veriark_soc_app;
-- Run this script AS the role that OWNS/creates the tables (the migration owner) so these default
-- privileges attach to FUTURE owner-created tables (migration 007+). Otherwise add `FOR ROLE <owner>`.
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO veriark_soc_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO veriark_soc_app;

-- APPEND-ONLY enforcement for case_notes (created by migration 008, run as owner). Run this AFTER 008.
-- The app role gets SELECT + INSERT only — never UPDATE/DELETE — so a note can't be edited or removed by
-- the application, matching the append-only contract (the product is tamper-evidence; "append-only" must
-- be a DB property, not just the absence of a UI button). FK ON DELETE CASCADE still purges notes on
-- incident/institution deletion — cascade runs with the constraint's privilege, not the app role's — so
-- retention + right-to-erasure are unaffected. Verified in prod 2026-12-29.
REVOKE UPDATE, DELETE ON case_notes FROM veriark_soc_app;

-- IMMUTABLE AI analyses — investigations (created by migration 017, run as owner). Run this AFTER 017.
-- An AI investigation is sealed evidence (recomputable hash, ledger-anchored); the app writes it ONCE and
-- must never edit or delete it. ALTER DEFAULT PRIVILEGES already grants SELECT/INSERT/UPDATE/DELETE to the
-- app role on new tables, so we explicitly REVOKE UPDATE/DELETE to make immutability a DB property (same
-- contract as case_notes). FK ON DELETE CASCADE still purges on incident/institution deletion (privacy).
-- (If ALTER DEFAULT PRIVILEGES did not cover it, also run: GRANT SELECT, INSERT ON investigations TO veriark_soc_app;)
REVOKE UPDATE, DELETE ON investigations FROM veriark_soc_app;

-- APPEND-ONLY enforcement for the audit hash-chain (access_log, migration 011). Run AFTER 011.
-- The chain already DETECTS tampering (each entry commits to the prior; an edit/delete breaks verifyAuditChain,
-- and the head is checkpointed to Raptor's external ledger). This REVOKE makes it tamper-PROOF at the app-role
-- level too — the application can only INSERT audit rows, never UPDATE/DELETE them — matching the
-- case_notes/investigations posture. (Gauntlet Area-7 fold: close the "detection-only" gap.) FK was dropped
-- in migration 011 so audit rows survive client offboard; this REVOKE does not affect that.
REVOKE UPDATE, DELETE ON access_log FROM veriark_soc_app;

-- E5 exposures (migration 019) are MUTABLE by design (status workflow + idempotent re-scan upsert), so —
-- unlike case_notes/investigations — they keep the default SELECT/INSERT/UPDATE grant (no REVOKE). The app
-- never hard-deletes an exposure; FK ON DELETE CASCADE purges on institution offboard (privacy). If the
-- ALTER DEFAULT PRIVILEGES above did not cover the new table, run:
--   GRANT SELECT, INSERT, UPDATE ON exposures TO veriark_soc_app;

-- IMMUTABLE training completions (migration 020). Run AFTER 020. A completion is an attestation record
-- and is mirrored to the tamper-evident audit chain; the app writes it ONCE and must never edit/delete it.
-- REVOKE UPDATE/DELETE makes immutability a DB property (same contract as case_notes/investigations/
-- access_log). FK ON DELETE CASCADE still purges on analyst offboard (privacy); the access_log entry
-- remains as the durable evidence. (If ALTER DEFAULT PRIVILEGES did not cover the new table, also run:
--   GRANT SELECT, INSERT ON training_completions TO veriark_soc_app;)
REVOKE UPDATE, DELETE ON training_completions FROM veriark_soc_app;
