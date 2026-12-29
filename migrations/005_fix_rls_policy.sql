-- Fix for DBs that already applied 004's original policy: that version cast ''::uuid when the GUC was
-- empty (the OR did not guard the cast → "invalid input syntax for type uuid"). Re-create with NULLIF
-- so an unset/empty GUC yields NULL (unrestricted) and the uuid cast only ever sees a real value.
-- Idempotent (DROP IF EXISTS + CREATE); on a fresh DB where 004 is already corrected this is a no-op redo.
DROP POLICY IF EXISTS incidents_tenant_scope ON incidents;
CREATE POLICY incidents_tenant_scope ON incidents USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
