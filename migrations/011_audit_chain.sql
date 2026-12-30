-- C7 — tamper-evident operator audit. The access_log already records some actions; this makes it (a) able
-- to hold GLOBAL operator events that belong to no single client (operator sign-in, role changes), and
-- (b) tamper-evident via a hash chain, and (c) durable across offboarding.

-- (a) Global events (operator_login, role_change) have no institution.
ALTER TABLE access_log ALTER COLUMN institution_id DROP NOT NULL;

-- (c) The audit trail must SURVIVE offboarding, AND its hash chain must stay valid. The old FK was
-- ON DELETE CASCADE (offboarding ERASED the audit). We can't use ON DELETE SET NULL either: the hash
-- commits to institution_id, so nulling it on delete would FALSELY break the chain. So we DROP the FK
-- entirely — institution_id becomes an immutable plain column (exactly like incident_id, which has no
-- FK). Offboarding then never touches audit rows: the id is preserved (hash stays valid), and the
-- LEFT JOIN in listAuditLog simply finds no institution and renders "(removed client)". Operations on
-- other tables must not be able to mutate the immutable audit log — dropping the FK enforces that.
DO $$
DECLARE fk text;
BEGIN
  SELECT conname INTO fk FROM pg_constraint
   WHERE conrelid = 'access_log'::regclass AND contype = 'f' AND confrelid = 'institutions'::regclass;
  IF fk IS NOT NULL THEN EXECUTE format('ALTER TABLE access_log DROP CONSTRAINT %I', fk); END IF;
END $$;

-- (b) Hash chain. Each entry commits to the previous one: hash = sha256(prev_hash || canonical(entry)).
-- Any edit or deletion of a chained row breaks verification downstream. Rows written before this
-- migration have NULL hash and sit OUTSIDE the chain (verification starts at the first chained entry).
ALTER TABLE access_log ADD COLUMN IF NOT EXISTS prev_hash text;
ALTER TABLE access_log ADD COLUMN IF NOT EXISTS hash text;
CREATE INDEX IF NOT EXISTS access_log_chain_idx ON access_log (id) WHERE hash IS NOT NULL;
