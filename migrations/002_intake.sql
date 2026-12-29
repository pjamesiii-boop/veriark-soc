-- Veriark SOC — Phase 2: real alert intake. Adds the ingestion surface (per-institution ingest
-- token), alert provenance (source/external_id), idempotency (dedup_key), and the transient
-- 'ingesting' status used by the persist-first ordering (row exists BEFORE any ledger event).

ALTER TABLE institutions ADD COLUMN IF NOT EXISTS ingest_token_hash text;

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS source      text;   -- normalizer adapter: crowdstrike | generic | …
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS external_id text;   -- the source's own alert id
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS dedup_key   text;   -- source:external_id — idempotency key

-- allow the transient 'ingesting' status (persisted BEFORE governance decides, so ledger events can
-- never be orphaned ahead of the row — resolves the Phase-1 review's ordering finding)
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_status_check;
ALTER TABLE incidents ADD  CONSTRAINT incidents_status_check
  CHECK (status IN ('ingesting','held','approving','resolved','denied','failed','rejected'));

-- idempotent ingest: the same (institution, dedup_key) can exist only once
CREATE UNIQUE INDEX IF NOT EXISTS incidents_dedup_idx ON incidents (institution_id, dedup_key) WHERE dedup_key IS NOT NULL;
