-- A5 — threat-intel enrichment. Each incident carries the reputation of the indicators (IPs, domains,
-- file hashes) extracted from its alert, resolved at ingest. Stored as jsonb: { provider, simulated,
-- enrichedAt, indicators:[{type,value,verdict,detail,source}], worst, maliciousCount, summary }. NULL on
-- incidents ingested before this feature (or when an alert carries no indicators).
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS enrichment jsonb;
