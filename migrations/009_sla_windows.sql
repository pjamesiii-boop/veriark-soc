-- Per-engagement SLA windows. NULL = use the build-time defaults (sla.js SLA_MINUTES). When a signed
-- engagement sets these, the SLA stops being a default and becomes a contracted client commitment.
-- Shape: { "critical": <min>, "high": <min>, "medium": <min>, "low": <min> } — partial overrides allowed.
-- The resolved window is baked into each incident's sla_due_at AT INGEST, so a change affects only future
-- incidents (an already-open incident keeps the deadline it was created under).
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS sla_windows jsonb;
