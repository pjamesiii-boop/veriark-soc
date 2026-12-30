-- Incident & SLA-breach alerting. An MSSP queue that no one is told about is a dead pull — operators
-- must be alerted when an incident needs approval, and when an SLA window is about to breach or has.
-- Two channels: the Veriark operator channel (env SOC_OPERATOR_ALERT_WEBHOOK, team-wide) and an
-- optional per-engagement CLIENT channel (institutions.alert_webhook_url). Delivery is RECORDED so the
-- same (incident, trigger, channel) is never fired twice — the alerts row IS the dedup key and the audit.

-- Per-engagement client alert webhook (optional; NULL = client not notified, operator channel still fires).
ALTER TABLE institutions ADD COLUMN IF NOT EXISTS alert_webhook_url text;

-- Append-only alert-delivery ledger. Tenant-scoped (same fail-open-when-unset RLS as incidents),
-- cascades with the incident (and so the institution) for retention/erasure. NOT part of the evidence
-- package — operational, not anchored.
CREATE TABLE IF NOT EXISTS alerts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id  uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  incident_id     uuid REFERENCES incidents(id) ON DELETE CASCADE,
  trigger         text NOT NULL,   -- 'new_incident' | 'sla_due_soon' | 'sla_breached'
  channel         text NOT NULL,   -- 'operator' | 'client'
  status          text NOT NULL,   -- 'sent' | 'failed' | 'skipped'
  detail          text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- One alert per incident/trigger/channel. The dedup is the point: an SLA sweep that runs every
  -- minute must not re-fire a breach alert every minute. INSERT ... ON CONFLICT DO NOTHING.
  UNIQUE (incident_id, trigger, channel)
);
CREATE INDEX IF NOT EXISTS alerts_institution_idx ON alerts (institution_id, created_at DESC);
CREATE INDEX IF NOT EXISTS alerts_incident_idx ON alerts (incident_id);

ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS alerts_tenant_scope ON alerts;
CREATE POLICY alerts_tenant_scope ON alerts USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
