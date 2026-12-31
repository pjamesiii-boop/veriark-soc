-- E5 — CTEM / ASM. An EXPOSURE is an ingested attack-surface finding for a client asset (CVE, misconfig,
-- exposed service, or identity exposure). Veriark CONSUMES a client's scanner/ASM output (vendor-neutral) —
-- it does not run its own scanner. The differentiator is prioritization: an exposure on an asset that is
-- ALSO the target of a live incident floats to the top (correlation with the running SOC).

CREATE TABLE IF NOT EXISTS exposures (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  asset          text NOT NULL,                        -- the exposed asset (host / account / endpoint / service)
  asset_kind     text NOT NULL DEFAULT 'host',         -- host | account | service | endpoint
  criticality    text NOT NULL DEFAULT 'normal',       -- low | normal | high | crown_jewel (business value)
  kind           text NOT NULL,                        -- cve | misconfig | exposed_service | identity
  title          text NOT NULL,
  severity       text NOT NULL DEFAULT 'medium',       -- low | medium | high | critical
  cve            text,
  cvss           numeric,                              -- 0..10 (as the client's scanner reported; CVSS v3.1/v4.0)
  cvss_version   text,
  kev            boolean NOT NULL DEFAULT false,        -- CISA Known Exploited Vulnerabilities (actively exploited)
  epss           numeric,                              -- 0..1 FIRST EPSS exploit-probability
  source         text,                                 -- the scanner/source that reported it (vendor-neutral)
  dedup_key      text NOT NULL,                        -- idempotent ingest: asset + (cve|title)
  status         text NOT NULL DEFAULT 'open',         -- open | remediating | remediated | accepted
  first_seen     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (institution_id, dedup_key)
);

CREATE INDEX IF NOT EXISTS exposures_inst_idx   ON exposures (institution_id, status, severity);
CREATE INDEX IF NOT EXISTS exposures_asset_idx  ON exposures (institution_id, asset);

-- Tenant RLS (same model as incidents/investigations): fail-open when app.institution GUC is unset
-- (operators see all), scoped when the client portal sets it. FORCE so the owner isn't exempt.
ALTER TABLE exposures ENABLE ROW LEVEL SECURITY;
ALTER TABLE exposures FORCE  ROW LEVEL SECURITY;
DROP POLICY IF EXISTS exposures_tenant_scope ON exposures;
CREATE POLICY exposures_tenant_scope ON exposures USING (
  NULLIF(current_setting('app.institution', true), '') IS NULL
  OR institution_id = NULLIF(current_setting('app.institution', true), '')::uuid
);
