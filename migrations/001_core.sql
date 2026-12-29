-- Veriark SOC — Phase 1 core schema: institutions (tenants) + persistent, tenant-scoped incidents.
--
-- Tenant isolation in Phase 1 is enforced by the application repository (src/store.js): every query
-- is scoped by institution_id and there is NO unscoped read path. Postgres RLS is DELIBERATELY
-- DEFERRED to Phase 3, when per-request identity/auth exists and the app connects as a non-superuser
-- role. RLS without a request-scoped principal (and against a bypassing superuser connection) is
-- theater — that is the exact lesson from Raptor's own RLS work. This is a named Phase-1 scope
-- decision, not an oversight.

CREATE TABLE IF NOT EXISTS institutions (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name          text NOT NULL,
  slug          text NOT NULL UNIQUE,
  raptor_tenant text,                       -- optional: the Raptor tenant this institution maps to
  incident_seq  integer NOT NULL DEFAULT 0, -- gapless per-institution incident counter (INC refs)
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS incidents (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  institution_id uuid NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
  ref            text NOT NULL,             -- human reference, e.g. INC-2026-0001 (unique per tenant)
  exec_id        uuid NOT NULL,             -- Raptor execution id — the ledger anchor
  operation      text NOT NULL,
  status         text NOT NULL CHECK (status IN ('held','approving','resolved','denied','failed','rejected')),
  severity       text NOT NULL,
  summary        text NOT NULL,
  target         text NOT NULL,
  rule           text,
  sources        jsonb NOT NULL DEFAULT '[]'::jsonb,
  detected_at    timestamptz NOT NULL,
  sla_due_at     timestamptz NOT NULL,      -- severity-derived response deadline (the SLA clock)
  decision       jsonb,                     -- Raptor governance verdict
  approval       jsonb,                     -- { approver, at }
  action         jsonb,                     -- sensor response result
  evidence       jsonb,                     -- { hash, anchored, anchorNote, content } (the work product)
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (institution_id, ref)
);

CREATE INDEX IF NOT EXISTS incidents_tenant_created_idx ON incidents (institution_id, created_at DESC);
CREATE INDEX IF NOT EXISTS incidents_tenant_status_idx  ON incidents (institution_id, status);
CREATE INDEX IF NOT EXISTS incidents_open_sla_idx       ON incidents (sla_due_at) WHERE status IN ('held','approving');
