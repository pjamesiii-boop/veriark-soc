-- Training completion records — an authenticated, immutable, version-tagged attestation that a Veriark
-- analyst completed a training module. On write it is PAIRED with a tamper-evident audit-log entry
-- (access_log, hash-chained + checkpointed to Raptor), so the completion is AUDIT-BACKED and usable as
-- SOC2 / CMMC security-awareness-training evidence. Honest scope: this attests "authenticated analyst X
-- completed module Y v.N at server-time T" — it is NOT a proctored exam result (the self-checks are
-- client-side learning reinforcement).
--
-- NOT tenant-scoped: analysts are operator-global, not per-client, so there is no institution_id and no
-- RLS policy (unlike incidents/exposures/investigations). Privacy deletion is handled by the analyst FK
-- ON DELETE CASCADE; the paired access_log entry remains as the durable historical evidence (access_log
-- dropped its FK in migration 011 specifically so audit rows survive offboarding).
--
-- APPEND-ONLY: the app role gets SELECT/INSERT only — the REVOKE UPDATE/DELETE lives in
-- scripts/prod-db-setup.sql (a prod-provisioning property, matching case_notes/investigations/access_log).

CREATE TABLE IF NOT EXISTS training_completions (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  analyst_id     uuid NOT NULL REFERENCES analysts(id) ON DELETE CASCADE,
  actor_username text NOT NULL,                      -- denormalized so evidence stays readable across role changes
  module_id      text NOT NULL,                      -- 'analyst' | 'customer' | 'grad'
  module_version integer NOT NULL,                   -- a content-version bump requires re-completion
  completed_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (analyst_id, module_id, module_version)      -- one record per analyst per module-version (first completion wins)
);

CREATE INDEX IF NOT EXISTS training_completions_module_idx
  ON training_completions (module_id, module_version, completed_at DESC);
