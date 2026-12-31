-- E3 — post-quantum crypto-agility. Persist the hybrid (Ed25519 + ML-DSA-65) signatures over an AI
-- investigation's evidence hash. Additive, nullable (older investigations stay valid unsigned). Incident
-- evidence signatures ride inside the existing `incidents.evidence` jsonb (no column needed there).
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS evidence_signatures jsonb;
