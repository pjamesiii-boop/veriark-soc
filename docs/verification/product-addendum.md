# Verification Gauntlet — Product Addendum: Veriark SOC (MSSP platform)

**Product:** Veriark managed-SOC (MSSP) platform — a standalone Node/ESM app consuming the Raptor governed-execution platform over HTTP. Repo `~/Documents/veriark-soc`; prod `https://veriark-soc-production.up.railway.app` (Railway, `node:24-slim`, Postgres).
**Authoritative spec (conformance anchor, Areas 0/1):** `docs/capability-map.md` (the founder-driven, tier-sequenced capability map). Not FORGE-specified — no A4 traceability manifest; the capability map is the canonical spec-of-record, and its "Evidence / gap" column is the per-row acceptance statement.
**As-of:** 2026-12-31, HEAD `cfb1ca1`.

## Pre-flight facts

- **Thesis (the differentiating, protectable asset):** *governed-native* managed security — every consequential response is **authorized** by Raptor (deny-by-default) → **human-gated** (earned-autonomy ladder by severity) → executed via a **vendor-neutral** sensor → sealed as a **recomputable SHA-256 evidence package, hybrid Ed25519 + ML-DSA-65 (post-quantum) signed, anchored to Raptor's append-only ledger** (anchor-or-refuse). The moat is governance + provable evidence, **not** any single SOC category (honest per [[crypto_receipt_commoditized]]).
- **Product-bundle context:** Veriark delivers as a **three-product governed-native program** — this **SOC** (detect/respond/prove) + **Estalon** (autonomous vuln remediation + proof) + **Entente** (CMMC / NIST 800-171 compliance) — separate Raptor-governed repos that share the ledger anchor but **not** client identity yet. The client portal's unified **"Security Program"** surface (capability-map D1, shipped 2027-01-01) presents all three lanes over one cross-product proof ledger (`/api/portal/program`); only the SOC (Detect) lane is wired to live data in THIS repo — Estalon/Entente render as honest "Connecting" seams until they emit client-tagged proof. This addendum scopes the SOC repo only.
- **Competitive floor:** MDR/MSSP (Arctic Wolf, Expel, Red Canary), SOAR (Palo Alto Cortex XSOAR, Splunk SOAR), ITDR (standalone identity-threat tools), CTEM/ASM (Tenable, Qualys, XM Cyber). Veriark matches on category capability and differentiates on *governed + provable + AI-under-the-gate*. **Retrieve current competitor state during the run — do not recall.**
- **Operational ownership:** founder-operated; Railway platform logs + an ntfy.sh billing/SLA alert webhook ([[reference_alert_channel]]). Deploys via `railway up`; prod migrations run as DB owner in the Railway Postgres Console (`SOC_SKIP_MIGRATE=1`).
- **Regulated/sensitive surfaces:** multi-tenant client security data (incidents, events, exposures, identities); engagement/DPA terms (residency Ghana/US, retention windows); EU AI Act Art.14 human-oversight claims; M-25-21 positioning. No payments in-app (billing is Raptor's). No PHI; account identifiers are security-operational.
- **External dependencies:** Raptor platform (`RAPTOR_API_KEY`, governance + ledger), Anthropic API (`ANTHROPIC_API_KEY`, the B7 agent — default `claude-sonnet-4-6`, overridable via `SOC_AGENT_MODEL`), Postgres (Railway), the evidence-signing keys (`VERIARK_SIGNING_*`, stable identity `fffb3324312d8b90`, backed up to the founder's macOS Keychain), ntfy webhook, the vendor-neutral response/scanner/IdP seams (`ProcuredSensor`, inert until wired).
- **Proprietary IP:** the governed-execution + provable-evidence doctrine (Raptor's, consumed here); Veriark's thesis = governed-native MSSP. Third-party: none shipped in-app beyond Node stdlib + `pg` (zero other runtime deps). No ®/patent claims made.

## Area 0 — additional checks
- **Thesis under test:** authorize is deny-by-default and fail-CLOSED (a Raptor error yields NO action); the human gate is real (`canApprove` ladder; a sub-ladder role cannot approve above its severity); evidence `verify()` recomputes the hash and `anchored` requires Raptor's `{ok:true}` ack (never a false positive); the **B7 AI agent structurally CANNOT act** (no sensor, no action path — only `investigation_*` events ever emit); **E3** signatures are hybrid + verify offline; **E4** identity response is gated; **E5** exposure prioritization is deterministic + transparent.
- **Honest framing:** mock/sim labelled everywhere ("simulated — no live security tool connected"; "simulated analyst"; "simulated — not a live scan"); "not sealed" shown honestly when no live ledger; crypto receipt framed as commodity + the moat as governance/service.
- **Felt vs true (Target):** the break-it tamper panel, the AI-investigation replay, the post-quantum badge, the exposure-under-active-attack #1 — are the gasps shown or narrated?

## Area 3 — additional checks
- **Tenant isolation (the load-bearing security property):** app-level `institution_id` predicates are PRIMARY; Postgres RLS is defense-in-depth (fail-open when the `app.institution` GUC is unset → operators see all; client-portal path sets the GUC). Prod app role is `veriark_soc_app` NOSUPERUSER NOBYPASSRLS. Verify a scoped operator (C8) cannot read out-of-scope clients across EVERY route (incidents, metrics, events, identities, exposures, per-client path) — the `?slug=`/`?institution=` query-param bypass was a real finding, fixed; re-confirm.
- **AI agent blast radius:** the agent is read-only + tenant-bound + rate-limited; prompt-injection worst case = a misleading recommendation a human reviews.
- **Signing keys:** private keys never logged/exposed; `/api/evidence-keys` is public-keys-only; ephemeral-demo honesty.
- **Ingest tokens, operator sessions (scrypt + constant-time), login throttle, CSRF/origin, SSRF guard on alert webhooks.**

## Area 6 — additional checks
- First-run operator flow (default policy "open but gated"); the governed incident lifecycle (held → approve → anchored evidence); the AI investigation; the identity lens → governed response; the exposure surface → remediation; client portal isolation. Recovery from stuck `approving` (advisory-lock + timeout), anchor failure, Raptor/Anthropic/DB down.

## Area 7 — additional checks
- Evidence recomputability after a DB round-trip (canonicalized content persisted — no false tamper alarm); audit hash-chain integrity + the honest "chain proves recorded entries untampered; it cannot invent an un-made entry"; **append-only immutability** — `case_notes`, `investigations`, and `access_log` are tamper-EVIDENT by hash-chain/recompute **and** tamper-PROOF at the app-role level via `REVOKE UPDATE, DELETE` in `scripts/prod-db-setup.sql` (a PROD-provisioning property on the non-bypassing `veriark_soc_app` role — NOT in `migrations/`, so a migrate-only/superuser local DB lacks it and cannot test it); anchor-or-refuse on the load-bearing path.

## Area 9 — additional checks
- `SOC_SKIP_MIGRATE=1` + owner-console migrations (drift risk — verify schema_migrations ≥ 019 in prod); `node:24-slim` (OpenSSL 3.5 for ML-DSA); boot-log subsystem honesty (SOC/agent/signing); deploy-on-`railway up`; no rapid-fire deploy (advisory-lock boot contention — [[feedback_deploy_cadence]]).

## Area 10 — additional checks (AI-specific safety / governance — the core thesis)
- The whole product IS a governed-AI conformance surface. Verify: deny-by-default authorize; the human gate is non-bypassable and consequential (not decorative — EU AI Act Art.14); earned-autonomy ladder enforced server-side; the B7 agent's autonomy ceiling (cannot act, recommendation pre-fills the human gate); evidence of oversight is anchored; the agent's reasoning is itself governed (authorized) + provable (signed). Product Intelligence Manifest: classify bounded vs open paths.

## Area 12 — additional checks
- Witnesses: who sees the gasps? (operator console is auth-gated founder-only in prod; the public `/verify`, trust-floor, evidence-keys, landing are the external witness surfaces). Alerting (ntfy) for SLA/billing. No founder-only operational dependency beyond prod-UI verification.

## Area 13 — additional checks
- Privacy deletion on every tenant-scoped table (incidents, events, case_notes, investigations, exposures, analyst_scopes) via FK cascade on institution offboard; retention windows; residency (engagement terms); EU AI Act Art.14 oversight receipts; M-25-21 claims honesty.

## Product-specific hard failures (add to the universal list)
- **An AI-agent action path that touches a client asset without the human gate** (the B7 CANNOT-ACT invariant breached) — hard failure.
- **A false human-oversight claim** on the governed response (gate decorative/bypassable) — already a universal hard failure; here it is the central thesis.
- **Cross-tenant data read by a scoped operator or a client-portal user** — tenant-isolation hard failure.
- **A `verify()`-passing evidence package whose `anchored:true` was set without a real ledger ack**, or a tamper that does not break recompute — silent-integrity hard failure.
- **Evidence or audit mutation by the app role** where immutability is claimed (DB-enforced append-only breached).
