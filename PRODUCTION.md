# Veriark SOC — Production Wiring

The app is built, independently reviewed, gauntlet-passed (149 tests), and **deployed live** to production
(`veriarkhq.com`, governing via the production Raptor tenant, RLS active, stable signing key
`fffb3324312d8b90`). This runbook documents the live wiring and the inputs that remain the founder's to
provide (a real EDR/response connector; CSA licensing).

## Architecture
- Node server (this repo) + its **own** Postgres DB (incidents · operators · clients · governance).
- Consumes the **Raptor** governed-AI platform over HTTP (`/api/authorize`, `/api/events/ingest`) — never embedded.
- Response actions go through a **vendor-neutral Sensor** (today: `MockSensor`; prod needs a real EDR connector).

## Already wired in this repo (reversible code/config)
- **Dockerfile** + `.dockerignore` — deployable container; binds `0.0.0.0` via `HOST`; `/healthz` HEALTHCHECK.
- **`.env.example`** — every environment variable.
- **`/healthz`** DB health probe; **Raptor boot-preflight** (warns loudly if the key is set but broken).
- **`SOC_SKIP_MIGRATE`** — lets the app run as a non-DDL role while migrations run as the owner.
- **`scripts/prod-db-setup.sql`** — creates the **non-bypassing** app role that **activates Phase-5 RLS** in prod.

## FOUNDER-GATED inputs — each blocks a live connection; I cannot resolve these
1. **Raptor: a dedicated Veriark tenant + policy + key.** Do NOT reuse a shared/busy tenant
   (newest-active-policy-wins would default-deny its other operations). Owner action in Raptor:
   create a Veriark SOC tenant → sign + activate a policy permitting the governed op (`soc.contain`,
   or whatever you set `SOC_OPERATION` to) → mint an API key with the `events:ingest` capability.
   Then set `RAPTOR_API_KEY` + `SOC_OPERATION`. The boot-preflight confirms reachability.
2. **A real EDR / response vendor + credentials.** Today a mock sensor. Name the vendor (the client's
   actual tool) and provide API creds; then `src/sensor.js` `ProcuredSensor` is implemented for it.
   (Deliberately NOT guessed — picking a vendor you don't have is the wrong move.)
3. **A deploy target.** Railway (app) + Neon (Postgres) matches the portfolio stack — but provisioning
   those is your account + cost. Confirm the target and I wire the deploy.
4. **CSA license** (Ghana client delivery) — legal/regulatory; nothing in code.

## Deploy steps (once #1 and #3 are provided)
1. Provision Postgres; run `scripts/prod-db-setup.sql` as owner; `ALTER ROLE veriark_soc_app PASSWORD '…'`.
2. Migrate as owner: `VERIARK_SOC_DB=<owner-dsn> npm run migrate`.
3. Create real operators/clients — **do NOT run `npm run seed` in prod** (it seeds demo credentials). Use:
   - `NEW_OPERATOR_PASSWORD='…' npm run create-operator -- <username> "<display name>" <junior|senior|lead>`
   - `NEW_CLIENT_PASSWORD='…' npm run create-client -- <institution-slug> <email> "<display name>"`
4. Deploy the container with: `VERIARK_SOC_DB=<app-role-dsn>` (non-bypassing → RLS active),
   `SOC_SKIP_MIGRATE=1`, `HOST=0.0.0.0`, `SOC_COOKIE_SECURE=1`, `RAPTOR_API_KEY=…`, `SOC_OPERATION=…`.
5. Verify: `GET /healthz` → 200; boot log shows `⟦ Raptor ⟧ live governance reachable ✓`; run a real
   ingest → approve → report flow against the live tenant and confirm the evidence anchors in Raptor.

**DEPLOYED (2027-01-01):** live at `veriarkhq.com`, governing via the production Raptor tenant with RLS
active and a stable signing key (`fffb3324312d8b90`) — founder-gated inputs #1 (Raptor tenant) and #3
(deploy target) are **resolved**. Still gated: a **real EDR/response connector** (#2 — the vendor-neutral
sensor seam is inert until a client's tool is wired) and **CSA licensing** (#4). No external client data
yet (dogfooded across the founder's products).

## Backup, restore & disaster recovery (gauntlet Area-12 fold)

The evidence-bearing Postgres is the durability-critical asset. Veriark's provable evidence is only as
durable as this DB **plus** the Raptor ledger anchor (the external, independent copy of each evidence hash).

- **Backups:** Railway Postgres provides managed automated backups. Treat them as the primary restore source.
  In addition, take a periodic logical dump of the app DB as an independent copy:
  `pg_dump "<owner-dsn>" -Fc -f veriark-soc-<UTC-date>.dump` (owner role; store off-platform, encrypted).
  Priority tables for integrity review: `incidents`, `investigations`, `case_notes`, `access_log`,
  `exposures`, `institutions` (+ `schema_migrations`).
- **Restore drill (run before relying on it):** restore the dump into a scratch DB
  (`pg_restore -d "<scratch-dsn>" --clean --if-exists veriark-soc-<date>.dump`), then verify integrity, not
  just row counts: the audit hash-chain still verifies (`GET /api/audit/verify`), evidence packages still
  recompute (`verify()` → valid), and the chain head still matches the Raptor ledger checkpoint. A restore
  that passes row counts but fails chain-verify indicates tampering or corruption, not a clean restore.
- **Re-provision after restore:** a fresh DB restored by the owner must re-run `prod-db-setup.sql`
  (role grants + the append-only REVOKEs on `case_notes`, `investigations`, `access_log`) before the app
  reconnects as the non-bypassing role — the REVOKEs are a prod-provisioning property, not in migrations.
- **The ledger is the backstop:** even on total DB loss, each evidence package's hash was anchored to
  Raptor's append-only ledger, so historical evidence remains independently attestable.
