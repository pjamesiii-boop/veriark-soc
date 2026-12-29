# Veriark SOC — Production Wiring

The app is built, independently reviewed, and locally verified (6 phases, 46 tests). This is the runbook
to take it live — and the explicit list of inputs that are the founder's to provide.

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

**Not deployed yet. No production governance, EDR, or client data is wired — all gated on the above.**
