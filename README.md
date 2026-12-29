# Veriark SOC — Managed Security capability

Veriark's **Managed Security (SOC)** service — one of its four CSA-licensed categories (SOC ·
VAPT · GRC · Forensics). This is the governed incident-response core whose **work product is the
proof**: a reproducible, source-cited, chain-of-custody **evidence package** a board, auditor, or
regulator will accept — the thing a generic SOC cannot produce.

It is a **standalone Node/JS app** that consumes the **Raptor** governed-AI platform over its HTTP
API. Raptor is a dependency, never embedded:

- `POST /api/authorize` — govern each consequential response under the tenant's active policy
- `POST /api/events/ingest` — chain the incident's custody record into Raptor's append-only ledger

## The flow

```
incident → Raptor authorize → denied?        → blocked, asset untouched, recorded
                            → consequential?  → HELD for a human analyst
         → approve → approval recorded in Raptor FIRST (hard gate; refuse if it can't be)
                   → vendor-neutral sensor contains the asset
                   → EVIDENCE PACKAGE (sha256 integrity, anchored to Raptor's ledger)
```

A consequential action **never runs** until Raptor governs it *and* a human approves — and the
approval is anchored in Raptor **before** the asset is touched, so Veriark never takes an
irreversible action it cannot prove it was allowed to take.

## Run it

```sh
npm test            # node:test — governed flow, deny-blocks, hard-gate refusal, fail-closed
node bin/demo.js    # watch one incident become an evidence package (STUB governor, zero config)

# govern LIVE against real Raptor:
RAPTOR_BASE_URL=https://raptor.harpyits.com RAPTOR_API_KEY=rpt_… node bin/demo.js
```

## Stack & conventions (matches the Veriark/HITS standard)

- **Node ≥20, ESM, zero runtime dependencies**, `node:test` — same shape as numen/Estalon/Gripp.
- **Sensors are vendor-neutral** (`src/sensor.js`): Veriark procures/OEMs whatever EDR/SASE/firewall
  a client runs. `MockSensor` for demo/test; `ProcuredSensor` is the inert placeholder a real
  connector fills — no vendor is assumed.

## Honest crypto note

The evidence package's SHA-256 is an **integrity** digest (FIPS 180-4) — on its own, recomputable.
Its tamper-**evidence** comes from that digest being chained into Raptor's append-only, hash-chained
ledger (`evidence_emitted`). The `anchored` field reports whether that succeeded; verify anchoring
against Raptor, not the local flag. (A future hardening is an Ed25519 signature, RFC 8032.)

## Layout

```
src/raptor.js    — Raptor API client (the governance + evidence dependency)
src/sensor.js    — vendor-neutral response connectors (mock + procured placeholder)
src/evidence.js  — the evidence package: canonical digest, verify, defensible report
src/soc.js       — the governed SOC engine (authorize → human-gate → contain → evidence)
bin/demo.js      — runnable end-to-end demo
test/soc.test.js — node:test suite
```
