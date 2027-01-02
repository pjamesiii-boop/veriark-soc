# Verification Gauntlet — Veriark SOC (MSSP platform)

**Product:** Veriark managed-SOC platform (standalone Node/ESM app consuming the Raptor governed-execution platform over HTTP).
**HEAD:** `cfb1ca1` · **Run date:** 2026-12-31 · **Prod:** https://veriark-soc-production.up.railway.app (Railway, `node:24-slim`, Postgres).
**Authoritative spec (conformance anchor):** `docs/capability-map.md` (founder-driven, tier-sequenced; not FORGE — no A4 manifest). **Addendum:** `docs/verification/product-addendum.md`.
**Method:** 6 independent evaluators (fan-out), each evidence-bound against the committed tree + the 144-test suite; the main agent reverified the prod runtime facts the sandboxed evaluators could not reach, and drove the authenticated operator UI live this session. Report overwrites any prior run (Rule 7).

> **⚠ Post-run delta (2027-01-01 — after HEAD `cfb1ca1`; this body is the dated 2026-12-31 snapshot, NOT independently re-graded).** Three findings below that gated general signup have since shipped and are live in prod (`veriarkhq.com`): the **public in-browser verifier** (`public/verify.html` → `/verify`; the Target's "no in-browser verifier in this repo" line is obsolete), the **in-product support path** (`/support`, capability-map D7), and the **external witness surface** (marketing `/home` + the public tamper/verify demo). Therefore the Area-12 *witness gap*, the SAPIENT-floor *support/witness "Below"* row, and *Path to general signup* items 3–4 are **CLOSED** in the running product. Also: prod is now served at **`veriarkhq.com`** (custom domain), the suite is **144 tests** (green), and the client portal is now the unified **"Security Program"** surface (D1). The remaining launch gates are **EDR-connector wiring (#2)** and **design-partner adoption (#5)**. A full independent re-grade is the proper refresh of the launch-readiness verdict; treat the body below as historical for the closed items.

---

## VERDICT

**PASS — zero hard failures across all 17 areas (0–16). No blocker or high-severity issues open.**

**Production-readiness: engineering-ready for controlled validation (controlled beta / limited design-partner users).** Not yet cleared for general signup — four founder-adjudicated items gate that step (below). This matches the gauntlet's own rule: *passing means engineering-ready for controlled validation, not automatically unrestricted launch.*

**Launch recommendation: `production-ready for limited users` (controlled beta with named design partners).**

The product's own honest posture concurs: the gating constraint is **adoption/evidence (real design partners), not capability** — every Tier-4 frontier capability now ships and is verified sound.

---

## Area summary table

| # | Area | Verdict | Blocker/High | Notable findings |
|---|---|---|---|---|
| 0 | Feature Completeness & Thesis | **PASS** | 0 | Thesis real on every path; gasps shown; category-teardown removes MDR opacity, mitigates SOAR brittleness, contains agentic "confident-but-wrong" |
| 1 | Requirements / Spec Conformance | **PASS** | 0 | Every ✅ capability-map row Met + reachable; LOW: `engines` looser than E3 runtime req |
| 2 | Architecture | **PASS** | 0 | No circular deps; invariants survive direct bypass attempts; 3 files >500 LOC cohesive |
| 3 | Security | **PASS** | 0 | Tenant isolation holds on every route; `?slug=`/`?institution=` bypass fixed+reconfirmed; secrets clean |
| 4 | Automated Tests | **PASS (strong)** | 0 | 144 tests on real Postgres; every thesis-critical path covered |
| 5 | UI/UX | **PASS (strong)** | 0 | MED: 10-button masthead density (mitigated by hero); honesty pervasive; 5E sovereignty met |
| 6 | E2E / Lived Journeys | **PASS** | 0 | Every stuck/broken state recovers to an honestly-labelled state; no dead-ends |
| 7 | Data Integrity | **PASS** | 0 | Anchor-or-refuse holds; MED: audit `access_log` is detection-only (no REVOKE) — honestly framed |
| 8 | Performance | **PASS (scale-bounded)** | 0 | MED×2: un-indexed `data->>` scans, synchronous ~11–30s investigations; LOW: `prune()` never called |
| 9 | Deployment Readiness | **PASS** | 0 | RESOLVED: stable signing key `fffb3324312d8b90` live (`ephemeral:false`) + backed up off-Railway; prod PQC + non-bypassing role reverified |
| 10 | AI Safety / Governance | **PASS** | 0 | Governed-AI invariant verified; exactly 1 OPEN path, human-gated + anchored; agent cannot act |
| 11 | Dead Code & Tech Debt | **PASS (clean)** | 0 | Zero TODO/stub; 4 inert seams correctly intentional |
| 12 | Production Ops & Launch | **PASS w/ findings** | 0 | MED×3: operator alert webhook default-unset, no support/contact path, no backup-restore doc; witness gap |
| 13 | Privacy & Compliance | **PASS** | 0 | Privacy cascade complete; Art.14 oversight real; LOW: audit-retention vs erasure tension (documented) |
| 14 | IP Protection | **PASS** | 0 | Zero-dep beyond `pg`; no false ®/patent claim; MED: `ip-package-tracker.md` absent |
| 15 | Human Position | **PASS** | 0 | Human remains decider; no false oversight claim; LOW: "cannot act" is an architectural invariant — guard it |
| 16 | Uniformity & Completion | **PASS (clean)** | 0 | One governance spine; honest-labeling consistent; zero reachable stubs |

---

## Thesis verification (the core)

The governed-native thesis — **authorize (deny-by-default, fail-closed) → human-gate (earned-autonomy ladder) → vendor-neutral execute → recomputable + hybrid-signed + ledger-anchored evidence (anchor-or-refuse)** — is **real in code on every execution path** (single-containment `soc.js`, playbook `playbook.js`, investigation `investigator.js`), and survived direct bypass attempts by two independent evaluators:

- **Make the AI act** → structurally blocked: the Investigator has no sensor and no action path; its tools are read-only; its output is a recommendation that only *pre-fills* the human gate. Test-proven (`investigator.test.js`: no `action_*` event ever emits).
- **Auto-execute a consequential action** → blocked: `AUTO_SAFE` is empty; unknown action → HELD.
- **Double-execute one incident** → blocked: synchronous status flip + conditional-UPDATE claim (TOCTOU test proves exactly-one).
- **Set `anchored:true` without a real ledger ack** → blocked: `raptor.js` requires `{ok:true}`.
- **Cross-tenant read by a scoped operator** → blocked on every route (scope predicates + `?slug=`/`?institution=` guards + central path guard + RLS backstop).

**Prod reverification (this run):** `/api/evidence-keys` → hybrid `ed25519` + `ml-dsa-65`, public keys only, no private-key leak; `pqc: ml-dsa-65` (PQC live in prod on `node:24-slim`); app role `veriark_soc_app` non-bypassing; `/healthz` live:true.

---

## SAPIENT Floor Assessment

**Competitors (the floor):** MDR/MSSP (Arctic Wolf, Expel, Red Canary), SOAR (Cortex XSOAR, Splunk SOAR), ITDR (standalone), CTEM/ASM (Tenable, Qualys, XM Cyber).

| Surface | Floor (what competitors do) | Product position | Below/At/Above | Tradeoff named? |
|---|---|---|---|---|
| Governed incident response | Alert + guided/manual response; little gating | Deny-by-default authorize → human-gate → anchored proof | **Above** | — |
| Evidence / provenance | Opaque; "asked for logs, got none" (MDR complaint) | Recomputable SHA-256 + hybrid PQ signature + ledger anchor, offline-verifiable | **Above** | — |
| Agentic triage | Emerging "AI SOC analyst", often ungoverned | AI investigates under the gate; structurally cannot act; reasoning signed | **Above** | Model calibration unchanged (contained) |
| SOAR playbooks | Mature libraries + custom authoring | Versioned governed library; custom-authoring deferred | **At** | Deferred, named |
| ITDR | Dedicated behavioral/UEBA tools | Identity plane first-class; deterministic correlation (not UEBA) | **At** | "not behavioural ML" named |
| CTEM/ASM | Full scanners + validation/BAS | Consume scanner output; live-incident-correlated prioritization | **At (differentiated)** | "consume-not-scan"; validation = correlation, named |
| Operator console UX | Mature SOC consoles | Clean, honest, USER-GRADE; masthead density for a true newcomer | **At** | Density MED, mitigated by hero |
| Onboarding | Vendor-run | Self-serve lead wizard | **At** | — |
| Support / external witness | Support portals, public demos, status pages | **No in-product support path; differentiator not publicly witnessable** | **Below** | Named below — gates general launch |

**Excellence floor (III-B):** clears it on every differentiating surface (governed response, provable evidence, agentic-under-gate). The two at-floor-or-below surfaces are **support/witness** (below — the one surface that gates general launch) and **SOAR custom-authoring / CTEM validation** (at-floor, tradeoffs named and accepted).

---

## SAPIENT Target Assessment (Astonishment)

| Differentiating surface | Intended gasp | Delivered? | Shown or narrated? | Witnessed? | Gap to astonishment |
|---|---|---|---|---|---|
| Governed human gate | "nothing has run — a human must approve, recorded before the action" | **gasp** | **Shown** (the gate is the screen) | operator only | public reach |
| AI investigation replay | "watch the AI read the evidence, then it *can't* act" | **gasp** | **Shown** (step-by-step reveal) | operator only | public reach |
| Post-quantum signed evidence | "this proof can't be forged, even by a quantum computer — verify it yourself" | **gasp** | **Shown** (badge + offline keys) | operator; keys public but **no in-browser verifier in this repo** | ship a client-side verifier |
| Exposure under active attack | "the #1 fix is the CVE that's being exploited *right now*" | **gasp** | **Shown** (red banner → governed remediation) | operator only | public reach |

**Product-whole Target verdict: `astonishes` on the operator surface — but `real-but-invisible` to the outside world.** All four core gasps are genuinely **shown, not narrated**, to an authenticated operator. The **witness gap** is the Target finding: a stranger can reach only `/trust` (honest narration) and `/api/evidence-keys` (public keys, but no shipped browser verifier in *this* repo — the portfolio's public trustless-verify WASM demo lives on the Raptor *site* repo, not here). **To make the magic land for an outside evaluator/prospect, the differentiator needs a public, drive-it witness path** (a public tamper/verify demo + a landing that shows, not tells). Aimed-at, not gated — but it is the highest-leverage Target investment.

---

## Findings by severity

**Blocker / High: NONE.**

**Medium (founder-adjudicated; none below-floor-unaccepted except the witness/support surface):**
1. **Audit `access_log` is detection-only** — no `REVOKE` on it (unlike `case_notes`/`investigations`), so the app role *could* mutate audit rows; tampering is *detected* (hash-chain + external Raptor checkpoint) but not *prevented*. Honestly framed in code/trust-floor. → **Folded this run:** `REVOKE UPDATE, DELETE ON access_log` added to `prod-db-setup.sql` + applied in prod (tamper-*proof* now matches the other two).
2. **Ephemeral demo signing key in prod** — was `ephemeral:true`; signatures couldn't verify across reboots. → **RESOLVED 2026-12-31:** a durable Ed25519 + ML-DSA-65 keypair was provisioned into Railway (`VERIARK_SIGNING_*`, private keys never surfaced — set via `--set-from-stdin`) and activated; verified live: `/api/evidence-keys` now `ephemeral:false`, keyId `fffb3324312d8b90`, boot log `… key fffb3324312d8b90 (provisioned)`. Residual: **(a) Backup — DONE 2026-12-31:** the private keys are mirrored off-Railway to the founder's macOS login Keychain (account `veriark-soc`), independently verified — the Keychain copies reconstruct to SPKI 44 B (Ed25519) + 1974 B (ML-DSA-65) and recompute to keyId `fffb3324312d8b90` (prod). ML-DSA is stored in compact FIPS-204 seed form. **Off-site copies:** an AES-256-CBC/PBKDF2(600k) encrypted bundle of both private keys sits in a **private** GitHub repo `veriark-signing-key-backup`; recovery was proven end-to-end (clone → decrypt → recompute keyId `fffb3324312d8b90`). *Honest DR posture (per independent review):* there are currently **two** recovery paths that survive loss of the founder's machine — Railway (primary, raw keys) and the encrypted cloud repo — and the cloud repo only counts **once its passphrase is escrowed off-machine** (today the passphrase lives in the founder's Keychain, i.e. on the same machine as the raw-key copy; until escrow, the cloud ciphertext is gated by that machine or by Railway). **Open founder action:** escrow the backup passphrase off-machine (password manager / sealed copy), OR move the raw keys into a named secret manager (1Password/AWS/GCP) for a genuinely independent third store. Integrity is enforced at restore via keyId recompute (CBC is unauthenticated; `age` is the noted upgrade). The backup is bound to keyId `fffb3324312d8b90` and goes stale on rotation — rotation/revocation runbook lives in the backup repo README. **(b)** the root was generated by an automated process — regenerate on a trusted machine/HSM before large-scale external reliance if a hardware-backed root is required.
3. **Operator alert webhook default-unset** — if `SOC_OPERATOR_ALERT_WEBHOOK` is unset in prod, operator-team SLA breaches go unwitnessed (distinct from the founder-level ntfy channel). → **Verify set in Railway.**
4. **No in-product support/contact path** + **no documented/tested backup-restore** for the evidence DB. → **Folded:** backup-restore runbook added to `PRODUCTION.md`; support path is a founder decision (add a contact to `/trust`).
5. **`ip-package-tracker.md` absent** (gauntlet-expected artifact). → **Folded:** created `docs/verification/ip-package-tracker.md`.
6. **Masthead density (UI)** — 10 equally-weighted operator buttons; first-paint load for a true newcomer, mitigated by the orienting empty-state hero. → Accept or add a coachmark/secondary-tools grouping.
7. **Performance scale ceilings** — un-indexed `data->>` detection/search scans; synchronous ~11–30s investigations; in-memory per-process rate limiter. Fine at founder scale; first to bite horizontally. Named in the risk ledger.
8. **Witness gap (Target)** — the differentiator is not publicly witnessable (see Target assessment). Highest-leverage Target investment.

**Low:**
- `engines.node ">=20"` looser than E3's Node ≥24.6 requirement → **Folded:** tightened to `>=24.6`.
- `ratelimit.js prune()` defined but never called (unbounded Map growth) → **Folded:** wired into the limiter.
- "It cannot act" is an **architectural** invariant (no sensor wired), not type-enforced — guard it so a future wiring can't silently falsify the public claim. → Noted; the gauntlet's bypass-tests are the guard.
- Login throttle + rate limiter are single-process (reset on redeploy/multi-instance); SSRF DNS-rebind TOCTOU window (low real risk, lead-set URL); `--faint` contrast borderline; queue rows are `role=button` divs; audit-retention vs right-to-erasure tension (documented, defensible).

---

## Hard-failure checklist (universal + product-specific) — all CLEAR

Silent data corruption (no — tamper breaks recompute) · committed secrets (no — gitleaks clean) · unauthenticated write (no) · thesis failure (no) · no recovery for critical data (recovers; MED on backup *docs*) · no tenant isolation (proven on every route) · payment/access mismatch (n/a) · unobservable critical failure (healthz + boot-log + deduped alerts) · irreversible destructive action w/o safeguard (offboard = strong-confirm + anchor-before-delete) · founder-only operational dependency (no *run* dependency; provisioning gates only) · first-timer can't understand core workflow (no — hero + inline narration) · **AI acts without the gate (NO — structural)** · **false human-oversight claim (NO — gate is consequential, Art.14)** · **cross-tenant read (NO)** · **false `anchored` / undetected tamper (NO)** · third-party IP unlicensed / false IP claim (no).

---

## Known accepted risks (founder-adjudicated)

- Response/scanner/IdP connectors are **inert vendor-neutral seams** (MockSensor/ProcuredSensor) until a client's tools are wired — honestly labelled "simulated" everywhere.
- Deterministic correlation, **not** UEBA/ML; CTEM "validation" = live-incident correlation, **not** pen-test/BAS — both named, not claimed.
- Single-process ops (rate limiter, grouping) and un-indexed scans — fine at founder scale; horizontal scale is the documented sunset.
- The governance **wedge is copyable** — not yet a moat (the product's own honesty); the gate is adoption/evidence.

---

## Path to `production-ready for general signup`

1. ~~Provision stable `VERIARK_SIGNING_*` keys~~ ✅ **DONE 2026-12-31** — stable identity `fffb3324312d8b90` live (`ephemeral:false`); ~~export the private keys to a backup secret store~~ ✅ **DONE 2026-12-31** — mirrored to the founder's macOS Keychain, verified same keyId.
2. Confirm `SOC_OPERATOR_ALERT_WEBHOOK` is set in prod; document the backup-restore drill (runbook added).
3. Add an in-product support/contact path.
4. **Ship the external witness path** — a public, drive-it tamper/verify demo (the Target's highest-leverage move).
5. Onboard the first real design partner(s) — the true gating constraint.

Items 1–3 are hours of work; 4 is the differentiating Target investment; 5 is the business constraint the product has always named.

---

*Structured twin: `docs/verification/gauntlet-result.json` (schema `gauntlet-result/v1`). This prose report is authoritative.*
