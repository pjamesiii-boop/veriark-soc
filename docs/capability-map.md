# Veriark Managed-SOC — Capability Map (living; held to completion)

**Purpose.** This is the single held map of everything the Veriark managed-SOC app must be able to
do to deliver best-in-class MSSP service — measured against the 2026 MDR/MSSP frontier
(SIEM · XDR · SOAR · ITDR · CTEM/ASM · agentic SOC · post-quantum crypto-agility) **and** against
the governance-over-execution **wedge** that is Veriark's differentiation-in-progress (every
consequential action gated, provable, anchored, separation-of-duties).

**Honesty note (earned vs asserted):** the governed spine (B1–B5) is a *demonstrated, prod-verified
wedge today* — not yet a moat. A moat would require the frontier rows (B6–B7, E3–E5) that are marked
⛔ **because they are unbuilt, not because they are proven and hidden.** Do not describe this product
as having a governance "moat" until those ship; a single governed layer is a wedge a competitor can
copy, not a moat. The sequence below is the path from wedge → defensible position.

**How this map is used.** The map names what is next. I (the AI co-lead) hold it and build down it
in sequence to completion — I do **not** hand back a menu or ask "what's next." The founder redirects
priority if the sequence is wrong. Each capability ships as a full increment: schema → store → API →
UI → tests → live browser verify → independent adversarial review (fold) → deploy → prod verify →
this map updated. Status is graded from **real code**, re-verified each time it is touched.

**Status legend.** ✅ BUILT (prod-wired, verified) · 🟡 PARTIAL (works, gaps named) ·
⛔ ABSENT (not built) · 🧪 BUILT* (logic real, runs in stub/mock until a real connector/key is wired).

_Last graded: 2027-01-01, at the unified "Security Program" client surface + cross-product proof ledger (`c8ba92f`). Frontier rows E3/E4/E5 shipped 2026-12-31._

---

## A. Detection & intake (getting signal in)

| # | Capability | Status | Evidence / gap |
|---|---|---|---|
| A1 | Vendor-neutral alert normalization | ✅ | `normalize.js` (generic + crowdstrike adapters → one canonical alert) |
| A2 | Authenticated ingest endpoint (per institution) | ✅ | `POST /api/institutions/:slug/ingest`, dedup + gapless refs |
| A3 | Containment connectors (real response tools) | 🧪 | `sensor.js` MockSensor works; `ProcuredSensor` inert until wired — **vendor-neutral by design** |
| A4 | Detection engineering / correlation rules (SIEM-lite) | ✅ | raw event intake + a vendor-neutral correlation-rule library (brute-force, password-spray, port-scan, C2-beacon, impossible-travel, data-exfil) evaluated on ingest (count/distinct/sum over a window); a match RAISES a governed incident (deduped per entity/window) that flows through enrichment + governance; labeled "Veriark detection rule"; deterministic (not ML), honestly framed; rule-coverage card + demo (migration 014) |
| A5 | Threat-intel enrichment (IOC/reputation/context at ingest) | ✅ | IOCs (IP/domain/hash) extracted at ingest + reputation-scored; vendor-neutral provider (simulated default, inert procured seam); enrichment feeds the governance `authorize` call + the analyst view (threat-intel card + triage chip), honestly labeled simulated; timeout-bounded (migration 012) |
| A6 | Searchable event/log store + query | ✅ | operator event search (filter by client / event type / field=value / free-text / time, keyset-paginated, tenant-scoped) + one-click pivot from a Veriark-detection incident to the exact raw events that triggered it (`GET /api/events`, `/incidents/:id/triggering-events`) — query-only over A4's events table |

## B. Governed response (the moat)

| # | Capability | Status | Evidence / gap |
|---|---|---|---|
| B1 | Raptor-governed authorize (deny-by-default) | ✅ | `raptor.js` authorize, `soc.js` handle |
| B2 | Human-gate approval + earned-autonomy ladder (junior/senior/lead by severity) | ✅ | `soc.js` approve, `canApprove`, approve/reject routes |
| B3 | Hard anchor-before-containment (refuse if unanchored) | ✅ | `soc.js` approve anchors in Raptor before sensor acts |
| B4 | Recomputable SHA-256 evidence package, ledger-anchored | ✅ | `evidence.js`, `report.js`, anchor-or-refuse |
| B5 | QA sign-off / separation of duties (approver ≠ QA) | ✅ | qa route, `canQA` |
| B6 | SOAR / governed multi-step playbooks (codified, gated response sequences) | ✅ | versioned playbook library; a run is a step sequence where EACH consequential step is independently Raptor-authorized → human-gated (earned-autonomy ladder) → executed → evidence-anchored; auto-safe steps auto-run (still evidenced); per-run mutex + at-most-once step claim; stepper UI (migration 013) |
| B7 | Governed agentic SOC (AI triage/investigation under the gate + evidence spine) | ✅ | an AI **Investigator** (`investigator.js`) triages an incident under the full governance spine: Raptor-authorized (`soc.investigate`, deny-by-default — the AI's reasoning is itself governed), a BOUNDED loop over READ-ONLY tools (`buildInvestigatorTools`: enrichment, triggering-events, event-search, related-incidents, case-notes) with every call budget-counted + recorded, a structured triage verdict (disposition + calibrated confidence + rationale), the whole reasoning sealed as a recomputable SHA-256 evidence package anchored to the ledger (tamper-evident AI analysis), and — the load-bearing invariant — it has **no sensor and no action path: it cannot act**; its recommendation pre-fills the existing human gate. Reasoner seam: `StubReasoner` (deterministic, offline, "simulated analyst") + `AnthropicReasoner` (live Claude tool-use loop on `ANTHROPIC_API_KEY`, prompt-cached). Watchable operator panel (reveal the reads → verdict → seal) with human-sovereignty framing; INSERT-only immutable `investigations` table (migration 017, RLS tenant-scoped). 118 tests. |

## C. Operations (actually running the SOC)

| # | Capability | Status | Evidence / gap |
|---|---|---|---|
| C1 | Cross-client triage queue (awaiting-approval first, no starvation) | ✅ | `GET /api/incidents`, `store.listAll` |
| C2 | Case management (assignment + append-only notes, DB-enforced) | ✅ | migration 008, assign/notes routes |
| C3 | SLA clock + compliance metrics (honest denominator) | ✅ | `sla.js`, `GET /api/metrics` |
| C4 | Per-engagement contracted SLA windows | ✅ | migration 009, lead editor (just shipped) |
| C5 | Incident & SLA-breach alerting / notification (operators + per-engagement client) | ✅ | `notify.js`, `alerts` table (010), `fireAlerts` + advisory-locked SLA sweep, SSRF-guarded webhooks, lead editor + per-incident Notifications line |
| C6 | Client onboarding UI (institution + first user + engagement, no CLI) | ✅ | lead-only 5-step wizard: create tenant → reveal-once ingest token → engagement terms → client login (one-time password) → send-a-test-alert go-live; `POST /:slug/clients`, server-validated slug |
| C7 | Operator action audit (complete, reviewable, tamper-evident) | ✅ | every consequential action logged (approve/reject/qa/assign/note/onboard/offboard/role/login/logout/engagement/alert); hash-chained (edit/reorder/delete detected) with the head sealed to Raptor's independent append-only ledger (external witness vs a wholesale re-chain); lead-only global audit view + watchable integrity check (`/api/audit`, `/api/audit/verify`, migration 011) |
| C8 | RBAC depth (roles, scoping, least privilege UI) | ✅ | read-only `viewer` role below junior + per-client analyst SCOPING (`analyst_scopes`, migration 016; no rows = unscoped = all); enforced server-side on reads AND mutations — central `/api/institutions/:slug` guard, scopeIds filtering on the triage queue/count/metrics/events, query-param (`?slug=`/`?institution=`) selectors scope-checked, institutions roster scoped; viewer blocked from every non-GET + read-only UI; lead-only Team admin (role selector, scope checkboxes); every change audited |
| C9 | Ticketing / escalation / on-call & shift coverage | ✅ | lead-set current on-call responder (`soc_settings` KV, migration 016); new held incidents auto-route to on-call; advisory-locked SLA sweep auto-escalates a held-and-breaching incident ONCE (atomic `escalated_at IS NULL` guard — stamps escalation, assigns to on-call if unassigned without stealing an owner, fires an escalation alert, audits) without bumping the SLA anchor; viewer refused as on-call + demote-after-set fail-safe (routing no-ops to the queue, never dead-letters); `⬆ escalated` chip in queue + detail |

## D. Client-facing surface & reporting

| # | Capability | Status | Evidence / gap |
|---|---|---|---|
| D1 | Client portal — unified "Security Program" surface (scoped incidents + redacted reports) | ✅ | `portal.html/js`, `/api/portal/*`, RLS-scoped. **Unified program view (2027-01-01):** one "Your security program" surface across three lanes — **Detect** (Veriark SOC, live real data) · **Fix** (Estalon) · **Comply** (Entente) — over a single cross-product **proof ledger** keyed to a normalized proof-record contract (`GET /api/portal/program`: `{product,kind,ref,title,at,hash,anchored,verifyUrl}`). SOC lane is live with real verifiable artifacts (anchored posture reports + resolved-incident evidence, each with hash + Verify link); Estalon/Entente are honest "Connecting" seams (separate Raptor-governed repos, no shared client identity yet — they populate the SAME ledger once client-tagged proof lands). Totals foot under row-drop (`views.length`); unreadable rows surfaced honestly; independently adversarially reviewed (2 passes) + folded; deployed + browser-verified |
| D2 | Per-incident verifiable report (recomputable hash) | ✅ | `report.js`, `/report(.html)` |
| D3 | Data governance: DPA terms, retention enforcement, access log | ✅ | migration 006, engagement, purge |
| D4 | Published trust floor (guarantees, gates, what we will NOT do) | ✅ | `trust-floor.js`, `trust.html` |
| D5 | Scheduled periodic exec/posture reporting (weekly/monthly, anchored) | ✅ | per-client posture report over a window (incidents+outcomes, honest SLA, Veriark detections, governed playbook runs, alerting, governance posture) sealed as a recomputable hash anchored to Raptor; on-demand + per-engagement cadence sweep; branded printable HTML in operator Metrics + client portal (migration 015). **Delivery (2027-01-01):** on a scheduled report, clients are now proactively NOTIFIED it's ready (reuses the per-engagement client channel; advisory-locked so multi-instance can't double-send; honest sent/failed/skipped logging) + a value-forward "this period at a glance" summary at the top of the report — honest across good/bad/quiet periods (surfaces failed + open); independently adversarially reviewed + folded |
| D6 | Public "verify it yourself" witness surface (the differentiator, made witnessable by a stranger) | 🟡 | public `/verify` (`public/verify.html`) + public `/api/sample-evidence` (a real signed+anchored sample, synthetic data): a visitor's OWN browser recomputes the SHA-256 fingerprint, verifies the **Ed25519** signature against `/api/evidence-keys`, and sees the ledger anchor — nothing trusts the server. A live **break-it** panel teaches the honest distinction (edit a field → integrity fails; recompute the hash → integrity passes but **authenticity still fails** — you cannot forge the signature). Closes the gauntlet's external-witness Target gap. **Next increment:** in-browser **ML-DSA-65** verification via a self-hosted WASM verifier (today PQC is confirmed present + offline-verifiable; classical + hash are fully verified client-side). Headless-proven (browser logic == server crypto, incl. tamper cases) + browser-verified. |
| D7 | In-product support path (how a client / operator / visitor gets help) | ✅ | public `/support` (`public/support.html`) + `/api/support-info`: config-driven support contact (`SOC_SUPPORT_EMAIL`) with an honest MSSP fallback ("contact your engagement lead") when unset; incident-fast-path guidance; "what to include." Linked from the trust floor, the verifier, and the client portal. Closes the gauntlet Area-12 below-floor "no in-product support path." Browser-verified (fallback state) + endpoint contract verified both states. Founder sets `SOC_SUPPORT_EMAIL` in Railway to publish a direct address. |

## E. Platform, security & frontier

| # | Capability | Status | Evidence / gap |
|---|---|---|---|
| E1 | Multi-tenancy + RLS (app predicates + DB RLS, verified) | ✅ | migrations 004–007, verified behaviorally |
| E2 | Health/liveness probe | ✅ | `GET /healthz` |
| E3 | Post-quantum crypto-agility (dual-sign evidence, algorithm agility) | ✅ | every evidence package's SHA-256 hash is HYBRID-signed — classical **Ed25519** + post-quantum **ML-DSA-65** (NIST FIPS 204) — by a crypto-agility layer (`src/crypto.js`) that records the algorithm so verification dispatches on it and schemes rotate without breaking old evidence (SLH-DSA/ML-DSA-87/FN-DSA are a registry change). Signatures are ADDITIVE (outside the hashed content; the digest + ledger anchor are untouched; unsigned evidence stays valid). Wired into incident, playbook-step, and AI-investigation evidence. Public keys served at **`/api/evidence-keys`** (+ `/.well-known/`) so anyone verifies **offline**. Key seam: env-provisioned (`VERIARK_SIGNING_*`, stable identity) or ephemeral demo key, honestly labelled; `bin/gen-signing-keys.js` provisions. Requires Node ≥24.6/OpenSSL ≥3.5 (prod image bumped to `node:24-slim`); degrades to classical-only + says so on an older runtime. UI: "🛡 Post-quantum · ML-DSA-65 ✓" badge + offline-verify. 129 tests. |
| E4 | ITDR (identity threat detection & response), governed-native | ✅ | the **identity plane** is first-class: every detection rule is tagged `plane` (identity/network/data) + `subjectKind` (account/source/host/destination) + a **MITRE ATT&CK** technique; two modern identity detections added — **MFA push-bombing** (T1621) and **privilege escalation / account manipulation** (T1098) — on the existing deterministic correlation engine. An **identity lens** (`GET /api/identities`, `src/itdr.js`) groups identity-plane incidents by subject (account vs credential-source) into ranked per-identity risk (max severity · open/total · threat list w/ technique · last-seen), tenant-scoped, derived from `external_id` (no new column). Governed **response** = the `account_compromise` ITDR playbook (disable → revoke sessions → force reset → re-MFA → notify) — each consequential step runs the SAME gated → anchored → **E3 post-quantum-signed** spine. Operator "🪪 Identity" view + identity chip in the triage queue; honest framing (deterministic correlation, not behavioural ML/UEBA). **Scoped out (named next):** reflexive operator-plane ITDR (watching the SOC's own operators). 137 tests. |
| E5 | CTEM / ASM / continuous exposure & vulnerability management, governed-native | ✅ | a client's **attack surface** as ingested exposures (vendor-neutral — Veriark CONSUMES a scanner's output, does not run one; migration 019 `exposures`, token-authed ingest). **Transparent prioritization** (`src/ctem.js`): exploitability (CISA KEV > FIRST EPSS > CVSS v4.0) × asset criticality × an **active-threat boost** — the governed-native differentiator: an exposure on an asset that is ALSO the target of a LIVE incident floats to #1 (the running SOC informs prioritization; `openIncidentTargets`). Every score shows its "why". Continuous **posture** (open · KEV · under-active-attack · by-severity). Governed **mobilization** = the `exposure_remediation` playbook through the gated → anchored → **E3-signed** spine; audited status workflow (open→remediating→remediated→accepted). Operator "🎯 Exposure" view + posture strip. Honest: consume-not-scan, deterministic scoring, "validation" = live-incident correlation (not pen-test/BAS). 144 tests. |
| E6 | In-app usage metering / billing surface | ⛔ | Raptor governs spend upstream; no in-app SOC billing view |

---

## Build sequence (I drive top-down; founder reorders if wrong)

**Tier 1 — Operability (can't run the service without these):**
1. ~~C5 Incident & SLA-breach alerting~~ ✅ shipped 2026-12-30
2. ~~C6 Client onboarding UI~~ ✅ shipped 2026-12-30
3. ~~C7 Operator action audit (complete + tamper-evident)~~ ✅ shipped 2026-12-30 — **Tier 1 complete**

**Tier 2 — SOC depth (makes the service substantive):**
4. ~~A5 Threat-intel enrichment~~ ✅ shipped 2026-12-30
5. ~~B6 SOAR / governed playbooks~~ ✅ shipped 2026-12-30
6. ~~A4 Detection/correlation rules (SIEM-lite)~~ ✅ shipped 2026-12-30
7. ~~A6 Searchable event/log store~~ ✅ shipped 2026-12-30 — **Tier 2 complete**

**Tier 3 — Reporting & governance surface:** ✅ complete
8. ~~D5 Scheduled exec/posture reporting~~ ✅ shipped 2026-12-30
9. ~~C8 RBAC depth · C9 ticketing/escalation/coverage~~ ✅ shipped 2026-12-30 — **Tier 3 complete**

**Tier 4 — Frontier leapfrog (best-in-class, the differentiation):**
10. ~~B7 Governed agentic SOC~~ ✅ shipped 2026-12-30 — the AI investigates under the gate; it recommends, the human disposes
11. ~~E3 Post-quantum crypto-agility~~ ✅ shipped 2026-12-31 — hybrid Ed25519+ML-DSA-65 signed evidence, offline-verifiable, algorithm-agile
12. ~~E4 ITDR~~ ✅ · ~~E5 CTEM/ASM~~ ✅ shipped 2026-12-31 — **Tier 4 COMPLETE.** All frontier rows (B6 SOAR · B7 agentic SOC · E3 post-quantum · E4 ITDR · E5 CTEM/ASM) now ship.

**Deliberately deferred (named, not dropped):** A3 real containment connectors (vendor-neutral,
customer-driven at engagement time); SLA per-engagement follow-up (partial-contract pinning);
**audit-chain scale** (C7) — the single global advisory lock serializes every audit write and
`verifyAuditChain` loads the whole chain in memory; fine at current operator/client volume, but before
heavy client-portal traffic: stop chaining low-value read events through the global lock and
checkpoint/paginate verification (adversarial A7, non-blocking); **A5 enrichment limits** — IOC
extraction covers IPv4/domain/sha256/md5 (no URL or IPv6 yet), a dotted-quad is inherently ambiguous
with a version string (guarded for the obvious v-prefix/netmask cases), and the provider runs before the
dedup short-circuit so a duplicate-alert burst re-looks-up (a real paid feed would want dedup-first caching);
**B6 playbook follow-ups** — custom per-client playbook authoring (library is code-defined today); an
optional halt-on-failure / dependent-step mode (steps currently continue past a denied/failed step,
honestly surfaced); lead-gating `abort` (any analyst may abort today — it only skips remaining steps, no
execution); **A4 detection scale** — `insertEvents` loops single-row inserts and `runDetection` runs
≈entities×rules serial un-indexed `data->>field` window scans; fine at current volume, but before heavy
event ingest: batch to a multi-row INSERT, add `created_at` to the events index, and cap per-request
entity evaluation (adversarial D6, non-blocking). Detection windows use ingestion time (`created_at`) to
resist observed_at-backdating evasion; a bulk backfill therefore counts as a current burst (visible to
an analyst, acceptable). **A6 event search** shares the same un-indexed `data->>field` / `ILIKE` scan
cost (bounded by limit≤200 + keyset paging, no deep-offset) — the A4 index work covers it.
**D5 report sweep** — `runReportSweep` has no cross-instance advisory lock, so two app instances could
generate a duplicate posture report in the same window (harmless at single-instance scale; add a per-run
lock or in-window dedup before horizontal scaling — adversarial D6, non-blocking).

### Sunset criteria — C8/C9 lasting commitments (migration 016)

Each new structural choice below ships deliberately simple for current scale (single SOC team, a handful
of clients, one shift). Each has a **written, testable condition** that triggers a revisit — when it trips,
the choice is re-opened on the merits, not defended by inertia.

- **`soc_settings` generic key/value table** (on-call pointer today; "extensible" tomorrow). *Sunset when*
  `SELECT count(DISTINCT key) FROM soc_settings > 5`, OR any single key's value needs its own CHECK /
  FK / validation / per-key audit. Trigger ⇒ promote that key out of the KV bag into a typed table. (Guard
  against the KV table quietly becoming a schema-less config dumping ground.)
- **Single global on-call pointer** (one responder for the whole SOC). *Sunset when* the first signed
  engagement carries a dedicated/named-coverage SLA clause, OR a scheduling need arises (>1 concurrent
  shift, or time-of-day/rotation coverage). Trigger ⇒ move to a coverage model (per-client assignment
  and/or a shift schedule) and route by it instead of a single pointer.
- **Escalate-once model** (`incidents.escalated_at` single timestamp; one auto-escalation). *Sunset when*
  telemetry shows an escalated incident still unactioned past 2× SLA (single escalation proved
  insufficient), OR a client SLA requires tiered escalation (L1→L2→manager with timers). Trigger ⇒ replace
  the single timestamp with an escalation-policy table + per-level escalation events.
- **`analyst_scopes` "absence = unscoped = all clients"** (implicit-all default). *Sunset when* a compliance
  requirement mandates least-privilege-by-default (a new analyst must default to zero client visibility),
  OR we onboard an analyst who should see nothing until explicitly granted. Trigger ⇒ flip to an explicit
  allow-list with default-deny (and a migration backfilling existing unscoped analysts to all-current-clients).
- **Flat 4-rung role enum** (`viewer<junior<senior<lead`, severity-ladder RBAC). *Sunset when* a client or
  engagement needs a role the monotonic ladder cannot express (e.g. "approve but never QA", or
  per-capability grants). Trigger ⇒ move to capability-based RBAC (a roles×permissions table) rather than
  widening the enum further.

### Sunset criteria — B7 governed agentic SOC (migration 017)

- **Reasoner stub** (`StubReasoner`, deterministic rule-based "simulated analyst"). *Sunset when*
  `ANTHROPIC_API_KEY` is set in an environment — the live `AnthropicReasoner` replaces it there
  automatically (`makeReasoner`). Testable: `process.env.ANTHROPIC_API_KEY` present ⇒ live. The stub remains
  the honest offline/demo path; it is not removed, it is superseded per-environment.
- **6-call read-tool budget** (`SOC_AGENT_TOOL_BUDGET`, hard ceiling in the Investigator wrapper). *Sunset
  when* telemetry shows investigations hit the budget ceiling in >20% of runs (the agent is being starved)
  OR conclude with `inconclusive` tied to budget-exhaustion >10%. Trigger ⇒ raise the budget and/or add a
  depth-aware budget per tool class; re-measure.
- **Synchronous investigation run** (the POST blocks until the agent finishes; fine at a live model's
  few-second latency with prompt-caching). *Sunset when* p95 investigation latency > 20s or concurrent
  investigations contend. Trigger ⇒ move to an async job (return a run id immediately, stream/poll the
  result) and make the panel's reveal consume the live stream instead of replaying the recorded log.
- **INSERT-only immutable `investigations`** (an analysis is sealed evidence; app role has SELECT/INSERT
  only). *Sunset when* an investigation needs post-hoc human annotation (an analyst appends to the AI's
  finding). Trigger ⇒ keep the AI analysis immutable and add a SEPARATE append-only annotations table
  (mirroring evidence vs case_notes) — never make the analysis itself mutable.
- **In-memory per-operator rate limit on POST /investigations** (`makeRateLimiter`, default 10/60s per
  analyst — bounds aggregate metered model spend; closed the adversarial D7 gap). It is SINGLE-PROCESS.
  *Sunset when* the app scales horizontally (>1 instance) — the per-process Map no longer bounds the fleet.
  Trigger ⇒ move the window to a shared store (the Postgres already in use, or Redis) keyed by analyst, or
  enforce at a gateway. Logged as the known limit of the single-instance control.

### Sunset criteria — E3 post-quantum crypto-agility (migration 018, `src/crypto.js`)

- **ML-DSA-65 as the PQC algorithm** (FIPS 204, NIST category 3). *Sunset when* NIST deprecates/flags FIPS 204,
  OR a client/engagement mandates a different scheme (e.g. SLH-DSA/FIPS 205 for hash-based conservatism, or
  FN-DSA once FIPS 206 finalizes, or ML-DSA-87 for category 5). Trigger ⇒ register the new algorithm in the
  agility layer and sign with it; old evidence still verifies under its own recorded algorithm. (The whole
  point of the layer is that this is a registry change, not a re-architecture.)
- **Hybrid classical+PQC (Ed25519 + ML-DSA-65)** — belt-and-suspenders during the migration era. *Sunset to
  PQC-only* when the ecosystem/NIST declares classical signatures deprecated (CNSA 2.0 timeline, ~2030–2033).
  Trigger ⇒ drop Ed25519 from the signer. *Conversely*, keep hybrid (don't go PQC-only early) while PQC
  implementations are still young — a classical signature is the fallback if an ML-DSA flaw surfaces.
- **Ephemeral demo signing key** (generated each boot when `VERIARK_SIGNING_*` is unset). *Sunset when* a
  durable key is provisioned (env present) — ephemeral keys can't verify evidence across reboots (keyId
  rotates), so they are demo-only. Testable: `process.env.VERIARK_SIGNING_ED25519_PEM` present ⇒ stable.
- **Sign-the-hash, no historical keyset** (verification uses the CURRENT published key; a rotated key yields
  "unverifiable", honestly). *Sunset when* real clients + key rotation make cross-rotation verification
  necessary. Trigger ⇒ publish a keyset HISTORY (keyId → public keys) at `/api/evidence-keys` so evidence
  signed by a retired key still verifies. Noted as a deliberate v1 limit.
- **`node:24-slim` base** (OpenSSL 3.5 for native ML-DSA). *Sunset at* Node 24 EOL → bump to the next LTS
  with OpenSSL ≥3.5. Never downgrade below 24.6 or the signer silently loses PQC (boot-log would say so).
- **SHA-256 content digest** (quantum-safe enough for integrity — Grover leaves ~128-bit preimage). *Sunset
  when* a standard/client requires SHA-384+ or SHA-3 for margin. Trigger ⇒ the `digest()` alg is already
  tagged, so new evidence records the new algorithm; old evidence verifies under `sha-256`.

### Sunset criteria — E4 ITDR (`src/itdr.js`, `src/rules.js`)

- **Deterministic threshold correlation for identity detection** (count/distinct over a window — not UEBA /
  behavioural baselining). *Sunset when* clients need anomaly detection that fixed thresholds can't express
  (e.g. per-user behavioural baselines, peer-group analytics). Trigger ⇒ add a behavioural/UEBA detector as
  a NEW detection source feeding the same governed incident pipeline — never relabel the threshold rules as
  "behavioural" (that's the overclaim the honest-framing line guards against).
- **Plane/identity DERIVED from `external_id`** (no column; the identity lens parses `ruleKey:entity:bucket`).
  *Sunset when* non-detection incidents need identity attribution, or the derivation gets hot at scale.
  Trigger ⇒ persist `plane` + `identity` columns (migration) and index them, rather than parsing on read.
- **Identity lens read-cap (500 rows) + single-process grouping.** *Sunset when* a tenant's identity-plane
  volume exceeds the cap (the lens would silently truncate). Trigger ⇒ push grouping into SQL (GROUP BY the
  parsed subject) with pagination; surface a truncation signal meanwhile.
- **Client-plane ITDR only — reflexive operator-ITDR not yet built** (the governed-native angle: the SOC
  watching its OWN operators' identity plane — impossible-travel / privilege-change / brute-force on operator
  accounts, from the audit log + login throttle + sessions). *Sunset (build it) when* the operator surface
  grows (more analysts / external access) — the signal already exists (audit `role_change`/`operator_login`,
  `loginAttempts`, `analyst_sessions`); it's a focused next increment, deliberately scoped out of E4 v1.
- **Identity response via the shared playbook/act() seam** (vendor-neutral; inert `ProcuredSensor` until an
  IdP connector is wired, like endpoint response). *Sunset when* a real IdP (Okta/Entra) is procured ⇒ wire
  the connector so disable/revoke/reset/step-up hit the live directory; until then it's MockSensor-simulated,
  honestly labelled.

### Sunset criteria — E5 CTEM/ASM (`src/ctem.js`, migration 019)

- **Transparent fixed-weight risk model** (exploitability × criticality + active-boost; KEV>EPSS>CVSS).
  *Sunset when* a client needs custom weighting (e.g. business-context risk, their own asset-value model).
  Trigger ⇒ make the weights/formula a per-client config consumed by `scoreExposure`, keeping the "why"
  transparency. Never make the score a black box (that's the overclaim the honest-framing line guards).
- **Ingest-only (consume the client's scanner); no scanner run by Veriark.** *Sunset when* a scanner/ASM
  tool is procured ⇒ wire a connector (like `ProcuredSensor`) that pulls findings; until then exposures are
  POSTed by the client's tool, honestly labelled "we don't run a scanner".
- **Exact-string asset↔incident correlation** (`exposure.asset === incident.target`). *Sunset when* assets
  need identity resolution (hostname vs IP vs FQDN aliasing) — exact match misses an exposure on `web-01`
  when the incident names its IP. Trigger ⇒ an asset-identity graph that reconciles aliases; noted as the v1
  limitation. (A missed correlation only *under*-prioritizes — it never fabricates an active-threat.)
- **"Validation" = live-incident correlation only** (NOT pen-test / breach-and-attack-simulation). The CTEM
  Validation stage is partially covered: an active incident is real exploitation evidence, but we don't
  actively test exploitability. *Sunset (deepen it) when* a BAS/validation tool is wired. Named, not claimed.
- **Status workflow is audited operator state, not a gated asset action** (the asset-touching fix is the
  gated `exposure_remediation` playbook). *Sunset when* status changes need to drive external ticketing/SLA.
- **Derived/ingested assets, no persisted asset graph.** *Sunset at scale* ⇒ a first-class `assets` table
  with ownership/criticality lifecycle, rather than per-exposure asset fields.
