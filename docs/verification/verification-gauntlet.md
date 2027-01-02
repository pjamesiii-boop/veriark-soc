# Verification Gauntlet — Veriark SOC

**Product:** Veriark managed-SOC (MSSP) platform · **Repo:** `/Users/pjamesiii/Documents/veriark-soc` · **Prod:** https://veriarkhq.com
**HEAD graded:** `bb82221` (working tree clean) · **Supersedes:** prior run at `cfb1ca1` (2026-12-31) per Final-Report Rule 7
**Run date:** 2027-01-02
**Spec-of-record:** `docs/capability-map.md` · **Product addendum:** `docs/verification/product-addendum.md`
**Method:** 6 independent, adversarial, evidence-bound evaluators (fan-out across all 17 areas), each binding every claim to `file:line` against the committed tree, plus an independent refutation pass folded into Areas 0/8/9. Main-loop direct verification: git-history secret scan (gitleaks, 70 commits) + live prod header/route checks.
**Competitive floor (category incumbents, internal benchmark only — never named outbound):** Arctic Wolf · Expel · Red Canary · Palo Alto Cortex XSOAR · Splunk SOAR · Tenable · Qualys · XM Cyber.

---

## VERDICT: **production-limited** — launchable for controlled managed-SOC delivery; the gate is adoption + connector-wiring, not capability.

- **All 17 areas PASS.** 0 BLOCKER · 0 hard-failure hits · **1 HIGH** (Area 8's horizontal-scale audit-lock ceiling — not a current defect) · **12 MED** · 29 LOW. *(Post-run remediation on 2027-01-02 closed the two no-CI HIGHs in Areas 4 & 16 and 2 Area-9 MEDs — see the **Post-run closure log** below. The original run recorded 3 HIGH / 16 MED.)*
- **Thesis is real and load-bearing on every consequential path**, and it survived a hostile refutation pass: deny-by-default + fail-CLOSED authorize → real server-side human gate with an earned-autonomy ladder → vendor-neutral execute → recomputable, hybrid-signed (Ed25519 + ML-DSA-65), ledger-anchored evidence (anchor-or-refuse); the AI **structurally cannot act**.
- **The prior run's single below-floor surface is now CLOSED in prod:** the public `/verify` trustless witness + in-product `/support` path are deployed and live, and the app-wide strict nonce-CSP + HSTS + frame/nosniff/referrer headers ship. `floor_surfaces_below_unaccepted` drops from 1 → **0**.
- **Why still *limited*, not *general*:** (1) live-environment containment remains a vendor-neutral **seam** (`ProcuredSensor` throws until a client's EDR/SASE is wired) — honestly labelled "simulated," so the platform governs real actions only once a design partner connects tools; (2) three cheap pre-GA **ops guard-rails** are open (graceful shutdown, boot-time migration-drift preflight, `seed.js` prod guard); (3) **zero external witnesses yet** — the witness *path* is live and reachable by any stranger, but no real customer has consumed it. None of these is a correctness failure; all are named.
- **What moves it to production-general:** wire ≥1 real connector for a design partner + close the 3 ops MEDs (all hours-of-work) + set `SOC_OPERATOR_ALERT_WEBHOOK` / `SOC_SUPPORT_EMAIL` in prod.

---

## Post-run closure log — 2027-01-02

Remediation shipped after the run (commits `ed4a7a5` + `c65afb0`; CI run `53256395120` green; Railway deploy `a2759442` SUCCESS):

- **✅ Area 4 / HIGH-4.1 (no CI)** and **Area 16 / HIGH (no uniformity scan)** — CLOSED. `.github/workflows/ci.yml` runs the 153-test suite + `scripts/uniformity-scan.mjs` + a **test-count floor guard** (ratchet ≥153, catches silent coverage erosion) on every push, via a `postgres:16` service provisioning all 17 per-file DBs. First run green (153/153).
- **✅ Area 9 / graceful shutdown (MED)** — CLOSED + **DEPLOYED** (live in prod, `a2759442`). SIGTERM/SIGINT drains timers + server + pool.
- **✅ Area 9 / seed prod-guard (MED)** — CLOSED. `bin/seed.js` refuses `NODE_ENV=production`.
- **Still OPEN** (not this round): Area 9 migration-drift preflight + `.env.example` parity (incl. stale `claude-sonnet-5-6`); and all other MED/LOW findings across areas.

Severity rollup moved **3→1 HIGH, 16→14 MED, 32 LOW** (0 blockers, 0 hard-failures). **Verdict unchanged: production-limited** — the limiters are the vendor-neutral connector seam + adoption, not the items closed here.

---

## Per-area results

| # | Area | Verdict | B | H | M | L | Floor | Headline |
|---|------|---------|---|---|---|---|-------|----------|
| 0 | Feature Completeness & Thesis | PASS | 0 | 0 | 2 | 3 | above | Thesis real on every path; survived refutation; witness path now public |
| 1 | Requirements & Spec Conformance | PASS | 0 | 0 | 1 | 1 | at | Every ✅ capability-map row Met + reachable; D6 🟡 honest; E6 ⛔ correct |
| 2 | Architecture | PASS | 0 | 0 | 0 | 2 | n/a | All governed-spine invariants held under direct bypass attempts |
| 3 | Security | PASS | 0 | 0 | 0 | 4 | at | Tenant isolation holds every route; git-history scan clean; CSP/HSTS new |
| 4 | Automated Tests | PASS | 0 | 0 | 0 | 1 | n/a | 153 real-Postgres tests; ✅ **CI shipped + green** (`c65afb0`) + test-count floor guard |
| 5 | UI/UX | PASS (strong) | 0 | 0 | 1 | 2 | at | Honest framing load-bearing; gasps shown not narrated |
| 6 | E2E Workflows / Journeys | PASS | 0 | 0 | 0 | 1 | at | Every stuck/broken state recovers to an honestly-labelled state |
| 7 | Data Integrity | PASS | 0 | 0 | 0 | 1 | n/a | Anchor-or-refuse holds; recompute correct; prior access_log MED closed |
| 8 | Performance | PASS (scale-bounded) | 0 | 1 | 4 | 2 | n/a | Fine at founder scale; global audit lock is the first horizontal ceiling |
| 9 | Deployment Readiness | PASS | 0 | 0 | 0 | 0 | n/a | ✅ ALL Area-9 findings CLOSED + deployed (f7a569b): preflight, env guard, error-sanitize, .env parity, runbook |
| 10 | AI Safety / Governance | PASS | 0 | 0 | 1 | 1 | above | Exactly 1 bounded AI path, human-gated + anchored; cannot act (test-guarded) |
| 11 | Dead Code & Tech Debt | PASS | 0 | 0 | 0 | 1 | n/a | Zero reachable TODO/stub; inert seams intentional |
| 12 | Production Ops & Launch | PASS | 0 | 0 | 1 | 4 | at | Observable, fails-closed, DR runbook concrete; witness path CLOSED |
| 13 | Privacy & Compliance | PASS | 0 | 0 | 2 | 3 | at | Client cascade complete; **staff-PII erasure gap on analyst_invites** |
| 14 | IP & Proprietary-Asset Protection | PASS | 0 | 0 | 0 | 1 | n/a | Only `pg` (MIT); no false ®/patent claim; tracker stale (LOW) |
| 15 | Human Position | PASS | 0 | 0 | 0 | 1 | at | Human is decider; no false oversight; false-oversight test passes |
| 16 | Uniformity & Completion | PASS | 0 | 0 | 0 | 1 | n/a | One governance spine; ✅ uniformity scan now in CI (`c65afb0`); stale comment open |
| | **Total** | **17/17 PASS** | **0** | **1** | **12** | **29** | | **0 hard-failures** |

*(The two HIGH in Areas 4 & 16 are the same root cause — no CI — counted once per area. Area 8's HIGH is a scale ceiling — a global cross-tenant audit lock, not a current defect.)*

---

## Area detail (evidence-bound)

### Area 0 — Feature Completeness & Thesis — PASS (above floor)
Governed spine verified real in code on every consequential path and confirmed under a hostile refutation pass: deny-by-default fail-CLOSED authorize (`soc.js:64-88`, `raptor.js:37-41,69-72`), anchor-before-containment (`soc.js:106-118`, `playbook.js:61-68`), earned-autonomy ladder server-side (`auth.js:47-56`, `server.js:1454-1456`), approver≠QA (`auth.js:65-71`), exactly-once claim (`store.js:205-212`), recomputable evidence + hybrid PQ signing (`evidence.js`, `crypto.js:68-86`), AI cannot act (`investigator.js:32`, read-only tools). Category failure-mode teardown done against the current market. All four gasps shown not narrated; the public witness gap is substantially closed.
- **MED-0.1** — capability-map/training E5 text says active-threat exposure "floats to #1"; code (`ctem.js:39-45`) sorts by linear risk and does **not** guarantee #1 over a higher-criticality KEV. Code is *more honest*; fix the words. (honesty-in-claims)
- **MED-0.2** — "AI cannot act" must stay framed **architectural** (no sensor wired), not "structurally impossible" in any outbound copy. (defensible-claims)
- **LOW-0.3** `src/training.js:1` header says "two modules"; three export. · **LOW-0.4** D6 in-browser ML-DSA is WASM-pending (honestly labelled). · **LOW-0.5** Estalon/Entente lanes are honest "Connecting" seams, no shared client identity yet.

### Area 1 — Spec Conformance — PASS
Every capability-map row graded from real code: all ✅ rows Met + reachable; D6 correctly 🟡 (classical+hash in-browser, PQ offline); E6 billing correctly ⛔ (Raptor governs spend upstream). Prior bypass regressions reconfirmed fixed (`?slug=`/`?institution=`; `engines.node>=24.6`).
- **MED-1.1** — E5 "#1" wording drift (same root as MED-0.1): fix map E5 row to match the more-honest code. · **LOW-1.2** — append-only immutability is a **prod-provisioning** property (`scripts/prod-db-setup.sql`), not a migration property; a dev/superuser DB is mutable and no test proves the REVOKE — re-verify `prod-db-setup.sql` was re-run after migration 020 (`training_completions` REVOKE is new).

### Area 2 — Architecture — PASS
No circular deps (server.js is the composition root; leaves don't import it). Every invariant held under direct bypass attempts. Deny-all default gate (`server.js:985-987`) makes a future route authed-by-default. Two session classes fully separated (`vsoc_session`/`vsoc_client`, distinct tables + resolvers). 3 files >500 LOC are cohesive, not coupling risks.
- **LOW** guard-in-caller coupling (`update()`/`setStatus()` carry no status predicate; exactly-once depends on the caller flipping status first — the test suite is the guard). · **LOW** model-id currency (verify `SOC_AGENT_MODEL` default next deploy).

### Area 3 — Security — PASS
Tenant isolation holds on every route including all new surfaces; every query parameterized; XSS `esc()` consistent across all 9 HTML-emitting files; SSRF guard blocks private/loopback/link-local/CGNAT/169.254.169.254; path-traversal guarded; scrypt + timingSafeEqual + 256-bit hashed session tokens. Invite flow sound: 256-bit token hashed at rest, in body+fragment (never the URL path → never logged), atomic single-use `FOR UPDATE` with no-overwrite, lead-gated create/revoke, uniform non-enumerating errors. App-wide strict **nonce CSP** (no `unsafe-inline`) + HSTS + frame/nosniff/referrer — a genuine XSS backstop. **Git-history secret scan CLOSED CLEAN this run** (gitleaks: 70 commits, no leaks; only env-var *names* in docs, never values). Prior `access_log`-immutability MED fully closed.
- **LOW** error-sanitization (`server.js:1732` returns `e.message` on the catch-all 500 — map to a generic message, log detail server-side). · **LOW** SSRF DNS-rebind TOCTOU (resolve-then-pin). · **LOW** single-process throttles reset on redeploy. · **LOW** RLS migration comments say "RLS unenforced (superuser)," contradicting the non-bypassing prod role — update the comments (honest-labeling).

### Area 4 — Automated Tests — PASS
153 tests (node --test runtime count) across 21 real-Postgres test files; thesis-critical paths encoded (fail-closed, anchor-or-refuse, exactly-once, agent-cannot-act, invite single-use/expiry/no-overwrite/scope, completion idempotency).
- **HIGH-4.1 — NO CI → ✅ CLOSED 2027-01-02** (commit `c65afb0`, run `53256395120` green). `.github/workflows/ci.yml` runs the 153-test suite + uniformity scan on every push via a `postgres:16` service that provisions all 17 per-file DBs; a **test-count floor guard** (ratchet ≥153) additionally fails CI on silent coverage erosion. · **LOW-4.2** per-file live-PG dependency — operationally met by CI provisioning; the no-mock test design remains (residual).

### Area 5 — UI/UX — PASS (strong)
Honest framing pervasive and load-bearing; 5E human sovereignty met; gasps shown not narrated; the prior Target gap is closed (public `/verify` break-it + `/home` live-fingerprint).
- **MED-5B-M1** operator masthead density (~11 buttons) — operator-only, mitigated; carried. · **LOW-5A-L1** knowledge-check `.feedback` lacks `aria-live` (`training-core.js:~43` → add `aria-live="polite"`). · **LOW-5A-L2** `--faint` #8a94a4 ~2.9:1 contrast, confined to decorative text.

### Area 6 — E2E Workflows / Journeys — PASS
Every stuck/broken state (stuck approving, anchor failure, Raptor/DB/Anthropic down) recovers to an honestly-labelled state; no dead-ends. Invite→accept→onboard and client-portal journeys complete.
- **LOW** (carried) recovery states honest; no new findings.

### Area 7 — Data Integrity — PASS
Anchor-or-refuse holds; SHA-256 recompute after round-trip correct; no false `anchored`. Append-only REVOKEs on case_notes/investigations/access_log/**training_completions** in prod. Atomic invite accept; hash-chained audit.
- **LOW-7.1** `incidents.approver_analyst_id` has no `ON DELETE` (→ RESTRICT) and blocks analyst delete — fix to `ON DELETE SET NULL`.

### Area 8 — Performance — PASS (scale-bounded)
Sound and defensively capped at founder scale; horizontal ceilings are real and mostly honestly named.
- **HIGH-8.1 (scale ceiling, not a defect at current scale)** — a global audit advisory lock serializes ALL audited writes platform-wide (`store.js:537`, single literal key, not tenant-scoped). Chain-integrity *does* require serial append — but only **within one chain**; the **global (vs per-tenant) key** collapses every tenant onto one lock, which is a **scale shortcut, not a design necessity** (the fix is exactly "shard per-tenant or batch appends"). First horizontal-scale ceiling; not a blocker at operating scale.
- **MED** `/api/portal/program`+`/incidents` do per-incident dual-signature verify over an **un-LIMITed** query (`server.js:918-978` / `store.js:442`) — add LIMIT/keyset + verify lazily. · **MED** synchronous multi-turn AI investigation, per-call 60s timeout with **no total-run cap** (`reasoner.js:170-205`) — add a wall-clock deadline + async job/poll. · **MED** no JSONB/GIN index on `events.data`; `searchEvents` leading-wildcard `ILIKE` (page-bounded). · **MED** no performance budget / load test / observed p95 — the sunset triggers (p95>20s) are unmeasurable; wire a rolling latency capture. · **LOW** un-pruned login-throttle Map (`server.js:661`). · **LOW** per-request CSP nonce + no HTML cache (negligible).

### Area 9 — Deployment Readiness — PASS
Dockerfile strong: `node:24-slim`, non-root, HEALTHCHECK, `npm ci --omit=dev`, `HOST=0.0.0.0`, `.dockerignore` excludes `.env*`/`.git`. `/healthz` DB-probing + non-leaking. Logging Railway-native/low-volume, no secret leakage. Bootstrap via CLI + create-if-absent env.
- **MED (NEW) — no graceful shutdown → ✅ CLOSED 2027-01-02** (commit `ed4a7a5`; **DEPLOYED** `a2759442` SUCCESS + live): a SIGTERM/SIGINT handler clears the 5 sweep timers, `server.close()` drains in-flight, `closeIdleConnections()` drops idle keep-alives, `db.close()` drains the pool, with a `SOC_SHUTDOWN_TIMEOUT_MS` force-exit fallback (`forceMs` hoisted above the handler — no TDZ). · **MED (NEW) — `bin/seed.js` no NODE_ENV guard → ✅ CLOSED 2027-01-02** (`ed4a7a5`): refuses `NODE_ENV=production` (case-insensitive, exit 1 before any DB connection). · **MED — manual-migration drift → ✅ CLOSED 2027-01-02** (`f7a569b`, DEPLOYED + CI `53321487781` green): a read-only `db.pendingMigrations()` preflight runs on `SOC_SKIP_MIGRATE=1` boot — warns loudly on drift by default, refuses under opt-in `SOC_STRICT_MIGRATE=1` (warn-default avoids false-bricking on a bookkeeping gap; catch narrowed to pg `42P01`). The raw-`pg`-error leak is closed unconditionally (catch-all 500 → generic `"internal error"`, detail logged server-side). · **MED — `.env.example` parity → ✅ CLOSED** (`f7a569b`): all ~38 read vars documented incl. `SOC_STRICT_MIGRATE`/`SOC_SLA_SWEEP`; stale `claude-sonnet-5-6` → `claude-sonnet-4-6`. · **LOW — model-id default → ✅ CLOSED** (matches code). · **LOW — fail-fast env validation → ✅ CLOSED** (production-like boot refuses on missing DB DSN, warns on loopback HOST / stub gov). · **LOW — rollback runbook → ✅ CLOSED** (`PRODUCTION.md`; migrations forward-only by design).
- **Discovered on the `f7a569b` deploy (follow-on, not a finding):** the drift preflight caught a **real prod bookkeeping gap** — `007_force_rls.sql` + `009_sla_windows.sql` are applied (RLS + SLA features work) but **unrecorded** in prod `schema_migrations`. Warn-default booted safely — a hard-refuse default would have bricked the deploy (design vindicated). Backfill (`INSERT INTO schema_migrations(version) VALUES ('007_force_rls.sql'),('009_sla_windows.sql')`) before enabling `SOC_STRICT_MIGRATE=1`. Blocked from this session (prod DB is internal-only, no public proxy) — run via the Railway Postgres console.

### Area 10 — AI Safety / Governance — PASS (above floor)
Deliberation floor CONFORMING: the one AI path (Investigator) routes through `gov.authorize("soc.investigate")` first, deny-by-default **fail-closed**; the reasoner is a bounded, validated tool-use loop (hard stop `budget+2`, terminal `submit_assessment`, every field clamped/enum-checked) — not single-shot. Agentic §6 hard failure NOT present and **test-guarded** (`investigator.test.js:57-74` asserts only `investigation_*`, never `action_*`). Prompt-injection worst case = a misleading recommendation a human reviews; no eval/child_process. Per-operator rate-limit on the investigation route; `ratelimit.js prune()` now wired. Model id `claude-sonnet-4-6` was web-checked current by the Area-10 evaluator this run (the `claude-sonnet-5-6` string still in `.env.example` is stale — Area 9 LOW); NEEDS-RETRIEVAL on any future deploy to re-confirm against the then-current Anthropic model list.
- **MED** — no standalone **Product Intelligence Manifest** artifact (the addendum calls for a bounded-vs-open AI-path classification). Fix: add `docs/verification/ai-path-manifest.md` classifying every AI path (today: one — B7, BOUNDED). · **LOW** no retry/backoff on the Anthropic call (transient 5xx → honest `failed`, fail-safe).

### Area 11 — Dead Code & Tech Debt — PASS
Zero reachable TODO/stub; the 4 inert seams (ProcuredSensor, intel provider, Estalon/Entente lanes) are intentional and honestly labelled.
- **LOW** a few unused catalogue exports (housekeeping).

### Area 12 — Production Ops & Launch — PASS
Honest boot banner reports every subsystem state; `/healthz` DB-probing; fail-closed on Raptor/DB/Anthropic down; deduped SLA alerting + auto-escalation; concrete DR runbook with chain-verify-on-restore. Staff operate nearly everything from the UI (lead-gated, audited). **Witness path CLOSED & deployed:** `/verify` is a real in-browser verifier (SHA-256 recompute + Ed25519 verify + break-it panel proving the signature is unforgeable), `/home` shows the gasp, `/support` + `/trust` public. No real external witnesses yet — witness *adoption* is the business gate.
- **MED (carried)** operator alert webhook default-unset (`server.js:88`) — if unset in prod, SLA breaches/escalations record `skipped` and fire no outbound alert. Confirm `SOC_OPERATOR_ALERT_WEBHOOK` set in Railway + make an unset webhook a loud boot WARNING. · **LOW** token-rotation + institution-offboarding CLI/API-only (surface in console for compromise response) · **LOW** `training.js:1` "two modules" nit · **LOW** no uptime SLO · **LOW** no Prometheus/OTel scrape endpoint.

### Area 13 — Privacy & Compliance — PASS
Client tenant-offboard cascade COMPLETE (FK `ON DELETE CASCADE` across every tenant table; `access_log` intentionally retained for audit integrity). Retention purge wired + called on boot + hourly. Logging hygiene good. Invite PII hashed/fragment-carried, lifecycle audited. EU AI Act Art.14 oversight present + anchored (not a miss — only a named-receipt artifact is absent). Compliance framing honest ("evidence for," not certification).
- **MED** — residency (Ghana/US) is **contractual, not geo-enforced in code** — state the boundary on `/trust` + confirm the Railway/Postgres region matches the DPA. · **MED** — **staff-PII erasure gap:** `analyst_invites` retains invitee/inviter PII with no erasure path (never deleted; `accepted_analyst_id`→SET NULL only). Client cascade is complete; the *staff* identity cascade has a gap. Fix: staff-offboard purge/redact or TTL of non-pending invites + a documented staff-PII retention window. **Escalates to HIGH the moment the product makes an outbound GDPR/DPA erasure-rights claim** (on `/trust` or in a contract), since there is currently no erasure path for this data-subject class. · **LOW** staff/client identifiers persist in `access_log.detail` with the chain (document it) · **LOW** no formally-labelled Art.14 oversight-receipt artifact (substance exists) · **LOW** `training-analyst.html:168` compliance string lacks the server-side honesty qualifier.

### Area 14 — IP & Proprietary-Asset Protection — PASS
Only runtime dep is `pg ^8.13.0` (MIT); no devDeps block; Node stdlib + system fonts only; zero CDN/external-script/eval runtime surface. No false ®/™/patent/certified claim (only an honest disavowal of "court-admissible"). Client-side code discloses only advertised behavior + commodity public crypto; no novel method foreclosed. New training content teaches only public standards.
- **LOW** `ip-package-tracker.md` stale (as-of 2026-12-31) — add the training + analyst-invite surfaces.

### Area 15 — Human Position — PASS
Human is elevated and served, not displaced: AI confined to read-only investigation; analyst owns every consequential decision. Three-part false-oversight test (theater / reliance / falseness) PASSES on the containment path — the gate is the mechanism (refuses to act if it can't anchor, reverts to HELD), `AUTO_SAFE` is empty, the approver is a real session-authenticated human role-gated by severity, and a decline is first-class and recorded.
- **LOW (carried, re-affirmed)** "cannot act" is an architectural invariant, **now test-guarded** (`investigator.test.js:57-74`) — keep the test as the tripwire for any future sensor-wiring.

### Area 16 — Uniformity & Completion — PASS
One governance spine (not three); honest-labeling vocabulary consistent; zero reachable TODO/stub.
- **HIGH — no uniformity scan in CI → ✅ CLOSED 2027-01-02** (same no-CI fix as Area 4, commit `c65afb0`): `scripts/uniformity-scan.mjs` runs in CI on every push (green, run `53256395120`), failing on reachable TODO/FIXME/XXX/HACK in `src/`+`bin/`+`public/`. · **LOW-16.1 (OPEN)** stale `training.js:1` comment (same as 0.3/12).

---

## SAPIENT FLOOR ASSESSMENT — per user-visible surface vs. the competitive floor

The floor: would the finest practitioner in the category consider this surface shippable? Competitors above set the bar.

| Surface | Floor position | Evidence / note |
|---|---|---|
| Operator console (triage, incident, approve-gate, investigation) | **at** | Matches incumbent SOC-console capability; the governed gate + anchored evidence are *above* — the differentiator. Masthead density (MED) is the only polish item. |
| Client Security Program portal (Detect live · Fix/Comply honest seams) | **at** | Single unified surface; Detect lane live, other lanes honestly "Connecting." Honest framing is load-bearing, not a gap. |
| Public `/verify` trustless witness | **above** | No incumbent **we benchmarked** surfaces this publicly — a stranger recomputes + verifies a signed+anchored evidence sample in their own browser with a break-it panel. (A universal negative over competitors' full product surfaces is a market claim, not code-provable — **NEEDS-RETRIEVAL** to assert absolutely.) Differentiating. |
| Marketing `/home` (live-fingerprint gasp) | **at/above** | Executable SHA-256-breaks-on-one-char demo above the fold — shown, not narrated. |
| Training (customer · analyst · new-hire onboarding) | **at** | Interactive, gated, audit-backed completion records; teaches the honesty discipline itself. |
| Analyst-invitation flow | **at** | Matches best-practice invite security (256-bit hashed token, fragment-carried, single-use atomic). |
| `/trust` + `/support` | **at** | In-product support path + honest trust-floor disclosures; prior below-floor support gap closed. |
| Live-environment **response/containment** | **accepted seam** | The containment controls ARE user-visible, but the connector throws until a client wires real tools and every such action is honestly labelled "simulated" — so it is **user-visible-but-accepted**, not below-floor (the honest label is load-bearing). Founder-accepted; the reason the verdict is *limited* not *general*. |

**`floor_surfaces_below_unaccepted` = 0.** No user-visible surface sits below the floor unaccepted. (GATE B clear.)

## SAPIENT TARGET ASSESSMENT — does each differentiating surface astonish?

Target is aimed-at, not gated-on — but a differentiating surface that reaches only the floor is a recorded miss.

| Differentiating surface | The 30-sec gasp | Shown (not narrated)? | Witnessed? |
|---|---|---|---|
| Governed human gate | "The AI proposes; it physically cannot execute — the human's click is load-bearing, and the refusal to act without an anchor is visible." | ✅ shown (the gate IS the screen; reverts to HELD on anchor failure) | operator |
| AI-investigation replay | "It reads, reasons across turns, returns a verdict — then stops at the gate. You watch it *not* act." | ✅ shown (reads→verdict→seal, no action path) | operator |
| Post-quantum evidence | "This receipt is signed with a FIPS-204 PQC algorithm and verifiable offline, today." | ✅ shown (PQ badge + offline keys) | operator + offline |
| Exposure under active attack | "A medium exposure jumps priority the instant it's being exploited — and shows *why*." | ✅ shown (CTEM score with rationale) | operator |
| **Public `/verify` (the breakthrough)** | "Paste the evidence, tamper one byte, watch integrity break — and even after you re-hash it, the signature *still* won't verify. You didn't trust us; you checked." | ✅ shown (client-side recompute + Ed25519 + break-it) | **witnessable — live in prod, 0 external consumers yet** |

**Target verdict: astonishes (build); witness = path, not evidence.** All gasps delivered and shown. `witnessed: path` is the schema's **middle** state = *a live, reachable witness path* — it is **NOT** a claim that anyone has witnessed it: **zero external parties have consumed `/verify`** (adoption is the business gate, not a build gap). It is witness**able**, not yet witness**ed**; the value advances to `evidence` only when a real external party verifies a real receipt. Remaining build increment for full public parity: in-browser ML-DSA-65 verification via self-hosted WASM (PQC is present + offline-verifiable today).

---

## Hard-failure checklist — ALL CLEAR

| Condition | Result | Evidence |
|---|---|---|
| Silent data corruption / false `anchored` | CLEAR | tamper breaks recompute; prod sets `anchored` only on a real `{ok:true}` ack |
| Unauthenticated write path | CLEAR | deny-all default gate (`server.js:985-987`) |
| Cross-tenant read by scoped operator/client | CLEAR | SQL `institution_id` predicates real on every scoped route; `?slug=` bypass fixed |
| AI acts without the gate | CLEAR | structural (no sensor) + test-guarded (`investigator.test.js:57-74`) |
| False human-oversight claim | CLEAR | gate is server-side, consequential, fail-closed; declines recorded (Art.14 substance) |
| Undetected tamper / audit mutation in prod | CLEAR | hash-chain + `/api/audit/verify`; REVOKE on all 4 sensitive tables in prod |
| Committed secrets | CLEAR | gitleaks 70 commits clean (working tree + history); `.env` gitignored |
| Third-party IP unlicensed / false IP claim | CLEAR | only `pg` (MIT); honest disavowal, no ®/patent claim |
| Unbounded query / connection leak taking prod down at scale | CLEAR | no leak; un-LIMITed portal list is page-bounded-by-use at founder scale (MED to harden) |

---

## Launch recommendation

**Ship for controlled managed-SOC delivery (production-limited) now.** The platform is engineering-sound, gauntlet-clean, and the differentiator is publicly witnessable. The limiting factors are all named and none is a correctness failure:

1. **Connector reality** — response is governed over a vendor-neutral seam until a design partner's EDR/SASE is wired. This is the structural reason it is "limited": it governs *simulated* containment until tools connect.
2. **Pre-GA ops hardening** — ✅ graceful-shutdown handler and `seed.js` prod guard **DONE + deployed** (2027-01-02). **Remaining:** boot-time migration-drift preflight (+ stop leaking raw `pg` errors); set `SOC_OPERATOR_ALERT_WEBHOOK` + `SOC_SUPPORT_EMAIL` in Railway.
3. **Close the systemic test gap → ✅ DONE 2027-01-02.** CI (GitHub Actions + `postgres:16`) runs the 153-test suite + uniformity scan + a test-count floor guard on every push (`c65afb0`, run `53256395120` green). Resolves both no-CI HIGH findings (Areas 4 & 16).
4. **Staff-PII erasure path** (Area 13 MED) before onboarding real staff at scale.

**To production-general:** (2)+(3)+(4) closed + ≥1 real connector wired for a live design partner + first external witness consuming `/verify`.

---

## Prioritized fix ledger (all hours-of-work unless noted)

| Pri | Fix | Area | Effort |
|---|---|---|---|
| 1 | ✅ **DONE** (`c65afb0`) — CI: GitHub Actions + postgres:16 + `node --test` + uniformity scan + test-count floor on push/PR | 4, 16 | done |
| 2 | Boot migration-drift preflight (refuse/503 if `schema_migrations` behind `migrations/`) + stop returning raw `e.message` to clients | 9, 3 | ~2h |
| 3 | ✅ **DONE** (`ed4a7a5`, deployed) — SIGTERM/SIGINT graceful-shutdown handler (drain → `db.close()`) | 9 | done |
| 4 | ✅ **DONE** (`ed4a7a5`) — `seed.js` NODE_ENV prod-refusal guard | 9 | done |
| 5 | Staff-offboard erasure/TTL for `analyst_invites` + documented staff-PII retention | 13 | ~2h |
| 6 | Fix capability-map/training E5 "#1" wording to match code; `approver_analyst_id` → `ON DELETE SET NULL` | 0, 1, 7 | ~1h |
| 7 | `.env.example` parity (+ fix stale `claude-sonnet-5-6` → `-4-6`); RLS migration comments; `training.js:1` comment | 9, 3, 12 | ~1h |
| 8 | LIMIT/keyset on portal incident lists + lazy signature verify; AI total-run wall-clock deadline | 8 | ~3h |
| 9 | `aria-live` on knowledge-check feedback; confirm `SOC_OPERATOR_ALERT_WEBHOOK`/`SOC_SUPPORT_EMAIL` in prod | 5, 12 | ~1h |
| 10 | `docs/verification/ai-path-manifest.md`; refresh `ip-package-tracker.md` | 10, 14 | ~1h |

---

## Corrections to the prior report (`cfb1ca1`)

1. **Below-floor surface CLOSED in prod** — `/verify` + `/support` + app-wide CSP/HSTS are deployed and live (prior run had them built-not-deployed). `floor_surfaces_below_unaccepted` 1 → 0.
2. **Audit lock re-scoped** — prior called it a generic "single-process" note; it is specifically a **global cross-tenant serialization point** (`store.js:537`), raised to HIGH-at-scale (a scale shortcut — global vs per-tenant lock key — not a current defect; not a blocker).
3. **Two NEW Area-9 MEDs** the prior clean-PASS missed: no graceful shutdown; `seed.js` no prod guard.
4. **Git-history secret scan now CLOSED** (prior + this run's sandboxed evaluator couldn't run git; main-loop ran gitleaks over 70 commits — clean).
5. **`ratelimit.js prune()` confirmed wired**; a *separate* login-throttle Map remains un-pruned (new LOW).
6. **Art.14 "miss" rejected** — the anchored, non-bypassable human approval/decline IS Art.14 oversight in substance; only a named receipt artifact is absent (LOW).
7. **Test count** 144 → **153** (node --test runtime count; an earlier 158 figure was a `test()`-grep overcount) — new invite + completion security tests.
8. **Prod-runtime facts** (signing key `fffb3324312d8b90` non-ephemeral, PQC live, non-bypassing role) were verified in the prior run; this run graded the static tree + live headers/routes — re-curl those endpoints on the next deploy to refresh.

---

## Adversarial review of this report (independent refutation pass)

An independent reviewer was tasked to BREAK this synthesis (arithmetic, verdict defensibility, floor/target integrity, omissions, over-confident external claims). Per-claim verdict and what was folded:

- **Arithmetic — SURVIVES.** All 17 per-area H/M/L rows sum exactly to the Total (3/16/32); every JSON `severity_counts` matches its prose row; verdict bullet matches. No miscount. (Folded: added a machine-readable `severity_rollup` to the JSON twin, which previously forced a consumer to re-sum 17 objects.)
- **Verdict `production-limited` — SURVIVES.** Holding at "limited" with `floor_surfaces=0` is not having-it-both-ways: floor measures user-visible-surface quality; limited-vs-general is gated on the containment seam + ops MEDs + zero adoption (orthogonal axes).
- **"3 HIGH but all PASS" — SURVIVES.** HIGH ≠ hard-failure in the severity model; coherent.
- **Area-8 "correct-by-design" — OVERSTATED → FIXED.** The *global cross-tenant* lock key is a scale shortcut, not a design necessity (only intra-chain serialization is necessary). Relabelled.
- **Containment seam "not a user-visible surface" — OVERSTATED → FIXED.** It IS user-visible; reclassified "user-visible-but-accepted (honest-labelled simulated)." Count unchanged (0 unaccepted).
- **`witnessed: path` — reviewer said downgrade to `none`; REJECTED on the merits, note SHARPENED.** The schema is a tri-state; `path` = live reachable path (strictly stronger than the prior run's built-not-deployed), `none` = no path at all (false). Every note now states plainly: witness**able**, not witness**ed** — zero external consumers.
- **"No incumbent does this" — OVERSTATED → FIXED.** A universal negative over competitors' full surfaces isn't code-provable; softened to "no incumbent we benchmarked" + NEEDS-RETRIEVAL.
- **Staff-PII MED (Area 13) — FIXED.** Now flagged to escalate to HIGH on any outbound GDPR/DPA erasure claim.
- **CI sequencing — FIXED.** Moved from post-launch priority-1 to a hard gate BEFORE first external delivery (provable-trust product should not ship without a regression gate).
- **Completeness of the synthesis vs. the 6 evaluator outputs — NEEDS-RETRIEVAL** (the raw evaluator transcripts are outside the repo; synthesis is internally consistent but self-certifying on "nothing dropped").

**Review verdict: SHIP-WITH-FIXES → fixes folded.** The load-bearing verdict (`production-limited`, 0 hard-failures) stands; the corrections were framing/honesty hedges, not a change to the finding set.

---

*Report generated by the 17-area Verification Gauntlet. Prose is authoritative; `gauntlet-result.json` is its machine-readable twin. Independent adversarial refutation pass run and folded (see above).*
