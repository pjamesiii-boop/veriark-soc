// Veriark SOC console + API — the managed-security interface.
// Phase 1: persistent + multi-tenant.  Phase 2: real alert intake (token-authed webhook + normalizer).
// Phase 3: OPERATORS — analyst identities + login/sessions (the console now requires an authenticated
// Veriark SOC analyst), a role-based EARNED-AUTONOMY ladder gating which analyst may approve which
// severity, and a QA sign-off gate (a lead signs off a work product, separation-of-duties enforced).
//
//   RAPTOR_API_KEY=rpt_… SOC_OPERATION=process_stop npm run serve   → governs LIVE via Raptor
//   npm run serve                                                   → stub governor (no key)

import http from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join, extname, normalize, sep } from "node:path";
import { randomUUID, randomBytes } from "node:crypto";
import { RaptorClient } from "./raptor.js";
import { SOCEngine } from "./soc.js";
import { PlaybookEngine } from "./playbook.js";
import { Investigator } from "./investigator.js";
import { makeReasoner } from "./reasoner.js";
import { makeRateLimiter } from "./ratelimit.js";
import { EvidenceSigner, verifyEvidence } from "./crypto.js";
import { getPlaybook, playbookCatalogue } from "./playbooks.js";
import { MockSensor, ProcuredSensor } from "./sensor.js";
import { EvidencePackage } from "./evidence.js";
import { Db } from "./db.js";
import { IncidentStore } from "./store.js";
import { slaState, SLA_MINUTES, validSlaWindows } from "./sla.js";
import { normalize as normalizeAlert } from "./normalize.js";
import { extractIocs } from "./ioc.js";
import { MODULES } from "./training.js";
import { rulesForEventType, detectKey, detectionCatalogue, getRule, parseDetectKey, identityRuleKeys } from "./rules.js";
import { buildIdentityLens } from "./itdr.js";
import { prioritize, exposurePosture, EXPOSURE_STATUSES } from "./ctem.js";
import { MockIntelProvider, ProcuredIntelProvider, enrichIndicators } from "./intel.js";
import { Notifier, alertPayload, reportPayload, webhookBlockedReason } from "./notify.js";
import { buildReport, renderReportHTML } from "./report.js";
import { buildPostureContent, renderPostureHTML } from "./posture.js";
import { TRUST_FLOOR } from "./trust-floor.js";
import { hashPassword, verifyPassword, newSessionToken, sessionTokenHash, canApprove, minRoleFor, canQA, canMutate, ROLES, genTempPassword, MAX_PASSWORD_LEN } from "./auth.js";

const __dir = dirname(fileURLToPath(import.meta.url));
const PUB = join(__dir, "..", "public");
const PORT = Number(process.env.PORT || 8900);
const HOST = process.env.HOST || "127.0.0.1"; // prod/containers must set HOST=0.0.0.0 to be reachable

const baseUrl = process.env.RAPTOR_BASE_URL || "https://raptor.harpyits.com";
const apiKey = process.env.RAPTOR_API_KEY || "";
const operation = process.env.SOC_OPERATION || undefined;

// Fail-fast env validation. In a PRODUCTION-LIKE boot (NODE_ENV=production, or the de-facto prod
// marker SOC_SKIP_MIGRATE=1) we refuse to start on the one misconfiguration that is catastrophic
// AND silent — a missing DB DSN, which would fall back to a local socket default — and loudly warn
// on the others (loopback HOST, stub governance) so they can't degrade unnoticed. Dev keeps the
// clearly-labelled stub/local defaults. (Gauntlet Area 9: fail-fast env validation.)
{
  const prodLike = process.env.NODE_ENV === "production" || process.env.SOC_SKIP_MIGRATE === "1";
  if (prodLike) {
    if (!process.env.VERIARK_SOC_DB && !process.env.DATABASE_URL) {
      console.error("⟦ env ⟧ REFUSING TO BOOT (production-like: NODE_ENV=production or SOC_SKIP_MIGRATE=1) — VERIARK_SOC_DB is unset; the app would fall back to a local socket default. Set the production DB DSN and redeploy.");
      process.exit(1);
    }
    if (HOST !== "0.0.0.0") console.warn("⟦ env ⟧ WARNING: HOST is not 0.0.0.0 in a production-like boot — a container would bind loopback and be unreachable.");
    if (!apiKey) console.warn("⟦ env ⟧ WARNING: RAPTOR_API_KEY unset in a production-like boot — governance runs on the OFFLINE stub, NOT real governance.");
  }
}
const reapMs = Number(process.env.SOC_APPROVING_TIMEOUT_MS || 120_000);
const SESSION_TTL_S = 7 * 24 * 3600;

class StubGov {
  async authorize(op, attrs) { return { operation: op, allowed: true, reason: "[STUB] policy allows (demo)", correlationId: `stub-${attrs.target}`, recourse: [] }; }
  async ingestEvents() {}
}

const live = Boolean(apiKey);
const gov = live ? new RaptorClient({ baseUrl, apiKey }) : new StubGov();
// Vendor-neutral response sensor, shared by the single-containment engine and the playbook engine.
// Default = MockSensor (records, touches nothing); SOC_SENSOR=procured uses the inert real-connector seam.
const sensor = process.env.SOC_SENSOR === "procured" ? new ProcuredSensor() : new MockSensor();
// E3 — crypto-agility: one signer per process hybrid-signs every evidence hash (Ed25519 + ML-DSA-65 when
// the runtime supports PQC). Keys from env (stable published identity) or ephemeral demo keys at boot.
const evidenceSigner = new EvidenceSigner();
let sampleEvidence = null; // memoized public sample (built + signed + anchored once) for /verify
let sampleAnchorAttemptAt = 0; // throttle anchor retries so a flood while unanchored can't fan out 1:1 to Raptor
const eng = new SOCEngine({ gov, sensor, ledgerEnabled: live, product: "veriark-soc", operation, signer: evidenceSigner });
const pbEngine = new PlaybookEngine({ gov, sensor, ledgerEnabled: live, product: "veriark-soc", signer: evidenceSigner });
// B7 — governed agentic SOC. The reasoner is the live Claude agent when ANTHROPIC_API_KEY is set, else the
// honest deterministic stub ("simulated analyst"). The Investigator has NO sensor: it cannot act.
const reasoner = makeReasoner();
const investigator = new Investigator({ gov, reasoner, ledgerEnabled: live, product: "veriark-soc", signer: evidenceSigner });
const agentLive = reasoner.label !== "stub";
// Per-operator rate limit on AI investigations — bounds aggregate metered model spend (adversarial D7:
// the per-run tool budget caps one investigation's cost, not how many an analyst can fire). Single-process;
// distributed version is the B7 sunset.
const investigationLimiter = makeRateLimiter({ max: Number(process.env.SOC_AGENT_RATE_MAX || 10), windowMs: Number(process.env.SOC_AGENT_RATE_WINDOW_MS || 60_000) });

const db = new Db();
const store = new IncidentStore(db);

// Threat-intel enrichment provider (vendor-neutral). Default = simulated (clearly labeled); set
// SOC_INTEL_PROVIDER=procured to use the real-connector seam once a client's feed is wired.
const intel = process.env.SOC_INTEL_PROVIDER === "procured" ? new ProcuredIntelProvider() : new MockIntelProvider();

// ---- alerting ----
const notifier = new Notifier();
const operatorWebhook = process.env.SOC_OPERATOR_ALERT_WEBHOOK || "";       // Veriark team channel (ntfy/Slack/custom)
const publicUrl = (process.env.SOC_PUBLIC_URL || "").replace(/\/+$/, "");    // for actionable links in alerts
const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;                              // analyst invites expire in 7 days
const alertLink = (channel) => publicUrl ? (channel === "client" ? `${publicUrl}/portal.html` : `${publicUrl}/app`) : null;  // operator → console (/app after the front-door swap)

// fireAlerts sends one trigger's alerts for an incident across the operator channel (always, if
// configured) and the client channel (if the engagement set a webhook). Each send is deduped +
// recorded in the alerts ledger and mirrored to the access log. Never throws — alerting must not
// break the request or the sweep. `inst` carries { id, name, alert_webhook_url }.
async function fireAlerts(inst, row, trigger) {
  // Pre-check what already fired so a repeating sweep never re-POSTs a trigger that already succeeded
  // (or was skipped for no webhook). A prior 'failed' is NOT in this set, so transient failures retry.
  let fired;
  try { fired = await store.firedAlertKeys(row.id); } catch { fired = new Set(); }
  const channels = [
    { channel: "operator", url: operatorWebhook },
    { channel: "client", url: inst.alert_webhook_url || "" },
  ];
  for (const { channel, url } of channels) {
    if (fired.has(`${trigger}:${channel}`)) continue; // already sent/skipped — don't re-send
    try {
      let status, detail;
      if (!url) { status = "skipped"; detail = `no ${channel} webhook configured`; }
      else {
        const res = await notifier.post(url, alertPayload({ trigger, channel, row, institutionName: inst.name, link: alertLink(channel) }));
        status = res.ok ? "sent" : "failed";
        detail = res.detail;
      }
      const recorded = await store.recordAlert({ institutionId: inst.id, incidentId: row.id, trigger, channel, status, detail });
      if (recorded) {
        await store.logAccess({ institutionId: inst.id, actorKind: "system", actor: "alerting", incidentId: row.id, action: "alert", detail: `${trigger}/${channel}: ${status}` }).catch(() => {});
      }
    } catch (e) {
      console.warn(`[alerting] ${trigger}/${channel} for ${row.ref} failed:`, e.message);
    }
  }
}

// SLA sweep — the proactive half of alerting. Every tick, find open incidents whose clock has entered
// due-soon or breached and alert ONCE per transition (dedup lives in the alerts ledger). Advisory-locked
// so overlapping ticks / multiple app instances never double-send. Kill-switch: SOC_SLA_SWEEP=off.
// Audit anchoring: periodically SEAL the local audit chain's head into Raptor's independent append-only
// ledger. The local hash chain detects a naive edit/delete; this external witness is what makes a
// WHOLESALE re-chain (an attacker with DB write access recomputing every hash) detectable — the sealed
// head history lives in a ledger the SOC's DB attacker can't rewrite. idempotency_key = head, so the
// same head is never double-sealed. Verification against these anchors is out-of-band today (the SOC has
// no Raptor ledger READ API yet — a named next step), but the immutable record exists for an auditor.
let lastAnchoredHead = null;
async function checkpointAudit() {
  try {
    const { head, count } = await store.auditHead();
    if (!head || head === lastAnchoredHead) return;
    await gov.ingestEvents("veriark-soc", randomUUID(), [
      { event_type: "audit_checkpoint", event_payload: { head, count }, idempotency_key: `audit-ckpt:${head}` },
    ]);
    lastAnchoredHead = head;
  } catch (e) {
    console.warn("[audit-checkpoint] failed:", e.message);
  }
}

const SLA_SWEEP_LOCK = "veriark:sla_sweep";
async function runSlaSweep() {
  if (process.env.SOC_SLA_SWEEP === "off") return;
  // Dedicated-connection advisory lock: serializes sweeps across overlapping ticks and app instances,
  // and (critically) acquires + releases on the SAME backend so the lock can never leak. Skips if held.
  await db.withAdvisoryLock(SLA_SWEEP_LOCK, async () => {
    try {
      const rows = await store.openIncidentsForSweep();
      const now = new Date();
      for (const r of rows) {
        const state = slaState(r, now); // open | due_soon | breached | met | closed
        if (state !== "due_soon" && state !== "breached") continue;
        const trigger = state === "breached" ? "sla_breached" : "sla_due_soon";
        await fireAlerts({ id: r.institution_id, name: r.institution_name, alert_webhook_url: r.alert_webhook_url }, r, trigger);
        // C9 — a held incident now PAST its SLA that no one has resolved is escalated ONCE: routed to the
        // on-call responder (if unassigned) and an escalation alert fired. Routing up instead of waiting.
        if (state === "breached" && !r.escalated_at) {
          const oc = await currentOnCall();
          const esc = await store.escalateIncident(r.institution_id, r.id, { note: "auto-escalated: held past SLA with no resolution", assignTo: oc ? oc.id : null });
          if (esc) {
            await fireAlerts({ id: r.institution_id, name: r.institution_name, alert_webhook_url: r.alert_webhook_url }, r, "escalation");
            await store.logAccess({ institutionId: r.institution_id, actorKind: "system", actor: "escalation", incidentId: r.id, action: "incident_escalated", detail: `${r.ref} held past SLA${oc ? ` → on-call ${oc.username}` : ""}` }).catch(() => {});
          }
        }
      }
    } catch (e) {
      console.warn("[sla-sweep] failed:", e.message);
    }
  });
}

const SCENARIOS = [
  { summary: "C2 beacon from a finance workstation to a known-bad host", target: "WS-FIN-07", severity: "critical", rule: "C2 beacon to 185.220.101.5", sources: ["EDR detection #4471", "DNS lookup: evil-c2.example"], indicators: ["185.220.101.5", "evil-c2.example"] },
  { summary: "Credential-stuffing burst against the VPN gateway", target: "VPN-GW-02", severity: "high", rule: "Auth: 240 failed logins / 5 min", sources: ["SIEM auth events", "source IP 193.142.146.35"], indicators: ["193.142.146.35"] },
  { summary: "Ransomware pre-stage: shadow-copy deletion on a file server", target: "SRV-FILES-11", severity: "critical", rule: "vssadmin delete shadows", sources: ["EDR process tree", "dropper SHA-256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "staging host malware-drop.example"], indicators: ["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "malware-drop.example"] },
  { summary: "Data-staging to an unsanctioned cloud bucket", target: "WS-HR-23", severity: "medium", rule: "Large egress to unknown endpoint", sources: ["DLP egress monitor", "egress to 203.0.113.77 (data-exfil.example)"], indicators: ["203.0.113.77", "data-exfil.example"] },
];
let seq = 0;
function sampleAlert() {
  const s = SCENARIOS[seq++ % SCENARIOS.length];
  return { id: `sim-${randomUUID()}`, description: s.summary, host: s.target, severity: s.severity, rule_name: s.rule, sources: s.sources, indicators: s.indicators, detected_at: new Date().toISOString() };
}

const toIso = (d) => new Date(d).toISOString();

function rowToView(row) {
  let evidence = null;
  if (row.evidence) {
    const ev = new EvidencePackage(row.evidence.content);
    ev.anchored = row.evidence.anchored;
    ev.anchorNote = row.evidence.anchorNote ?? "";
    const sigs = row.evidence.signatures ?? null;
    const sigVerify = sigs ? verifyEvidence(sigs, row.evidence.hash, evidenceSigner.keyset()) : null;
    evidence = { hash: ev.hash, storedHash: row.evidence.hash, anchored: ev.anchored, anchorNote: ev.anchorNote, verified: ev.hash === row.evidence.hash, content: ev.content,
      signatures: sigs ? sigs.map((s) => ({ alg: s.alg, keyId: s.keyId })) : null, sigVerify };
  }
  return {
    id: row.id, ref: row.ref, execId: row.exec_id, operation: row.operation, status: row.status,
    incident: { id: row.ref, summary: row.summary, target: row.target, severity: row.severity, detectedAt: row.detected_at, rule: row.rule, sources: row.sources ?? [], source: row.source, externalId: row.external_id },
    decision: row.decision, approval: row.approval, action: row.action, evidence,
    qa: row.qa ?? null, approverId: row.approver_analyst_id ?? null,
    assignedAnalystId: row.assigned_analyst_id ?? null,
    sla: { dueAt: row.sla_due_at, state: slaState(row) },
    enrichment: row.enrichment ?? null,
    escalated: Boolean(row.escalated_at),
    plane: planeOf(row), // E4 — identity|network|data (derived from the detection rule), or null
  };
}

// Derive a detection incident's threat plane from its rule (via external_id). null for non-detection alerts.
function planeOf(row) {
  if (row.source !== "veriark-detection") return null;
  const parsed = parseDetectKey(row.external_id);
  const rule = parsed && getRule(parsed.ruleKey);
  return rule ? rule.plane : null;
}

function rowToState(row) {
  return {
    execId: row.exec_id, operation: row.operation, status: "held",
    incident: { id: row.ref, summary: row.summary, target: row.target, severity: row.severity, detectedAt: toIso(row.detected_at), rule: row.rule, sources: row.sources ?? [] },
    decision: row.decision, approval: row.approval ?? null, action: row.action ?? null,
  };
}

// Reconstruct the raw events that triggered a Veriark detection, from its detect key + rule window.
// Shared by the operator "triggering-events" route and the B7 agent's get_triggering_events tool.
// Returns { events, rule, entity } — empty events if the incident isn't a reconstructable detection.
async function reconstructTriggeringEvents(inst, incRow) {
  if (incRow.source !== "veriark-detection") return { events: [], reason: "not a Veriark detection" };
  const parsed = parseDetectKey(incRow.external_id);
  const rule = parsed && getRule(parsed.ruleKey);
  if (!rule) return { events: [], reason: "could not reconstruct the detection query" };
  const until = new Date(incRow.detected_at).getTime();
  const since = until - rule.windowMin * 60_000;
  const result = await store.searchEvents({
    institutionId: inst.id, eventType: rule.eventType, field: rule.groupField, value: parsed.entity,
    since: new Date(since).toISOString(), until: new Date(until + 60_000).toISOString(), limit: 200,
  });
  return { events: result.events, rule: { key: rule.key, name: rule.name, windowMin: rule.windowMin }, entity: parsed.entity };
}

// Build the B7 agent's READ-ONLY toolset, bound to one tenant + incident. Every tool is a pure read; the
// Investigator wraps these to budget-count and record each call. No tool can mutate or act.
function buildInvestigatorTools(inst, incRow) {
  return {
    get_enrichment: async () => {
      const e = incRow.enrichment;
      if (!e) return { worst: null, maliciousCount: 0, indicatorCount: 0, indicators: [] };
      return { worst: e.worst ?? null, maliciousCount: e.maliciousCount ?? 0, indicatorCount: e.indicators?.length ?? 0, indicators: (e.indicators ?? []).slice(0, 20) };
    },
    get_triggering_events: async () => reconstructTriggeringEvents(inst, incRow),
    search_events: async ({ eventType = null, field = null, value = null, q = null, sinceMins = null } = {}) => {
      const since = sinceMins ? new Date(Date.now() - Number(sinceMins) * 60_000).toISOString() : null;
      const r = await store.searchEvents({ institutionId: inst.id, eventType, field, value, q, since, limit: 50 });
      return { events: r.events };
    },
    find_related_incidents: async () => ({ incidents: await store.relatedIncidents(inst.id, { target: incRow.target, rule: incRow.rule, excludeId: incRow.id }) }),
    get_case_notes: async () => ({ notes: await store.listNotes(inst.id, incRow.id) }),
  };
}

// The canonical incident the agent reasons over (ref as the human id; enrichment-derived intel signal).
function incidentForAgent(row) {
  const e = row.enrichment;
  return {
    id: row.ref, ref: row.ref, summary: row.summary, target: row.target, severity: row.severity,
    rule: row.rule, source: row.source, detectedAt: toIso(row.detected_at),
    indicators: e?.indicators ?? null, intelWorst: e?.worst ?? null, intelMalicious: e?.maliciousCount ?? 0,
  };
}

// Shape a stored investigation row for the UI/API.
function investigationView(row) {
  return {
    id: row.id, execId: row.exec_id, status: row.status, disposition: row.disposition,
    confidence: row.confidence == null ? null : Number(row.confidence),
    assessment: row.assessment ?? null, toolCalls: row.tool_calls ?? [],
    reasoner: row.reasoner,
    evidence: { hash: row.evidence_hash, anchored: row.anchored, anchorNote: row.anchor_note ?? "",
      signatures: row.evidence_signatures ? row.evidence_signatures.map((s) => ({ alg: s.alg, keyId: s.keyId })) : null,
      sigVerify: row.evidence_signatures ? verifyEvidence(row.evidence_signatures, row.evidence_hash, evidenceSigner.keyset()) : null },
    createdBy: row.created_by ?? null, createdAt: row.created_at,
  };
}

// C9 — the current on-call responder (global soc_settings pointer), or null.
async function currentOnCall() {
  const s = await store.getSetting("on_call").catch(() => null);
  if (!s || !s.analystId) return null;
  const a = await store.getAnalystById(s.analystId).catch(() => null);
  // Fail-safe: if the on-call analyst was deleted or demoted to a read-only viewer after being set, treat
  // as no on-call — a routed/escalated incident then WAITS in the shared queue rather than dead-lettering
  // to someone who cannot act on it. (Set-time already rejects a viewer; this covers demote-after-set.)
  if (!a || !canMutate(a.role)) return null;
  return a;
}

async function createGovernedIncident(inst, canonical) {
  const execId = randomUUID();
  const op = operation || "soc.contain";
  // A5 — threat-intel enrichment: extract indicators from the alert's text (+ any explicit ones) and
  // resolve their reputation BEFORE persistence, so the stored incident and the governance decision both
  // see enriched signal. Best-effort: enrichment is context, never a gate on ingest (a provider failure
  // must not drop the alert).
  let enrichment = null;
  try {
    const iocs = extractIocs({
      texts: [canonical.summary, canonical.rule, canonical.target, ...(canonical.sources ?? [])],
      explicit: canonical.indicators ?? [],
    });
    // Bounded: a (future, networked) intel provider that hangs must not stall ingest — enrichment is
    // best-effort context, so we race it against a timeout and degrade to no-enrichment on timeout.
    if (iocs.length) {
      const timeoutMs = Number(process.env.SOC_INTEL_TIMEOUT_MS || 4000);
      let timer;
      try {
        enrichment = await Promise.race([
          enrichIndicators(intel, iocs),
          new Promise((_, rej) => { timer = setTimeout(() => rej(new Error(`intel enrichment timed out after ${timeoutMs}ms`)), timeoutMs); }),
        ]);
      } finally { clearTimeout(timer); } // don't leave a dangling timer on the fast path
    }
  } catch (e) {
    console.warn("[enrichment] failed:", e.message);
  }
  const { row, created } = await store.createIngested(inst.id, canonical, execId, op, enrichment);
  if (!created) return { row, created: false };
  try {
    const incident = {
      id: row.ref, summary: row.summary, target: row.target, severity: row.severity, rule: row.rule,
      detectedAt: toIso(row.detected_at), sources: row.sources ?? [],
      intelWorst: enrichment ? enrichment.worst : null, // feed governance the reputation whenever the alert had indicators
      intelMalicious: enrichment ? enrichment.maliciousCount : 0,
    };
    const state = await eng.handle(incident, { execId });
    const updated = await store.applyDecision(inst.id, row.id, state);
    const finalRow = updated ?? (await store.get(inst.id, row.id));
    // Alert when a new incident needs a human — i.e. governance HELD it for approval. Fire-and-forget:
    // webhook round-trips must not add latency to ingest. fireAlerts never throws and records its own outcome.
    if (finalRow && finalRow.status === "held") {
      void fireAlerts(inst, finalRow, "new_incident");
      // C9 — route to the current on-call responder so a held incident is OWNED, not orphaned in the queue.
      if (!finalRow.assigned_analyst_id) {
        const oc = await currentOnCall();
        if (oc) {
          await store.assignIncident(inst.id, finalRow.id, oc.id).catch(() => {});
          finalRow.assigned_analyst_id = oc.id;
          await store.logAccess({ institutionId: inst.id, actorKind: "system", actor: "routing", incidentId: finalRow.id, action: "incident_routed", detail: `auto-assigned to on-call ${oc.username}` }).catch(() => {});
        }
      }
    }
    return { row: finalRow, created: true };
  } catch (e) {
    await store.setStatus(inst.id, row.id, "failed").catch(() => {});
    throw e;
  }
}

// ---- A4: correlation detection ----
// Normalize a raw event-ingest item into { eventType, data, observedAt }. Accepts a nested {data:{…}} or a
// flat event object (everything-but-type becomes data).
function normalizeEventInput(e) {
  if (!e || typeof e !== "object") return null;
  const t = String(e.event_type ?? e.type ?? "").trim().slice(0, 64);
  if (!t) return null;
  const data = (e.data && typeof e.data === "object" && !Array.isArray(e.data)) ? e.data : e;
  // observed_at is client-supplied. Reject invalid or FUTURE timestamps (a client must not forward-date
  // events into/ahead of a detection window); past timestamps are allowed (legitimate backfill, and only
  // ever self-affecting since events are token-scoped to one tenant). null ⇒ the DB stamps now().
  let observedAt = e.observed_at ?? e.timestamp ?? null;
  if (observedAt != null) {
    const d = new Date(observedAt);
    observedAt = (isNaN(d.getTime()) || d.getTime() > Date.now() + 60_000) ? null : d.toISOString();
  }
  return { eventType: t, data, observedAt };
}

// Run correlation rules over the just-ingested events. For each new event, for each rule matching its type,
// evaluate the rule's metric for that event's entity; if the threshold is crossed, RAISE a governed incident
// (deduped per entity/window via the detect key — so it enters enrichment + governance like any alert).
// Each (rule,entity) is evaluated at most once per batch. Returns the incidents raised.
async function runDetection(inst, events) {
  const raised = [];
  const seen = new Set();
  const now = Date.now();
  for (const ev of events) {
    for (const rule of rulesForEventType(ev.event_type)) {
      const entity = ev.data ? ev.data[rule.groupField] : undefined;
      if (entity == null || entity === "") continue;
      const seenKey = `${rule.key}:${entity}`;
      if (seen.has(seenKey)) continue;
      seen.add(seenKey);
      let value;
      try {
        value = await store.evaluateMetric(inst.id, { eventType: rule.eventType, windowMin: rule.windowMin, groupField: rule.groupField, groupValue: String(entity), metric: rule.metric });
      } catch (e) { console.warn("[detect] metric failed:", e.message); continue; }
      if (value < rule.threshold) continue;
      const f = rule.finding(entity, value, rule.windowMin);
      const finding = { id: detectKey(rule.key, entity, now, rule.windowMin), summary: f.summary, target: f.target, severity: f.severity, rule: f.rule, sources: f.sources, indicators: f.indicators, detected_at: new Date(now).toISOString() };
      try {
        const { row, created } = await createGovernedIncident(inst, normalizeAlert("veriark_detection", finding));
        if (created && row) {
          raised.push(row);
          await store.logAccess({ institutionId: inst.id, actorKind: "system", actor: "detection-engine", incidentId: row.id, action: "detection_raised", detail: `${rule.key}: ${f.summary}` }).catch(() => {});
        }
      } catch (e) { console.warn("[detect] raise failed:", e.message); }
    }
  }
  return raised;
}

// ---- D5: posture reports ----
// Aggregate a client's posture over [since, until), seal it as a recomputable hash, anchor the hash to
// Raptor's append-only ledger (like per-incident evidence), and persist. Returns the stored report row.
async function generatePostureReport(inst, { since, until, cadence = "on_demand", generatedBy = null }) {
  const agg = await store.postureAggregate(inst.id, since, until);
  const content = buildPostureContent(inst, agg, { start: since, end: until, generatedAt: new Date().toISOString() });
  const ev = new EvidencePackage(content); // recomputable SHA-256 over the content
  let anchored = false, anchorNote = "no live ledger connected — integrity is local-only";
  if (live) {
    try {
      await gov.ingestEvents("veriark-soc", randomUUID(), [
        { event_type: "posture_report_emitted", event_payload: { institution: inst.slug, hash: ev.hash, period_start: since, period_end: until }, idempotency_key: `posture:${inst.id}:${until}` },
      ]);
      anchored = true; anchorNote = null;
    } catch (e) { anchorNote = `ANCHOR FAILED: ${e.message}`; }
  }
  const row = await store.createPostureReport(inst.id, { periodStart: since, periodEnd: until, cadence, content, hash: ev.hash, anchored, anchorNote, generatedBy });
  await store.logAccess({ institutionId: inst.id, actorKind: generatedBy ? "analyst" : "system", actor: generatedBy || "scheduler", action: "posture_report_generated", detail: `${cadence} · ${String(since).slice(0, 10)}→${String(until).slice(0, 10)}` }).catch(() => {});
  // D5 delivery: on a SCHEDULED (weekly/monthly) report, proactively notify the client (and operator)
  // that their value report is ready — with a link, never the content. On-demand generation does not
  // auto-notify (the operator is already looking at it).
  // sealState makes the notification honest: 'sealed' (anchored), 'failed' (ledger live but the anchor
  // errored), or 'local' (no live ledger — sealing is not enabled, so it is NOT "pending").
  const sealState = anchored ? "sealed" : (live ? "failed" : "local");
  if (cadence && cadence !== "on_demand") await fireReportAlerts(inst, { content, hash: ev.hash, anchored, sealState }, cadence);
  return row;
}

// Deliver a "your report is ready" notification to the operator channel (always, if configured) and the
// client channel (if the engagement set a webhook). Never throws — delivery must not break the sweep.
// Outcome is recorded honestly in the access log (sent / failed / skipped).
async function fireReportAlerts(inst, report, cadence) {
  const channels = [
    { channel: "operator", url: operatorWebhook },
    { channel: "client", url: inst.alert_webhook_url || "" },
  ];
  for (const { channel, url } of channels) {
    try {
      let status, detail;
      if (!url) { status = "skipped"; detail = `no ${channel} webhook configured`; }
      else {
        const res = await notifier.post(url, reportPayload({ channel, report, cadence, institutionName: inst.name, link: alertLink(channel) }));
        status = res.ok ? "sent" : "failed"; detail = res.detail;
      }
      await store.logAccess({ institutionId: inst.id, actorKind: "system", actor: "report-delivery", action: "posture_report_notified", detail: `${cadence}/${channel}: ${status} — ${detail}` }).catch(() => {});
    } catch (e) { console.warn(`[report-delivery] ${cadence}/${channel} for ${inst.slug}:`, e.message); }
  }
}

// Scheduled: generate due weekly/monthly reports for clients whose engagement set a cadence.
// Advisory-locked (like runSlaSweep) so two app instances can't both generate + double-NOTIFY a client
// for the same due window (institutionsDueForReport's NOT-EXISTS check is not a cross-instance mutex).
const REPORT_SWEEP_LOCK = "veriark:report_sweep";
async function runReportSweep() {
  await db.withAdvisoryLock(REPORT_SWEEP_LOCK, async () => {
    for (const [cadence, days] of [["weekly", 7], ["monthly", 30]]) {
      let due = [];
      try { due = await store.institutionsDueForReport(cadence, days); } catch (e) { console.warn("[report-sweep] due check:", e.message); continue; }
      for (const inst of due) {
        const until = new Date(); const since = new Date(until.getTime() - days * 86_400_000);
        try { await generatePostureReport(inst, { since: since.toISOString(), until: until.toISOString(), cadence, generatedBy: "scheduler" }); }
        catch (e) { console.warn(`[report-sweep] ${inst.slug}:`, e.message); }
      }
    }
  });
}

function reportRowView(r) {
  return { id: r.id, periodStart: r.period_start, periodEnd: r.period_end, cadence: r.cadence, hash: r.hash, anchored: r.anchored, anchorNote: r.anchor_note, generatedBy: r.generated_by, createdAt: r.created_at };
}
// Rehydrate a stored report row into the shape renderPostureHTML expects (content + metadata).
function postureReportForRender(r) {
  return { id: r.id, content: r.content, hash: r.hash, anchored: r.anchored, anchorNote: r.anchor_note, cadence: r.cadence, generatedBy: r.generated_by, createdAt: r.created_at };
}

// ---- governed playbooks (SOAR) orchestration ----
// Shape an incident row into the object the engines consume (incl. the threat-intel attrs for governance).
function incidentForEngine(row) {
  const enr = row.enrichment;
  return {
    id: row.ref, summary: row.summary, target: row.target, severity: row.severity, rule: row.rule,
    detectedAt: toIso(row.detected_at), sources: row.sources ?? [],
    intelWorst: enr ? enr.worst : null, intelMalicious: enr ? enr.maliciousCount : 0,
  };
}

// advanceRun walks a run forward: authorize the next pending step; an auto-safe allowed step auto-executes
// (still evidenced); a consequential step is HELD for a human and we stop; a governance-denied step is
// recorded and the run continues; when no pending steps remain the run is completed. Always terminates
// (every iteration moves a pending step to a non-pending state or returns).
async function advanceRun(inst, incidentRow, run) {
  // Per-run mutex: advance and abort serialize so they can't interleave (e.g. activating a step while an
  // abort is skipping the run). Also prevents two advances from racing the same pending step.
  return db.withAdvisoryLockBlocking(`veriark:pbrun:${run.id}`, () => advanceRunLocked(inst, incidentRow, run));
}
async function advanceRunLocked(inst, incidentRow, run) {
  // Don't advance a run that is no longer running (e.g. aborted while we waited for the lock).
  const cur = await store.getRun(inst.id, run.id);
  if (!cur || cur.status !== "running") return;
  const incident = incidentForEngine(incidentRow);
  for (;;) {
    const step = await store.nextPendingStep(inst.id, run.id);
    if (!step) { await store.setRunStatus(inst.id, run.id, "completed"); return; }
    const stepDef = { action: step.action, title: step.title, operation: step.operation, autoSafe: step.auto_safe };
    let auth;
    try { auth = await pbEngine.authorizeStep(stepDef, incident); }
    catch (e) {
      await store.updateStep(inst.id, step.id, { status: "failed", detail: e.message });
      await store.setRunStatus(inst.id, run.id, "aborted");
      return; // fail closed: a governance error halts the run
    }
    if (auth.status === "denied") {
      await store.updateStep(inst.id, step.id, { status: "denied", execId: auth.execId, decision: auth.decision, detail: auth.decision.reason || "denied by governance" });
      continue;
    }
    if (auth.status === "held") {
      await store.updateStep(inst.id, step.id, { status: "held", execId: auth.execId, decision: auth.decision });
      return; // await a human approval
    }
    // auto-safe + allowed → execute now (read-only, still governed + evidenced)
    await store.updateStep(inst.id, step.id, { status: "approving", execId: auth.execId, decision: auth.decision });
    const out = await pbEngine.executeStep({ step: stepDef, incident, decision: auth.decision, execId: auth.execId, approver: "auto" });
    await store.updateStep(inst.id, step.id, { status: out.status, approval: out.approval, action: out.action, evidence: out.evidence, detail: out.detail });
  }
}

function stepToView(s) {
  return {
    id: s.id, seq: s.seq, action: s.action, title: s.title, autoSafe: s.auto_safe, status: s.status,
    decision: s.decision ? { allowed: s.decision.allowed, reason: s.decision.reason } : null,
    approval: s.approval || null,
    evidence: s.evidence ? { hash: s.evidence.hash, anchored: s.evidence.anchored, anchorNote: s.evidence.anchorNote } : null,
    detail: s.detail || null,
  };
}
function runToView(run) {
  return {
    id: run.id, playbookKey: run.playbook_key, playbookName: run.playbook_name, version: run.playbook_version,
    status: run.status, createdBy: run.created_by, createdAt: run.created_at, steps: (run.steps || []).map(stepToView),
  };
}
async function runViewById(instId, incidentId, runId) {
  const runs = await store.listRunsForIncident(instId, incidentId);
  const run = runs.find((r) => r.id === runId);
  return run ? runToView(run) : null;
}

// HSTS is ignored by browsers over plain http (RFC 6797) and applies over https (TLS terminates at the
// Railway/edge), so it's safe to send unconditionally.
const HSTS = "max-age=31536000; includeSubDomains";
// Report/posture HTML carries NO scripts (pure content + inline style), so it gets a stricter script-src 'none'.
const REPORT_CSP = "default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
// One definition of the HTML security-header set so serveStatic and the report routes can't drift.
const htmlSecurityHeaders = (csp) => ({ "content-type": "text/html; charset=utf-8", "content-security-policy": csp, "strict-transport-security": HSTS, "x-content-type-options": "nosniff", "x-frame-options": "DENY", "referrer-policy": "strict-origin-when-cross-origin" });

function sendJSON(res, code, obj) { res.writeHead(code, { "content-type": "application/json", "x-content-type-options": "nosniff", "strict-transport-security": HSTS }); res.end(JSON.stringify(obj)); }
const publicAnalyst = (a) => ({ id: a.id, username: a.username, displayName: a.display_name, role: a.role });

function parseCookies(req) {
  const h = req.headers.cookie; const out = {};
  if (h) for (const part of h.split(";")) { const i = part.indexOf("="); if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
  return out;
}
async function currentAnalyst(req) {
  const tok = parseCookies(req)["vsoc_session"];
  if (!tok) return null;
  return store.getSessionAnalyst(sessionTokenHash(tok));
}

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp" };
async function serveStatic(res, urlPath) {
  // Front door = marketing. The operator console now lives at /app (was /). home.html already routes
  // "Analyst sign-in" → /app; the console is self-contained (overlay login, absolute assets), so it is
  // unaffected by the path move.
  const rel = urlPath === "/" ? "/home.html" : urlPath === "/home" ? "/home.html" : urlPath === "/app" ? "/index.html" : urlPath === "/app/training" ? "/training-analyst.html" : urlPath === "/portal" ? "/portal.html" : urlPath === "/training" ? "/training.html" : urlPath === "/invite" ? "/invite.html" : urlPath === "/trust" ? "/trust.html" : urlPath === "/verify" ? "/verify.html" : urlPath === "/support" ? "/support.html" : urlPath;
  const file = normalize(join(PUB, rel));
  if (file !== PUB && !file.startsWith(PUB + sep)) return sendJSON(res, 403, { error: "forbidden" }); // trailing-sep guard: a sibling dir can't satisfy the prefix
  try {
    const ext = extname(file);
    if (ext === ".html") {
      // Strict, nonce-based CSP — a real XSS backstop (script-src has NO 'unsafe-inline'): inline <script>
      // blocks run only with this per-response nonce; everything else is same-origin. style-src keeps
      // 'unsafe-inline' (inline <style>/style= attrs are used; style injection is far lower risk than script).
      const nonce = randomBytes(16).toString("base64");
      const html = (await readFile(file)).toString("utf8").replace(/<script(?=[\s>])/g, `<script nonce="${nonce}"`);
      res.writeHead(200, htmlSecurityHeaders(`default-src 'self'; script-src 'self' 'nonce-${nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`));
      return res.end(html);
    }
    const buf = await readFile(file);
    res.writeHead(200, { "content-type": MIME[ext] || "application/octet-stream", "x-content-type-options": "nosniff" });
    res.end(buf);
  } catch { sendJSON(res, 404, { error: "not found" }); }
}

const MAX_BODY_BYTES = 256 * 1024;
async function body(req) {
  const chunks = [];
  let total = 0;
  for await (const c of req) {
    total += c.length;
    if (total > MAX_BODY_BYTES) { const e = new Error("request body too large"); e.httpStatus = 413; throw e; }
    chunks.push(c);
  }
  const s = Buffer.concat(chunks).toString();
  if (!s) return {};
  try { return JSON.parse(s); }
  catch { const e = new Error("invalid JSON body"); e.httpStatus = 400; throw e; }
}

// Session cookie — add Secure in prod (behind TLS). Local http dev omits it so the cookie still sets.
const cookieSecure = (req) => process.env.SOC_COOKIE_SECURE === "1" || req.headers["x-forwarded-proto"] === "https";
// Expected same-origin for the CSRF check — derived from the REAL request host (not a localhost
// constant), so it holds behind TLS/proxy in prod. A same-origin browser POST sends Origin == this.
const expectedOrigin = (req) => `${req.headers["x-forwarded-proto"] || "http"}://${req.headers.host || `localhost:${PORT}`}`;
const setSessionCookie = (res, req, value, maxAge) =>
  res.setHeader("Set-Cookie", `vsoc_session=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${cookieSecure(req) ? "; Secure" : ""}`);

// Client-portal identity — a SEPARATE cookie + session class from operators (a client session can
// never drive the operator console and vice-versa).
const setClientCookie = (res, req, value, maxAge) =>
  res.setHeader("Set-Cookie", `vsoc_client=${value}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAge}${cookieSecure(req) ? "; Secure" : ""}`);
const publicClient = (c) => ({ username: c.username, displayName: c.display_name, institution: { name: c.institution_name, slug: c.institution_slug } });
async function currentClient(req) {
  const tok = parseCookies(req)["vsoc_client"];
  if (!tok) return null;
  return store.getClientSessionUser(sessionTokenHash(tok));
}
// Redacted incident view for the client portal — drops internal UUIDs, analyst identities, raw evidence.
function clientView(row) {
  const v = rowToView(row);
  return {
    id: v.id, ref: v.ref, status: v.status, resolved: v.status === "resolved",
    incident: { summary: v.incident.summary, target: v.incident.target, severity: v.incident.severity, rule: v.incident.rule, detectedAt: v.incident.detectedAt, source: v.incident.source },
    governance: v.decision ? { verdict: v.decision.allowed ? "ALLOWED" : "DENIED", reason: v.decision.reason } : null,
    qa: v.qa ? { signed: true, at: v.qa.at } : null,
    sla: v.sla,
  };
}

// Minimal in-memory login throttle (single process): 5 failures per (ip, username) → 60s lockout.
const loginAttempts = new Map();
const loginKey = (req, u) => `${req.socket.remoteAddress}:${u}`;
const loginBlocked = (k) => { const e = loginAttempts.get(k); return !!(e && e.until > Date.now()); };
const loginFail = (k) => { const e = loginAttempts.get(k) || { fails: 0, until: 0 }; e.fails++; if (e.fails >= 5) e.until = Date.now() + 60_000; loginAttempts.set(k, e); };
const loginOk = (k) => loginAttempts.delete(k);

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  const p = url.pathname;
  try {
    // ---- public: config ----
    if (req.method === "GET" && p === "/api/config") {
      return sendJSON(res, 200, { live, baseUrl: live ? baseUrl : null, operation: operation || "soc.contain", operatorAlertConfigured: Boolean(operatorWebhook), intelProvider: intel.name, intelSimulated: intel.simulated });
    }
    // ---- public: the published trust floor (guarantees, human-gates, data handling, what we will NOT do) ----
    if (req.method === "GET" && p === "/api/trust-floor") return sendJSON(res, 200, { trustFloor: TRUST_FLOOR });
    // ---- public: E3 evidence-signing public keys — so ANYONE can verify a Veriark evidence package
    // OFFLINE (recompute the hash, then check the hybrid Ed25519 + ML-DSA-65 signatures) without trusting
    // this server. Public keys are public by definition. (/.well-known alias for discoverability.) ----
    if (req.method === "GET" && (p === "/api/evidence-keys" || p === "/.well-known/veriark-evidence-keys.json")) {
      const ks = evidenceSigner.keyset();
      return sendJSON(res, 200, {
        ...ks,
        note: ks.ephemeral
          ? "EPHEMERAL demo key — regenerated each boot; not a stable published identity. Provision VERIARK_SIGNING_ED25519_PEM / _MLDSA_PEM for a durable key."
          : "Stable published signing identity. Verify: recompute sha-256 over the evidence content, then verify each signature with the matching public key (SPKI DER, base64).",
      });
    }
    // ---- public: a REAL signed + anchored SAMPLE evidence package (synthetic data, NO client info) so a
    // stranger can verify Veriark's governance evidence themselves at /verify — recompute the sha-256 hash,
    // check the hybrid Ed25519 + ML-DSA-65 signatures against /api/evidence-keys, see the ledger anchor.
    // Deterministic content + memoized (built/signed/anchored once per process). ----
    if (req.method === "GET" && p === "/api/sample-evidence") {
      // Build + sign once (deterministic). Cache the package, but NOT a failed anchor.
      if (!sampleEvidence) {
        const ev = new EvidencePackage({
          incident: { id: "SAMPLE-0001", summary: "Simulated: credential-stuffing burst against the edge auth gateway", target: "auth-gateway-03", severity: "high", detectedAt: "2026-12-31T12:00:00.000Z", rule: "brute_force" },
          decision: { operation: "soc.contain", allowed: false, reason: "high-severity containment requires human approval (deny-by-default)", correlationId: "sample-correlation-0001" },
          approval: { by: "senior analyst (demo)", role: "senior", at: "2026-12-31T12:03:00.000Z", note: "confirmed malicious; approved source-IP block" },
          action: { operation: "disable_source_ip", target: "203.0.113.77", result: "contained (simulated sensor)" },
          chainOfCustody: { executionId: "sample-exec-0001", events: ["alert_received", "governance_decision", "action_held", "action_approved", "action_executed", "evidence_emitted"] },
          sources: ["detection:brute_force", "asset:auth-gateway-03"],
          generatedAt: "2026-12-31T12:03:05.000Z",
        });
        ev.signatures = evidenceSigner.sign(ev.hash);
        sampleEvidence = { content: ev.content, hash: ev.hash, signatures: ev.signatures, anchored: false, anchorNote: "anchor pending", keyId: evidenceSigner.keyId };
      }
      // Attempt the anchor until it succeeds — a failed anchor is never cached (self-heals transients).
      // Deterministic v4-shaped execution_id from the hash + a PAIRED idempotency_key, so re-anchoring
      // after any restart is an idempotent replay — not a 409 idempotency_key_reused_for_different_execution.
      if (!sampleEvidence.anchored) {
        if (!live) { sampleEvidence.anchorNote = "no live ledger connected — integrity is local-only"; }
        else if (Date.now() - sampleAnchorAttemptAt > 5000) { // first attempt fires immediately; retries throttled to ≤1/5s
          sampleAnchorAttemptAt = Date.now();
          const h = sampleEvidence.hash;
          const execId = `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[parseInt(h[16], 16) % 4]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
          try {
            await gov.ingestEvents("veriark-soc", execId, [{ event_type: "veriark.sample.evidence", event_payload: { hash: h, at: sampleEvidence.content.generatedAt }, idempotency_key: `sample-evidence:${execId}` }]);
            sampleEvidence.anchored = true; sampleEvidence.anchorNote = null;
          } catch (e) { sampleEvidence.anchorNote = `anchor pending: ${e.message}`; }
        }
      }
      return sendJSON(res, 200, sampleEvidence);
    }
    // ---- public: support contact info (config-driven; honest fallback when unset) for /support ----
    if (req.method === "GET" && p === "/api/support-info") {
      const email = (process.env.SOC_SUPPORT_EMAIL || "").trim();
      return sendJSON(res, 200, { email: email || null });
    }
    // ---- public: health check (DB reachable?) — for deploy/load-balancer probes ----
    if (req.method === "GET" && p === "/healthz") {
      try { await db.query("SELECT 1"); return sendJSON(res, 200, { ok: true, live, db: "ok" }); }
      catch { return sendJSON(res, 503, { ok: false, db: "unavailable" }); } // no raw driver error to the probe
    }

    // ---- public: operator auth ----
    if (req.method === "POST" && p === "/api/auth/login") {
      const b = await body(req);
      const username = String(b.username ?? "").slice(0, 64);
      const password = String(b.password ?? "");
      const key = loginKey(req, username);
      if (loginBlocked(key)) return sendJSON(res, 429, { error: "too many attempts — try again shortly" });
      if (password.length > MAX_PASSWORD_LEN) { loginFail(key); return sendJSON(res, 401, { error: "invalid username or password" }); }
      const a = username ? await store.getAnalystByUsername(username) : null;
      if (!a || !(await verifyPassword(password, a.password_salt, a.password_hash))) {
        loginFail(key);
        return sendJSON(res, 401, { error: "invalid username or password" });
      }
      loginOk(key);
      const { token, hash } = newSessionToken();
      await store.createSession(hash, a.id, new Date(Date.now() + SESSION_TTL_S * 1000));
      setSessionCookie(res, req, token, SESSION_TTL_S);
      await store.logAccess({ actorKind: "analyst", actor: a.username, action: "operator_login", detail: `role ${a.role}` }).catch(() => {});
      return sendJSON(res, 200, { analyst: publicAnalyst(a) });
    }
    if (req.method === "POST" && p === "/api/auth/logout") {
      const who = await currentAnalyst(req); // resolve the actor before we drop the session
      const tok = parseCookies(req)["vsoc_session"];
      if (tok) await store.deleteSession(sessionTokenHash(tok));
      setSessionCookie(res, req, "", 0);
      if (who) await store.logAccess({ actorKind: "analyst", actor: who.username, action: "operator_logout" }).catch(() => {});
      return sendJSON(res, 200, { ok: true });
    }
    if (req.method === "GET" && p === "/api/auth/me") {
      const a = await currentAnalyst(req);
      return sendJSON(res, 200, { analyst: a ? publicAnalyst(a) : null });
    }

    // ---- PUBLIC analyst-invite redemption. The token is carried in the request BODY (never the URL),
    // so it can't land in access / proxy / CDN logs; the link delivers it in the URL FRAGMENT, which
    // browsers never send to the server. Gated solely by the unguessable single-use token. ----
    const validInviteToken = (t) => /^[A-Za-z0-9]{16,128}$/.test(String(t ?? ""));
    // Look up a pending, unexpired invite so the redemption page can show who/what is being accepted.
    // Never leaks which failure (expired vs unknown) — a bad token is just { valid:false }.
    if (req.method === "POST" && p === "/api/invite/lookup") {
      const b = await body(req);
      if (!validInviteToken(b.token)) return sendJSON(res, 200, { valid: false });
      const inv = await store.getValidInviteByTokenHash(sessionTokenHash(b.token));
      if (!inv) return sendJSON(res, 200, { valid: false });
      return sendJSON(res, 200, { valid: true, username: inv.username, displayName: inv.display_name, role: inv.role });
    }
    // Redeem: the invitee sets their OWN password; the account is created at the invited role + scope,
    // atomically and single-use. Same-origin guard (defense-in-depth atop the secret token).
    if (req.method === "POST" && p === "/api/invite/accept") {
      const origin = req.headers.origin;
      if (origin && origin !== expectedOrigin(req)) return sendJSON(res, 403, { error: "cross-origin request refused" });
      const b = await body(req);
      if (!validInviteToken(b.token)) return sendJSON(res, 410, { error: "this invitation is invalid, already used, or expired" });
      const password = String(b.password ?? "");
      if (password.length < 12) return sendJSON(res, 400, { error: "choose a password of at least 12 characters" });
      if (password.length > MAX_PASSWORD_LEN) return sendJSON(res, 400, { error: "password is too long" });
      const { salt, hash } = await hashPassword(password);
      const r = await store.acceptAnalystInvite({ tokenHash: sessionTokenHash(b.token), passwordHash: hash, passwordSalt: salt });
      if (!r.ok) {
        const msg = r.reason === "username_taken" ? "this invite can no longer be used (the username now exists)" : "this invitation is invalid, already used, or expired";
        return sendJSON(res, 410, { error: msg });
      }
      await store.logAccess({ actorKind: "analyst", actor: r.analyst.username, action: "analyst_invite_accepted", detail: `joined as ${r.analyst.role}, invited by ${r.invitedBy}` }).catch(() => {});
      return sendJSON(res, 201, { ok: true, username: r.analyst.username, role: r.analyst.role });
    }

    // ---- machine auth: alert intake webhook (a source, not a logged-in analyst) ----
    let m = p.match(/^\/api\/institutions\/([^/]+)\/ingest$/);
    if (req.method === "POST" && m) {
      const inst = await store.authenticateIngest(m[1], req.headers["x-veriark-ingest-token"]);
      if (!inst) return sendJSON(res, 401, { error: "invalid or missing ingest token" });
      const b = await body(req);
      const source = url.searchParams.get("source") || b.source || "generic";
      const { row, created } = await createGovernedIncident(inst, normalizeAlert(source, b.alert ?? b));
      return sendJSON(res, created ? 201 : 200, { incident: rowToView(row), deduplicated: !created });
    }

    // A4 — raw EVENT intake (token-authed, same credential as /ingest). Events are correlated by the SOC's
    // own rules; a threshold crossing RAISES a governed incident. Accepts {events:[…]} or a single event.
    m = p.match(/^\/api\/institutions\/([^/]+)\/events$/);
    if (req.method === "POST" && m) {
      const inst = await store.authenticateIngest(m[1], req.headers["x-veriark-ingest-token"]);
      if (!inst) return sendJSON(res, 401, { error: "invalid or missing ingest token" });
      const b = await body(req);
      const raw = Array.isArray(b.events) ? b.events : (Array.isArray(b) ? b : [b]);
      const events = raw.slice(0, 500).map(normalizeEventInput).filter(Boolean);
      if (!events.length) return sendJSON(res, 400, { error: "no valid events (each needs an event_type)" });
      const inserted = await store.insertEvents(inst.id, events);
      const raised = await runDetection(inst, inserted);
      return sendJSON(res, 201, { ingested: inserted.length, detections: raised.map((r) => ({ ref: r.ref, summary: r.summary })) });
    }

    // E5 — EXPOSURE intake (token-authed, same credential as /events). Vendor-neutral: the client's
    // scanner/ASM tool posts findings (CVE/misconfig/exposed-service/identity). Idempotent per (asset, cve|title).
    m = p.match(/^\/api\/institutions\/([^/]+)\/exposures$/);
    if (req.method === "POST" && m) {
      const inst = await store.authenticateIngest(m[1], req.headers["x-veriark-ingest-token"]);
      if (!inst) return sendJSON(res, 401, { error: "invalid or missing ingest token" });
      const b = await body(req);
      const raw = Array.isArray(b.exposures) ? b.exposures : (Array.isArray(b) ? b : [b]);
      const valid = raw.slice(0, 1000).filter((e) => e && e.asset && e.title);
      if (!valid.length) return sendJSON(res, 400, { error: "no valid exposures (each needs an asset + title)" });
      const saved = [];
      for (const e of valid) saved.push(await store.upsertExposure(inst.id, e));
      return sendJSON(res, 201, { ingested: saved.length });
    }

    // ---- CLIENT PORTAL (a client-institution user; separate identity + cookie from operators).
    // Handled BEFORE the operator guard. Data routes derive institution_id from the client SESSION —
    // never from the request — so a client can only ever see their own institution's incidents. ----
    if (p.startsWith("/api/portal/")) {
      if (req.method === "POST" && p === "/api/portal/login") {
        const b = await body(req);
        const username = String(b.username ?? "").slice(0, 128);
        const password = String(b.password ?? "");
        const key = `client:${loginKey(req, username)}`;
        if (loginBlocked(key)) return sendJSON(res, 429, { error: "too many attempts — try again shortly" });
        if (password.length > MAX_PASSWORD_LEN) { loginFail(key); return sendJSON(res, 401, { error: "invalid username or password" }); }
        const cu = username ? await store.getClientUserByUsername(username) : null;
        if (!cu || !(await verifyPassword(password, cu.password_salt, cu.password_hash))) { loginFail(key); return sendJSON(res, 401, { error: "invalid username or password" }); }
        loginOk(key);
        const { token, hash } = newSessionToken();
        await store.createClientSession(hash, cu.id, new Date(Date.now() + SESSION_TTL_S * 1000));
        setClientCookie(res, req, token, SESSION_TTL_S);
        return sendJSON(res, 200, { client: publicClient(await store.getClientSessionUser(hash)) });
      }
      if (req.method === "POST" && p === "/api/portal/logout") {
        const tok = parseCookies(req)["vsoc_client"];
        if (tok) await store.deleteClientSession(sessionTokenHash(tok));
        setClientCookie(res, req, "", 0);
        return sendJSON(res, 200, { ok: true });
      }
      if (req.method === "GET" && p === "/api/portal/me") {
        const c = await currentClient(req);
        return sendJSON(res, 200, { client: c ? publicClient(c) : null });
      }
      // every remaining portal route requires a client session
      const client = await currentClient(req);
      if (!client) return sendJSON(res, 401, { error: "authentication required" });
      // Customer training module — client-gated, so the content itself (not just the page) is access-controlled.
      if (req.method === "GET" && p === "/api/portal/training") {
        return sendJSON(res, 200, { module: MODULES.customer });
      }
      if (req.method !== "GET") { const o = req.headers.origin; if (o && o !== expectedOrigin(req)) return sendJSON(res, 403, { error: "cross-origin request refused" }); }

      if (req.method === "GET" && p === "/api/portal/engagement") {
        return sendJSON(res, 200, { engagement: await store.getEngagement(client.institution_id), trustFloor: TRUST_FLOOR });
      }
      if (req.method === "GET" && p === "/api/portal/incidents") {
        const rows = await store.clientListIncidents(client.institution_id);
        await store.logAccess({ institutionId: client.institution_id, actorKind: "client", actor: client.username, action: "listed" }).catch(() => {});
        return sendJSON(res, 200, { incidents: rows.map(clientView), institution: { name: client.institution_name, slug: client.institution_slug } });
      }
      const mm = p.match(/^\/api\/portal\/incidents\/([^/]+)\/report(\.html)?$/);
      if (req.method === "GET" && mm) {
        const row = await store.clientGetIncident(client.institution_id, mm[1]);
        if (!row) return sendJSON(res, 404, { error: "incident not found" });
        if (row.status !== "resolved") return sendJSON(res, 409, { error: "no evidence package yet — this incident is not resolved" });
        await store.logAccess({ institutionId: client.institution_id, actorKind: "client", actor: client.username, incidentId: row.id, action: "viewed_report" }).catch(() => {});
        const report = buildReport({ name: client.institution_name, slug: client.institution_slug }, row, { redact: true });
        if (mm[2] === ".html") { res.writeHead(200, htmlSecurityHeaders(REPORT_CSP)); return res.end(renderReportHTML(report)); }
        return sendJSON(res, 200, { report });
      }
      // D5 — the client's own posture reports (periodic, verifiable).
      if (req.method === "GET" && p === "/api/portal/posture-reports") {
        return sendJSON(res, 200, { reports: (await store.listPostureReports(client.institution_id)).map(reportRowView) });
      }
      const pm = p.match(/^\/api\/portal\/posture-reports\/([^/]+?)(\.html)?$/);
      if (req.method === "GET" && pm) {
        const rep = await store.getPostureReport(client.institution_id, pm[1]);
        if (!rep) return sendJSON(res, 404, { error: "report not found" });
        await store.logAccess({ institutionId: client.institution_id, actorKind: "client", actor: client.username, action: "viewed_posture_report", detail: rep.id }).catch(() => {});
        if (pm[2] === ".html") { res.writeHead(200, htmlSecurityHeaders(REPORT_CSP)); return res.end(renderPostureHTML(postureReportForRender(rep))); }
        return sendJSON(res, 200, { report: { ...reportRowView(rep), content: rep.content } });
      }
      // UNIFIED SECURITY PROGRAM — the client's whole Veriark program (Detect · Fix · Comply) on one
      // surface, plus ONE cross-product proof ledger. The unification is a single normalized proof-record
      // contract that every Veriark product emits (see `proofContract` below). Detect (Veriark SOC) is
      // wired to REAL data + real verifiable artifacts here. Fix (Estalon) and Comply (Entente) are
      // honest, labeled seams — they are separate Raptor-governed products with no shared client identity
      // or per-client proof feed YET, so we surface the lane + the contract they will emit into, and we do
      // NOT fabricate live data for them. They populate the same ledger once client-tagged proof lands.
      if (req.method === "GET" && p === "/api/portal/program") {
        const rows = await store.clientListIncidents(client.institution_id);
        // Per-row isolation: a single corrupt evidence blob must degrade ONE ledger line, never blank the
        // whole program surface (lanes + proof). Drop + log the unreadable row; keep everything else.
        const views = [];
        for (const r of rows) {
          try { views.push({ row: r, v: rowToView(r) }); }
          catch (e) { console.warn(`[program] skipping unreadable incident ${r && r.id}: ${e.message}`); }
        }
        const dropped = rows.length - views.length; // unreadable rows; excluded from EVERY count below so totals always foot
        const byStatus = (s) => views.filter((x) => x.v.status === s).length;
        const postures = (await store.listPostureReports(client.institution_id)).map(reportRowView);
        // Real, already-verifiable SOC proof records, newest first.
        const proof = [
          ...postures.map((r) => ({
            product: "soc", kind: "Posture report", ref: r.id,
            title: `Security posture · ${String(r.periodStart).slice(0, 10)} → ${String(r.periodEnd).slice(0, 10)}`,
            at: r.createdAt, hash: r.hash, anchored: !!r.anchored,
            verifyUrl: `/api/portal/posture-reports/${r.id}.html`,
          })),
          ...views.filter((x) => x.v.status === "resolved").map(({ row, v }) => ({
            product: "soc", kind: "Incident evidence", ref: v.ref,
            title: `Incident ${v.ref} — ${v.incident.summary}`,
            at: row.updated_at || row.created_at,
            // Surface the REAL evidence hash + anchor state (the ledger subtitle promises recompute-able
            // proof; incidents carry a signed, anchored EvidencePackage). null only if evidence is absent.
            hash: v.evidence ? v.evidence.hash : null,
            anchored: v.evidence ? !!v.evidence.anchored : null,
            verifyUrl: `/api/portal/incidents/${row.id}/report.html`,
          })),
        ].sort((a, b) => new Date(b.at) - new Date(a.at));
        await store.logAccess({ institutionId: client.institution_id, actorKind: "client", actor: client.username, action: "viewed_program" }).catch(() => {});
        return sendJSON(res, 200, {
          institution: { name: client.institution_name, slug: client.institution_slug },
          lanes: [
            {
              key: "detect", product: "Veriark SOC", title: "Detect & respond", live: true,
              blurb: "Governed detection and response. Every action is authorized deny-by-default, human-gated, and recorded as tamper-evident evidence.",
              stats: [
                { label: "incidents handled", v: views.length },
                { label: "contained", v: byStatus("resolved") },
                { label: "in progress", v: byStatus("held") + byStatus("approving") + byStatus("ingesting") },
                { label: "blocked by policy", v: byStatus("denied") },
              ],
            },
            {
              key: "fix", product: "Estalon", title: "Fix & remediate", live: false,
              blurb: "Autonomous vulnerability remediation with proof — prove-real → fix → prove-gone → attest. Operated by Veriark; your remediation attestations appear in the ledger below once connected.",
            },
            {
              key: "comply", product: "Entente", title: "Certify & comply", live: false,
              blurb: "CMMC / NIST 800-171 certification — controls, evidence, and OSCAL drafting. Operated by Veriark; your compliance attestations appear in the ledger below once connected.",
            },
          ],
          proof,
          degraded: dropped, // >0 only if a row was unreadable — surfaced so the totals above are never silently wrong
          // The one record shape EVERY Veriark product emits — this is what unifies the three products
          // into a single verifiable ledger. Surfaced so the contract is explicit, not implied.
          proofContract: { product: "soc | fix | comply", kind: "string", ref: "string", title: "string", at: "iso-8601", hash: "sha-256 hex (null if not a hashed artifact)", anchored: "bool | null", verifyUrl: "string — recompute & verify yourself" },
        });
      }
      return sendJSON(res, 404, { error: "not found" });
    }

    // ---- OPERATOR CONSOLE. Public API paths (config, auth, ingest) already returned above, so ANY
    // remaining /api/ path requires an authenticated analyst — allow-list + deny-all, so a future
    // route is authed BY DEFAULT rather than fail-open. ----
    const isApi = p.startsWith("/api/");
    const analyst = isApi ? await currentAnalyst(req) : null;
    if (isApi && !analyst) return sendJSON(res, 401, { error: "authentication required" });
    if (analyst) {
      // C8 — load this analyst's client scope ([] = unscoped = all clients).
      analyst.scopeIds = await store.analystScopes(analyst.id);
      // C8 — viewer is READ-ONLY: block every operator mutation (GET is always allowed; auth/logout exempt).
      if (req.method !== "GET" && !p.startsWith("/api/auth/") && p !== "/api/training/complete" && !canMutate(analyst.role)) {
        return sendJSON(res, 403, { error: "your role is viewer — read-only access" });
      }
      // C8 — a scoped analyst may only touch their assigned clients. Central guard over every
      // /api/institutions/:slug/* route (reads AND writes). Unknown slug falls through to the route's 404.
      const im = p.match(/^\/api\/institutions\/([^/]+)(?:\/|$)/);
      if (im && analyst.scopeIds.length) {
        const si = await store.getInstitutionBySlug(im[1]);
        if (si && !analyst.scopeIds.includes(si.id)) return sendJSON(res, 403, { error: "outside your assigned clients" });
      }
    }
    // Veriark training — analyst-gated, returns BOTH modules so an analyst can review exactly what
    // clients are trained on. A client session can NEVER reach this: currentAnalyst reads only the
    // vsoc_session cookie, so a customer (vsoc_client only) is already refused by the 401 gate above.
    if (analyst && req.method === "GET" && p === "/api/training") {
      const mine = await store.analystTrainingCompletions(analyst.id);
      const statusFor = (m) => {
        const row = mine.find((r) => r.module_id === m.id && r.module_version === m.version);
        return row ? { completed: true, at: row.completed_at, version: m.version } : { completed: false, version: m.version };
      };
      return sendJSON(res, 200, {
        modules: { analyst: MODULES.analyst, customer: MODULES.customer, grad: MODULES.grad },
        status: { analyst: statusFor(MODULES.analyst), customer: statusFor(MODULES.customer), grad: statusFor(MODULES.grad) },
        canViewTeam: analyst.role === "lead",
      });
    }
    // Team training-compliance overview (lead-only evidence view) for the STAFF modules' current versions:
    // grad onboarding (the new-hire use case) + the analyst operational module.
    if (analyst && req.method === "GET" && p === "/api/training/completions") {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "lead access required" });
      const modules = [];
      for (const mod of [MODULES.grad, MODULES.analyst]) {
        const rows = await store.trainingComplianceOverview(mod.id, mod.version);
        modules.push({
          id: mod.id, title: mod.title, version: mod.version,
          analysts: rows.map((r) => ({ username: r.username, displayName: r.display_name, role: r.role, completedAt: r.completed_at })),
        });
      }
      return sendJSON(res, 200, { modules });
    }

    // CSRF defense-in-depth atop SameSite=Strict: refuse a cross-origin state-changing request.
    if (isApi && req.method !== "GET") {
      const origin = req.headers.origin;
      if (origin && origin !== expectedOrigin(req)) return sendJSON(res, 403, { error: "cross-origin request refused" });
    }

    // Record THIS analyst's completion of a training module (viewer-exempt — every analyst is trained).
    // Idempotent per (analyst, module, current version); a genuinely NEW completion is mirrored to the
    // tamper-evident audit log (access_log), making it audit-backed SOC2/CMMC evidence. Honest: this
    // attests completion by an authenticated analyst at server time — not a proctored exam result.
    if (req.method === "POST" && p === "/api/training/complete") {
      const b = await body(req);
      const mod = MODULES[b.moduleId];
      if (!mod) return sendJSON(res, 400, { error: "unknown training module" });
      const rec = await store.recordTrainingCompletion({ analystId: analyst.id, username: analyst.username, moduleId: mod.id, moduleVersion: mod.version });
      if (rec) await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "training_completed", detail: `module ${mod.id} v${mod.version}` }).catch(() => {});
      const mine = await store.analystTrainingCompletions(analyst.id);
      const row = mine.find((r) => r.module_id === mod.id && r.module_version === mod.version);
      return sendJSON(res, 200, { recorded: true, alreadyRecorded: !rec, moduleId: mod.id, version: mod.version, at: row ? row.completed_at : null });
    }

    // Unified cross-client triage queue — every client's incidents in one prioritized view (the SOC queue).
    if (req.method === "GET" && p === "/api/incidents") {
      const rows = await store.listAll({ limit: url.searchParams.get("limit"), scopeIds: analyst.scopeIds });
      const total = await store.countIncidents(analyst.scopeIds);
      return sendJSON(res, 200, {
        incidents: rows.map((row) => ({ ...rowToView(row), institution: { name: row.institution_name, slug: row.institution_slug } })),
        total, truncated: total > rows.length, // never let a capped queue read as "all clear"
      });
    }

    // E5 — CTEM/ASM exposure surface: a client's exposures PRIORITIZED (exploitability × criticality ×
    // active-threat correlation with open incidents) + the continuous posture. Tenant-scoped.
    if (req.method === "GET" && p === "/api/exposures") {
      const exposures = await store.listExposures({ scopeIds: analyst.scopeIds });
      const active = await store.openIncidentTargets(analyst.scopeIds);
      const activeByAsset = new Map([...active].map(([asset, inc]) => [asset, inc]));
      // decorate with the owning client for the operator view — only the clients present in the (already
      // scoped) result set, so a scoped analyst's request never loads other tenants' names.
      const presentIds = new Set(exposures.map((e) => e.institution_id));
      const nameById = Object.fromEntries((await store.listInstitutions()).filter((i) => presentIds.has(i.id)).map((i) => [i.id, { name: i.name, slug: i.slug }]));
      const ranked = prioritize(exposures, activeByAsset).map((e) => ({ ...e, client: nameById[e.institution_id]?.name ?? null, slug: nameById[e.institution_id]?.slug ?? null }));
      return sendJSON(res, 200, { exposures: ranked, posture: exposurePosture(exposures, activeByAsset), remediationPlaybook: "exposure_remediation" });
    }
    // Governed exposure status transition (open → remediating → remediated → accepted). Audited; the
    // asset-touching remediation itself runs through the gated exposure_remediation playbook.
    m = p.match(/^\/api\/institutions\/([^/]+)\/exposures\/([^/]+)\/status$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const b = await body(req);
      if (!EXPOSURE_STATUSES.includes(b.status)) return sendJSON(res, 400, { error: `status must be one of ${EXPOSURE_STATUSES.join(", ")}` });
      const before = await store.getExposure(inst.id, m[2]);
      if (!before) return sendJSON(res, 404, { error: "exposure not found" });
      const updated = await store.setExposureStatus(inst.id, m[2], b.status);
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "exposure_status", institutionId: inst.id, detail: `${before.asset} · ${before.title}: ${before.status} → ${b.status}` }).catch(() => {});
      return sendJSON(res, 200, { exposure: updated });
    }
    // Demo: seed sample exposures for a client (operator-only), including one on an asset with an OPEN
    // incident so the active-threat correlation is visible. Clearly simulated.
    m = p.match(/^\/api\/institutions\/([^/]+)\/seed-exposures$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const active = await store.openIncidentTargets([inst.id]);
      const underAttack = [...active.keys()][0] || "WS-FIN-07"; // put a KEV CVE on a live-incident asset
      const seed = [
        { asset: underAttack, assetKind: "host", criticality: "crown_jewel", kind: "cve", title: "Remote code execution in exposed service", severity: "critical", cve: "CVE-2026-31337", cvss: 9.8, cvssVersion: "4.0", kev: true, epss: 0.94, source: "sim-scanner" },
        { asset: "vpn-gw-02", assetKind: "endpoint", criticality: "high", kind: "cve", title: "Authentication bypass in VPN gateway", severity: "high", cve: "CVE-2026-20110", cvss: 8.1, cvssVersion: "4.0", kev: true, epss: 0.61, source: "sim-scanner" },
        { asset: "web-dmz-01", assetKind: "host", criticality: "high", kind: "exposed_service", title: "RDP exposed to the internet (3389/tcp)", severity: "high", cve: null, cvss: 7.5, cvssVersion: "3.1", kev: false, epss: 0.22, source: "sim-asm" },
        { asset: "app-tier-07", assetKind: "host", criticality: "normal", kind: "misconfig", title: "TLS 1.0 still enabled", severity: "medium", cve: null, cvss: 5.3, cvssVersion: "3.1", kev: false, epss: 0.02, source: "sim-asm" },
        { asset: "svc-backup@" + inst.slug, assetKind: "account", criticality: "high", kind: "identity", title: "Service account without MFA", severity: "high", cve: null, cvss: null, kev: false, epss: null, source: "sim-asm" },
      ];
      const saved = [];
      for (const e of seed) saved.push(await store.upsertExposure(inst.id, e));
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "seed_exposures", institutionId: inst.id, detail: `${saved.length} simulated exposures (demo)` }).catch(() => {});
      return sendJSON(res, 201, { seeded: saved.length });
    }

    // E4 — ITDR identity lens: identity-plane threats grouped by subject (account/source), ranked by risk.
    // Tenant-scoped (scopeIds in the query). The governed response is the account_compromise playbook,
    // runnable on the underlying incident (same gated + anchored + signed spine).
    if (req.method === "GET" && p === "/api/identities") {
      const rows = await store.identityIncidents({ scopeIds: analyst.scopeIds, ruleKeys: identityRuleKeys() });
      return sendJSON(res, 200, { identities: buildIdentityLens(rows), responsePlaybook: "account_compromise" });
    }

    // Operational SLA/metrics dashboard — aggregated over all incidents (or one client via ?slug=).
    if (req.method === "GET" && p === "/api/metrics") {
      const slug = url.searchParams.get("slug");
      let institutionId = null, custom = null;
      if (slug && slug !== "__all__") {
        const inst = await store.getInstitutionBySlug(slug);
        if (!inst) return sendJSON(res, 404, { error: `unknown institution "${slug}"` });
        // C8 scope guard: a query-param client selector must NOT bypass per-client scope. institutionId
        // takes precedence over scopeIds in store.metrics, so an out-of-scope slug here would leak another
        // tenant's aggregates — refuse it (the path-guard covers /api/institutions/:slug but not ?slug=).
        if (analyst.scopeIds.length && !analyst.scopeIds.includes(inst.id)) return sendJSON(res, 403, { error: "outside your assigned clients" });
        institutionId = inst.id; custom = inst.sla_windows || null;
      }
      // Resolved windows = defaults overlaid with this client's contracted overrides (if any).
      return sendJSON(res, 200, { metrics: await store.metrics({ institutionId, scopeIds: analyst.scopeIds }), slaWindows: { ...SLA_MINUTES, ...(custom || {}) }, slaContracted: Boolean(custom) });
    }

    if (p === "/api/institutions") {
      // C8: a scoped analyst only sees (and can select) their assigned clients — don't leak the full roster.
      if (req.method === "GET") {
        const all = await store.listInstitutions();
        const list = analyst.scopeIds.length ? all.filter((i) => analyst.scopeIds.includes(i.id)) : all;
        return sendJSON(res, 200, { institutions: list });
      }
      if (req.method === "POST") {
        if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can add a client institution" });
        const b = await body(req);
        const nm = String(b.name ?? "").trim().slice(0, 200);
        const slug = String(b.slug ?? "").trim().toLowerCase();
        if (!nm) return sendJSON(res, 400, { error: "name is required" });
        // Slug is server-validated, not just client-slugified: it lands in the ingest URL + route paths,
        // so it must be lowercase alnum + single dashes, 2–60 chars (no slashes/spaces/unicode).
        if (!/^[a-z0-9][a-z0-9-]{0,58}[a-z0-9]$/.test(slug)) {
          return sendJSON(res, 400, { error: "slug must be 2–60 chars: lowercase letters, numbers, and single dashes" });
        }
        const created = await store.createInstitution({ name: nm, slug, raptorTenant: b.raptorTenant ?? null });
        await store.logAccess({ institutionId: created.id, actorKind: "analyst", actor: analyst.username, action: "institution_created", detail: `onboarded ${nm} (${slug})` }).catch(() => {});
        return sendJSON(res, 200, { institution: created });
      }
    }

    // Create the first (or an additional) CLIENT PORTAL login for an institution, during onboarding.
    // Lead-only. The server GENERATES a one-time password and returns it ONCE (never stored in plaintext,
    // never retrievable again) — the lead hands it to the client. A duplicate username is refused rather
    // than silently updated, so we never show a temp password that wouldn't actually work.
    m = p.match(/^\/api\/institutions\/([^/]+)\/clients$/);
    if (req.method === "POST" && m) {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can create a client login" });
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const b = await body(req);
      const username = String(b.username ?? "").trim().slice(0, 128);
      const displayName = String(b.displayName ?? "").trim().slice(0, 128);
      if (!username || !displayName) return sendJSON(res, 400, { error: "username and displayName are required" });
      const tempPassword = genTempPassword();
      const { salt, hash } = await hashPassword(tempPassword);
      // Atomic create-if-absent: the UNIQUE(username) constraint is the arbiter, so we never return a temp
      // password for a login we didn't actually create (no check-then-insert race).
      const client = await store.createClientUserIfAbsent({ institutionId: inst.id, username, displayName, passwordHash: hash, passwordSalt: salt });
      if (!client) return sendJSON(res, 409, { error: `a client login already exists for "${username}"` });
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, action: "client_user_created", detail: `login for ${username}` }).catch(() => {});
      await gov.ingestEvents("veriark-soc", randomUUID(), [
        { event_type: "client_user_created", event_payload: { actor: analyst.username, institution: inst.slug, username }, idempotency_key: `clientuser:${client.id}` },
      ]).catch(() => {});
      return sendJSON(res, 201, { client: { username: client.username, displayName: client.display_name }, tempPassword });
    }

    if (p === "/api/analysts") {
      if (req.method === "GET") return sendJSON(res, 200, { analysts: await store.listAnalysts(), me: publicAnalyst(analyst) });
    }

    // ---- C8/C9: team admin (roles + scopes), on-call ----
    // Team view: analysts with role + scopes, the client list, and the current on-call (lead-only).
    if (req.method === "GET" && p === "/api/team") {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can manage the team" });
      const onCall = await currentOnCall();
      return sendJSON(res, 200, {
        analysts: await store.listAnalystsWithScopes(),
        institutions: (await store.listInstitutions()).map((i) => ({ slug: i.slug, name: i.name })),
        onCall: onCall ? { id: onCall.id, username: onCall.username, displayName: onCall.display_name } : null,
        invites: (await store.listAnalystInvites()).map((v) => ({ id: v.id, username: v.username, displayName: v.display_name, role: v.role, status: v.effectiveStatus, invitedBy: v.invited_by, expiresAt: v.expires_at, createdAt: v.created_at, acceptedAt: v.accepted_at })),
      });
    }
    // Invite a new analyst (lead-only). Generates a SINGLE-USE, EXPIRING invite; returns the link ONCE
    // (the token's hash is stored, never the token). The invitee sets their own password to create the account.
    if (req.method === "POST" && p === "/api/invites") {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can invite analysts" });
      const b = await body(req);
      const username = String(b.username ?? "").trim().toLowerCase().slice(0, 64);
      const displayName = String(b.displayName ?? "").trim().slice(0, 128);
      const role = String(b.role ?? "");
      const slugs = Array.isArray(b.slugs) ? b.slugs.map((s) => String(s).slice(0, 128)) : [];
      if (!/^[a-z0-9._-]{3,64}$/.test(username)) return sendJSON(res, 400, { error: "username must be 3–64 chars: lowercase letters, digits, dot, underscore, hyphen" });
      if (!displayName) return sendJSON(res, 400, { error: "a display name is required" });
      if (!["viewer", "junior", "senior", "lead"].includes(role)) return sendJSON(res, 400, { error: "role must be viewer, junior, senior, or lead" });
      if (await store.getAnalystByUsername(username)) return sendJSON(res, 409, { error: `an analyst named "${username}" already exists` });
      if (await store.hasValidPendingInvite(username)) return sendJSON(res, 409, { error: `there is already a pending invite for "${username}" — revoke it first to issue a new one` });
      const { token, hash } = newSessionToken();
      const expiresAt = new Date(Date.now() + INVITE_TTL_MS);
      const inv = await store.createAnalystInvite({ tokenHash: hash, username, displayName, role, scopeSlugs: slugs, invitedBy: analyst.username, expiresAt });
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "analyst_invite_created", detail: `invited ${username} as ${role}${slugs.length ? ` · scope ${slugs.join(", ")}` : ""}` }).catch(() => {});
      // token in the FRAGMENT — never sent to the server, so it can't be logged by any proxy/CDN.
      const link = `${publicUrl || expectedOrigin(req)}/invite#${token}`;
      return sendJSON(res, 201, { invite: { id: inv.id, username, role, expiresAt }, link });
    }
    // Revoke a pending invite (lead-only).
    m = p.match(/^\/api\/invites\/([^/]+)\/revoke$/);
    if (req.method === "POST" && m) {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can revoke invites" });
      const r = await store.revokeAnalystInvite(m[1]);
      if (!r) return sendJSON(res, 409, { error: "invite is not pending (already accepted, revoked, or unknown)" });
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "analyst_invite_revoked", detail: `invite ${m[1]}` }).catch(() => {});
      return sendJSON(res, 200, { ok: true });
    }
    // Set an analyst's client scope (lead-only). Body: { slugs: [...] }; [] = unscoped (all clients).
    m = p.match(/^\/api\/analysts\/([^/]+)\/scopes$/);
    if (req.method === "POST" && m) {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can set an analyst's client scope" });
      if (!(await store.getAnalystById(m[1]))) return sendJSON(res, 404, { error: "analyst not found" });
      const b = await body(req);
      const slugs = Array.isArray(b.slugs) ? b.slugs : [];
      const ids = [];
      for (const s of slugs) { const si = await store.getInstitutionBySlug(String(s)); if (si) ids.push(si.id); }
      await store.setAnalystScopes(m[1], ids);
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "scope_change", detail: `${m[1]} → ${ids.length ? slugs.join(", ") : "all clients"}` }).catch(() => {});
      return sendJSON(res, 200, { ok: true, scopes: slugs });
    }
    // On-call: who is responsible right now. GET any operator; POST lead-only.
    if (p === "/api/on-call") {
      if (req.method === "GET") { const oc = await currentOnCall(); return sendJSON(res, 200, { onCall: oc ? { id: oc.id, username: oc.username, displayName: oc.display_name } : null }); }
      if (req.method === "POST") {
        if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can set the on-call responder" });
        const b = await body(req);
        const target = b.analystId ? await store.getAnalystById(b.analystId) : null;
        if (b.analystId && !target) return sendJSON(res, 400, { error: "unknown analyst" });
        // C9: on-call must be able to ACT — a read-only viewer would silently dead-letter every routed/
        // escalated incident. Refuse it at set-time (the one place we can prevent the dead-letter).
        if (target && !canMutate(target.role)) return sendJSON(res, 400, { error: "a viewer is read-only and cannot be on-call — choose a junior, senior, or lead" });
        await store.setSetting("on_call", b.analystId ? { analystId: b.analystId } : null);
        await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "on_call_set", detail: target ? `on-call → ${target.username}` : "on-call cleared" }).catch(() => {});
        return sendJSON(res, 200, { onCall: target ? { id: target.id, username: target.username, displayName: target.display_name } : null });
      }
    }
    m = p.match(/^\/api\/analysts\/([^/]+)\/role$/);
    if (req.method === "POST" && m) {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can change an analyst's role (the earned-autonomy ladder)" });
      const b = await body(req);
      if (!ROLES.includes(b.role)) return sendJSON(res, 400, { error: "role must be viewer, junior, senior, or lead" });
      let updated;
      try { updated = await store.setAnalystRole(m[1], b.role); }
      catch (e) { if (e.code === "LAST_LEAD") return sendJSON(res, 409, { error: "cannot demote the last lead — promote another lead first" }); throw e; }
      if (!updated) return sendJSON(res, 404, { error: "analyst not found" });
      // audit the privilege change to BOTH the local tamper-evident log and Raptor's append-only ledger
      await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "role_change", detail: `set ${updated.username} → ${updated.role}` }).catch(() => {});
      await gov.ingestEvents("veriark-soc", randomUUID(), [
        { event_type: "analyst_role_change", event_payload: { actor: analyst.username, subject: updated.username, new_role: updated.role }, idempotency_key: `role:${updated.id}:${updated.role}:${Date.now()}` },
      ]).catch(() => {});
      return sendJSON(res, 200, { analyst: publicAnalyst(updated) });
    }

    // Phase 6: per-engagement DPA terms (set at onboarding) + least-privilege access-log review
    m = p.match(/^\/api\/institutions\/([^/]+)\/engagement$/);
    if (m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (req.method === "GET") return sendJSON(res, 200, { engagement: await store.getEngagement(inst.id) });
      if (req.method === "POST") {
        if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can set engagement / DPA terms" });
        const b = await body(req);
        // Guard the DESTRUCTIVE knob: an unvalidated retention could, on the next purge sweep,
        // irreversibly delete a tenant's incidents. Require a sane integer window.
        if (b.retentionDays !== undefined && b.retentionDays !== null &&
            (!Number.isInteger(b.retentionDays) || b.retentionDays < 7 || b.retentionDays > 3650)) {
          return sendJSON(res, 400, { error: "retentionDays must be an integer between 7 and 3650 (days)" });
        }
        // Per-engagement SLA windows (contracted response deadlines). Validated to integer minutes 1–10080.
        let slaWindows; // undefined → leave unchanged; object → set; null → clear to defaults
        if (b.slaWindows !== undefined) {
          const v = validSlaWindows(b.slaWindows);
          if (v.error) return sendJSON(res, 400, { error: v.error });
          slaWindows = v.windows;
        }
        // Client alert webhook (optional). Empty/null clears it (operator channel still fires). Must be a
        // real http(s) URL — we POST incident notifications to it, so a bad value would silently never deliver.
        let alertWebhookUrl; // undefined → unchanged; "" / null → clear; string → set
        if (b.alertWebhookUrl !== undefined) {
          const raw = b.alertWebhookUrl;
          if (raw === null || raw === "") alertWebhookUrl = null;
          else if (typeof raw !== "string" || raw.length > 2048) return sendJSON(res, 400, { error: "alertWebhookUrl must be a URL under 2048 chars" });
          else {
            let u; try { u = new URL(raw); } catch { return sendJSON(res, 400, { error: "alertWebhookUrl must be a valid URL" }); }
            if (u.protocol !== "https:" && u.protocol !== "http:") return sendJSON(res, 400, { error: "alertWebhookUrl must be http(s)" });
            const blocked = await webhookBlockedReason(raw); // refuse private/loopback/metadata at set time (SSRF)
            if (blocked) return sendJSON(res, 400, { error: `alertWebhookUrl ${blocked}` });
            alertWebhookUrl = raw;
          }
        }
        // Posture-report cadence (D5): off | weekly | monthly.
        let reportCadence;
        if (b.reportCadence !== undefined) {
          if (!["off", "weekly", "monthly"].includes(b.reportCadence)) return sendJSON(res, 400, { error: "reportCadence must be off, weekly, or monthly" });
          reportCadence = b.reportCadence;
        }
        const updated = await store.setEngagement(m[1], { dataResidency: b.dataResidency, accessScope: b.accessScope, retentionDays: b.retentionDays, dpaVersion: b.dpaVersion, slaWindows, alertWebhookUrl, reportCadence });
        if (!updated) return sendJSON(res, 404, { error: "institution not found" });
        const detailMsg = b.alertWebhookUrl !== undefined ? (alertWebhookUrl ? "client alert webhook set" : "client alert webhook cleared")
          : b.slaWindows !== undefined ? "SLA windows updated" : (b.dpaVersion ? `DPA ${b.dpaVersion}` : "terms updated");
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, action: "engagement_set", detail: detailMsg }).catch(() => {});
        return sendJSON(res, 200, { engagement: updated });
      }
    }
    m = p.match(/^\/api\/institutions\/([^/]+)\/access-log$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can review the access log" });
      return sendJSON(res, 200, { accessLog: await store.listAccessLog(inst.id, url.searchParams.get("limit")) });
    }

    // Cross-client operator AUDIT feed — every consequential action across all clients + global events.
    if (req.method === "GET" && p === "/api/audit") {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can review the operator audit log" });
      return sendJSON(res, 200, { audit: await store.listAuditLog({ limit: url.searchParams.get("limit") }) });
    }
    // Verify the audit hash chain — proves no chained entry was altered, reordered, or deleted.
    if (req.method === "GET" && p === "/api/audit/verify") {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can verify the audit log" });
      return sendJSON(res, 200, { result: await store.verifyAuditChain() });
    }

    // Offboard / purge an institution — permanently delete it and ALL its incidents/clients/logs.
    // Lead-only + require ?confirm=<slug> so a destructive call can never be made by accident.
    m = p.match(/^\/api\/institutions\/([^/]+)$/);
    if (req.method === "DELETE" && m) {
      if (analyst.role !== "lead") return sendJSON(res, 403, { error: "only a lead can offboard an institution" });
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      // STRONG confirm: require the exact institution NAME, not the path slug. The slug is already in
      // the URL, so ?confirm=<slug> is trivially auto-echoed by any client; the name is not, so this
      // is real friction against a mistyped-slug or a scripted accidental delete.
      if (url.searchParams.get("confirm") !== inst.name) {
        return sendJSON(res, 400, { error: `destructive and irreversible — re-send with ?confirm=<exact institution name> i.e. ?confirm=${encodeURIComponent(inst.name)} to permanently delete "${inst.name}" and ALL its incidents, client users, and access logs` });
      }
      // PROVENANCE (fail-closed): record the erasure to Raptor's append-only ledger BEFORE destroying
      // anything. An irreversible, compliance-relevant erasure that cannot be durably audited is
      // REFUSED — never deleted silently. (Mirrors the approve() anchor-before-action invariant.)
      // execution_id = inst.id + a stable idempotency_key → a retry is idempotent, not a 409.
      try {
        await gov.ingestEvents("veriark-soc", inst.id, [
          { event_type: "institution_offboarded", event_payload: { actor: analyst.username, slug: inst.slug, name: inst.name }, idempotency_key: `offboard:${inst.id}` },
        ]);
      } catch (err) {
        return sendJSON(res, 502, { error: `offboard refused: the erasure could not be sealed to the ledger, so nothing was deleted (${err.message})` });
      }
      // Audit the offboard BEFORE deleting, so the record is written while the institution_id is valid;
      // the FK then DETACHES it (→ NULL) rather than erasing it. The offboard is thus permanently recorded.
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, action: "institution_offboarded", detail: `offboarded ${inst.name} (${inst.slug})` }).catch(() => {});
      const removed = await store.deleteInstitution(inst.id);
      return sendJSON(res, 200, { deleted: { slug: inst.slug, name: inst.name, ...removed } });
    }

    // tenant-scoped incident routes
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents$/);
    if (m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (req.method === "GET") {
        const rows = await store.list(inst.id, { status: url.searchParams.get("status") || undefined });
        return sendJSON(res, 200, { incidents: rows.map(rowToView) });
      }
      if (req.method === "POST") {
        const { row } = await createGovernedIncident(inst, normalizeAlert("generic", sampleAlert()));
        return sendJSON(res, 200, { incident: rowToView(row) });
      }
    }

    // evidence-grade incident report (the client deliverable) — JSON or a standalone HTML document
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/report(\.html)?$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const row = await store.get(inst.id, m[2]);
      if (!row) return sendJSON(res, 404, { error: "incident not found" });
      if (row.status !== "resolved") return sendJSON(res, 409, { error: "no evidence package yet — the incident is not resolved" });
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: row.id, action: "viewed_report" }).catch(() => {});
      const report = buildReport(inst, row);
      if (m[3] === ".html") { res.writeHead(200, htmlSecurityHeaders(REPORT_CSP)); return res.end(renderReportHTML(report)); }
      return sendJSON(res, 200, { report });
    }

    // QA sign-off (a lead, not the approver) — append-only attestation referencing the evidence hash
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/qa$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const row = await store.get(inst.id, m[2]);
      if (!row) return sendJSON(res, 404, { error: "incident not found" });
      if (!canQA(analyst, row)) {
        const why = analyst.role !== "lead" ? "QA sign-off requires a lead"
          : row.status !== "resolved" ? "only a contained (resolved) incident can be QA-signed"
          : row.qa ? "already QA-signed"
          : "separation of duties: the approver cannot also QA-sign their own work";
        return sendJSON(res, 403, { error: why });
      }
      const updated = await store.qaSignoff(inst.id, m[2], analyst);
      if (!updated) return sendJSON(res, 409, { error: "could not QA-sign (state changed)" });
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: updated.id, action: "qa_signoff", detail: `QA sign-off on ${updated.ref}` }).catch(() => {});
      await gov.ingestEvents("veriark-soc", updated.exec_id, [
        { event_type: "qa_signoff", event_payload: { reviewer: analyst.username, evidence_hash: updated.evidence?.hash }, idempotency_key: `${updated.exec_id}:qa_signoff` },
      ]).catch(() => {});
      return sendJSON(res, 200, { incident: rowToView(updated) });
    }

    // approve / reject
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/(approve|reject)$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const id = m[2];

      if (m[3] === "reject") {
        const row = await store.get(inst.id, id);
        if (!row) return sendJSON(res, 404, { error: "incident not found" });
        if (row.status !== "held") return sendJSON(res, 409, { error: `incident is "${row.status}", not held` });
        const rejected = await store.setStatus(inst.id, id, "rejected");
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: id, action: "reject", detail: `declined containment of ${rejected.ref}` }).catch(() => {});
        return sendJSON(res, 200, { incident: rowToView(rejected) });
      }

      const row0 = await store.get(inst.id, id);
      if (!row0) return sendJSON(res, 404, { error: "incident not found" });
      if (row0.status !== "held") return sendJSON(res, 409, { error: `incident is "${row0.status}", not held (already in progress or closed)` });
      // EARNED-AUTONOMY LADDER: a junior cannot authorize a critical containment, etc. Checked before
      // the claim so a blocked analyst never burns a claim — the incident stays held for a higher role.
      if (!canApprove(analyst.role, row0.severity)) {
        return sendJSON(res, 403, { error: `approving a ${row0.severity} containment requires a ${minRoleFor(row0.severity)} — your role is ${analyst.role}`, requiresRole: minRoleFor(row0.severity) });
      }

      const claimed = await store.claim(inst.id, id);
      if (!claimed) {
        const row = await store.get(inst.id, id);
        return sendJSON(res, 409, { error: `incident is "${row ? row.status : "gone"}", not held (already in progress or closed)` });
      }
      const state = rowToState(claimed);
      try {
        await eng.approve(state, analyst.username);
        const final = await store.update(inst.id, id, state, analyst.id);
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: id, action: "approve", detail: `approved containment of ${final.ref} → ${final.status}` }).catch(() => {});
        return sendJSON(res, 200, { incident: rowToView(final) });
      } catch (e) {
        if (state.status === "resolved" || state.status === "failed" || state.action) {
          await store.update(inst.id, id, state, analyst.id);
        } else {
          await store.setStatus(inst.id, id, "held");
        }
        const after = await store.get(inst.id, id);
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: id, action: "approve", detail: `approved ${after.ref}; containment ${after.status} (${e.message})` }).catch(() => {});
        return sendJSON(res, 200, { incident: rowToView(after), error: e.message });
      }
    }

    // Case management — assignment + append-only analyst notes (any authenticated analyst; operational,
    // never part of the client report or the anchored evidence).
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/assign$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const b = await body(req);
      if (b.analystId && !(await store.getAnalystById(b.analystId))) return sendJSON(res, 400, { error: "unknown analyst" });
      const updated = await store.assignIncident(inst.id, m[2], b.analystId ?? null); // null clears the assignment
      if (!updated) return sendJSON(res, 404, { error: "incident not found" });
      const assignee = b.analystId ? (await store.getAnalystById(b.analystId)) : null;
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: m[2], action: "assign", detail: assignee ? `assigned ${updated.ref} to ${assignee.username}` : `unassigned ${updated.ref}` }).catch(() => {});
      return sendJSON(res, 200, { incident: rowToView(updated) });
    }
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/notes$/);
    if (m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (!(await store.get(inst.id, m[2]))) return sendJSON(res, 404, { error: "incident not found" });
      if (req.method === "GET") return sendJSON(res, 200, { notes: await store.listNotes(inst.id, m[2]) });
      if (req.method === "POST") {
        const b = await body(req);
        const text = String(b.body ?? "").trim();
        if (!text) return sendJSON(res, 400, { error: "a note can't be empty" });
        if (text.length > 4000) return sendJSON(res, 400, { error: "note too long (max 4000 characters)" });
        const note = await store.addNote(inst.id, m[2], { authorAnalystId: analyst.id, authorName: analyst.display_name, body: text });
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: m[2], action: "note_added", detail: "added a case note" }).catch(() => {});
        return sendJSON(res, 201, { note });
      }
    }

    // Alert history for an incident — who was notified, when, and whether delivery succeeded.
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/alerts$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (!(await store.get(inst.id, m[2]))) return sendJSON(res, 404, { error: "incident not found" });
      return sendJSON(res, 200, { alerts: await store.alertsForIncident(inst.id, m[2]) });
    }

    // ---- A4: detection coverage ----
    // The correlation rules the SOC is actively watching for (what Veriark detects on its own).
    if (req.method === "GET" && p === "/api/detection-rules") {
      return sendJSON(res, 200, { rules: detectionCatalogue() });
    }

    // ---- A6: searchable event store ----
    // Query the raw telemetry. Operator-scope; ?institution=<slug> narrows to one client.
    if (req.method === "GET" && p === "/api/events") {
      const slug = url.searchParams.get("institution");
      let institutionId = null;
      if (slug && slug !== "__all__") {
        const inst = await store.getInstitutionBySlug(slug);
        if (!inst) return sendJSON(res, 404, { error: `unknown institution "${slug}"` });
        // C8 scope guard (see /api/metrics): institutionId overrides scopeIds in searchEvents, so an
        // out-of-scope ?institution= would leak another tenant's raw telemetry. Refuse it.
        if (analyst.scopeIds.length && !analyst.scopeIds.includes(inst.id)) return sendJSON(res, 403, { error: "outside your assigned clients" });
        institutionId = inst.id;
      }
      const result = await store.searchEvents({
        institutionId,
        scopeIds: analyst.scopeIds,
        eventType: url.searchParams.get("eventType") || null,
        field: url.searchParams.get("field") || null,
        value: url.searchParams.get("value"),
        q: url.searchParams.get("q") || null,
        limit: url.searchParams.get("limit"),
        beforeId: url.searchParams.get("before") || null,
      });
      return sendJSON(res, 200, result);
    }

    // Pivot: the raw events that triggered a detection incident — reconstructed from its detect key + rule.
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/triggering-events$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const incRow = await store.get(inst.id, m[2]);
      if (!incRow) return sendJSON(res, 404, { error: "incident not found" });
      if (incRow.source !== "veriark-detection") return sendJSON(res, 400, { error: "this incident is not a Veriark detection — it has no correlated events" });
      const tr = await reconstructTriggeringEvents(inst, incRow);
      if (!tr.rule) return sendJSON(res, 422, { error: "could not reconstruct the detection query for this incident" });
      return sendJSON(res, 200, { events: tr.events, rule: tr.rule, entity: tr.entity });
    }

    // ---- B7: governed agentic SOC — AI investigation of one incident ----
    // POST runs a governed investigation (authorize → bounded recorded read-tools → verdict → anchored
    // evidence); the agent CANNOT act, its recommendation pre-fills the human gate. GET lists prior runs.
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/investigations$/);
    if (m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const incRow = await store.get(inst.id, m[2]);
      if (!incRow) return sendJSON(res, 404, { error: "incident not found" });
      if (req.method === "GET") {
        return sendJSON(res, 200, { agentLive, reasoner: reasoner.label, investigations: (await store.listInvestigations(inst.id, incRow.id)).map(investigationView) });
      }
      if (req.method === "POST") {
        // Bound how often one operator can fire a (metered, under a live model) investigation.
        const rl = investigationLimiter.check(`invest:${analyst.id}`);
        if (!rl.allowed) return sendJSON(res, 429, { error: `too many investigations — wait ${Math.ceil(rl.retryAfterMs / 1000)}s`, retryAfterMs: rl.retryAfterMs });
        const rec = await investigator.investigate(incidentForAgent(incRow), {
          rawTools: buildInvestigatorTools(inst, incRow), actor: analyst.username,
        });
        if (rec.status === "denied") {
          await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "ai_investigation_denied", institutionId: inst.id, incidentId: incRow.id, detail: `${incRow.ref}: ${rec.denyReason}` }).catch(() => {});
          return sendJSON(res, 403, { error: rec.denyReason, denied: true });
        }
        rec.createdBy = analyst.username;
        const saved = await store.insertInvestigation(inst.id, incRow.id, rec);
        await store.logAccess({ actorKind: "analyst", actor: analyst.username, action: "ai_investigation", institutionId: inst.id, incidentId: incRow.id, detail: `${incRow.ref}: ${rec.assessment.disposition} (${rec.reasoner}, ${rec.toolCalls.length} reads)` }).catch(() => {});
        return sendJSON(res, 201, { investigation: investigationView(saved) });
      }
    }

    // ---- D5: posture reports (operator) ----
    m = p.match(/^\/api\/institutions\/([^/]+)\/posture-reports$/);
    if (m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      if (req.method === "GET") return sendJSON(res, 200, { reports: (await store.listPostureReports(inst.id)).map(reportRowView) });
      if (req.method === "POST") {
        const b = await body(req);
        const days = Number(b.periodDays);
        const windowDays = Number.isInteger(days) && days >= 1 && days <= 366 ? days : 30;
        const until = new Date(); const since = new Date(until.getTime() - windowDays * 86_400_000);
        const row = await generatePostureReport(inst, { since: since.toISOString(), until: until.toISOString(), cadence: "on_demand", generatedBy: analyst.username });
        return sendJSON(res, 201, { report: reportRowView(row) });
      }
    }
    m = p.match(/^\/api\/institutions\/([^/]+)\/posture-reports\/([^/]+?)(\.html)?$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const rep = await store.getPostureReport(inst.id, m[2]);
      if (!rep) return sendJSON(res, 404, { error: "report not found" });
      if (m[3] === ".html") { res.writeHead(200, htmlSecurityHeaders(REPORT_CSP)); return res.end(renderPostureHTML(postureReportForRender(rep))); }
      return sendJSON(res, 200, { report: { ...reportRowView(rep), content: rep.content } });
    }
    // Demo: generate a burst of raw auth-failure events from one source so the brute-force rule fires and
    // the SOC raises its OWN incident (operator-triggered, mirrors "simulate alert").
    m = p.match(/^\/api\/institutions\/([^/]+)\/simulate-attack$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const ip = `203.0.113.${1 + (Date.now() % 250)}`; // TEST-NET; varies per run so each sim is its own entity
      const acct = `user${Date.now() % 1000}@${inst.slug}`; // the account under identity attack this run
      const events = [
        // network/credential: a brute-force burst from one source (source-subject)
        ...Array.from({ length: 14 }, (_, k) => ({ eventType: "auth_failure", data: { source_ip: ip, actor: `user${k % 4}` } })),
        // E4 identity plane: an account-takeover attempt — MFA push-bombing then impossible travel
        ...Array.from({ length: 7 }, () => ({ eventType: "mfa_challenge", data: { actor: acct } })),
        { eventType: "auth_success", data: { actor: acct, country: "US" } },
        { eventType: "auth_success", data: { actor: acct, country: "RU" } },
      ];
      const inserted = await store.insertEvents(inst.id, events);
      const raised = await runDetection(inst, inserted);
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, action: "simulate_attack", detail: `${events.length} events — credential attack from ${ip} + identity attack on ${acct}` }).catch(() => {});
      return sendJSON(res, 201, { ingested: inserted.length, detections: raised.map((r) => ({ ref: r.ref, summary: r.summary })) });
    }

    // ---- governed response playbooks (SOAR) ----
    // The library of available playbooks (any analyst may read).
    if (req.method === "GET" && p === "/api/playbooks") {
      return sendJSON(res, 200, { playbooks: playbookCatalogue() });
    }
    // Start a playbook run on an incident. Starting is not the consequential act (each step is gated on
    // approval) so any analyst may start; the earned-autonomy ladder still gates every consequential step.
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/playbook$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const incRow = await store.get(inst.id, m[2]);
      if (!incRow) return sendJSON(res, 404, { error: "incident not found" });
      const b = await body(req);
      const pb = getPlaybook(String(b.playbookKey ?? ""));
      if (!pb) return sendJSON(res, 400, { error: "unknown playbook" });
      const run = await store.createPlaybookRun(inst.id, { incidentId: incRow.id, playbook: pb, createdBy: analyst.username });
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: incRow.id, action: "playbook_started", detail: `${pb.name} (${pb.key})` }).catch(() => {});
      await advanceRun(inst, incRow, run);
      return sendJSON(res, 201, { run: await runViewById(inst.id, incRow.id, run.id) });
    }
    // The governed response runs for an incident (with per-step decision + approval + evidence).
    m = p.match(/^\/api\/institutions\/([^/]+)\/incidents\/([^/]+)\/playbook-runs$/);
    if (req.method === "GET" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const runs = await store.listRunsForIncident(inst.id, m[2]);
      return sendJSON(res, 200, { runs: runs.map(runToView) });
    }
    // Approve or skip a HELD step. Approve = execute it (ladder-gated on severity); skip = decline it (any
    // analyst — a framed "do nothing" per step). Either way the run then advances to the next step.
    m = p.match(/^\/api\/institutions\/([^/]+)\/playbook-steps\/([^/]+)\/(approve|skip)$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const step = await store.getStep(inst.id, m[2]);
      if (!step) return sendJSON(res, 404, { error: "step not found" });
      if (step.status !== "held") return sendJSON(res, 409, { error: `step is "${step.status}", not held` });
      const run = await store.getRun(inst.id, step.run_id);
      const incRow = await store.get(inst.id, run.incident_id);
      if (!incRow) return sendJSON(res, 404, { error: "incident not found" });

      if (m[3] === "skip") {
        const b = await body(req);
        const reason = String(b.reason ?? "").trim().slice(0, 500);
        // Guarded: only skip if still held (can't clobber an approve that just claimed the step).
        const skipped = await store.skipStepIfHeld(inst.id, step.id, reason ? `skipped: ${reason}` : "skipped by analyst");
        if (!skipped) return sendJSON(res, 409, { error: "step is no longer held (already in progress or closed)" });
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: run.incident_id, action: "playbook_step_skipped", detail: `${step.action} (${run.playbook_key})` }).catch(() => {});
        await advanceRun(inst, incRow, run);
        return sendJSON(res, 200, { run: await runViewById(inst.id, run.incident_id, run.id) });
      }

      // approve → earned-autonomy ladder on the incident's severity (same gate as single containment)
      if (!canApprove(analyst.role, incRow.severity)) {
        return sendJSON(res, 403, { error: `approving a ${incRow.severity} step requires a ${minRoleFor(incRow.severity)} — your role is ${analyst.role}`, requiresRole: minRoleFor(incRow.severity) });
      }
      const claimed = await store.claimStep(inst.id, step.id); // at-most-once
      if (!claimed) return sendJSON(res, 409, { error: "step is no longer held (already in progress or closed)" });
      const stepDef = { action: step.action, title: step.title, operation: step.operation, autoSafe: step.auto_safe };
      try {
        const out = await pbEngine.executeStep({ step: stepDef, incident: incidentForEngine(incRow), decision: step.decision, execId: step.exec_id, approver: analyst.username });
        await store.updateStep(inst.id, step.id, { status: out.status, approval: out.approval, action: out.action, evidence: out.evidence, approverAnalystId: analyst.id, detail: out.detail });
        await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: run.incident_id, action: "playbook_step_approved", detail: `${step.action} → ${out.status} (${run.playbook_key})` }).catch(() => {});
        if (out.status === "done" || out.status === "failed") await advanceRun(inst, incRow, run);
        return sendJSON(res, 200, { run: await runViewById(inst.id, run.incident_id, run.id) });
      } catch (e) {
        await store.updateStep(inst.id, step.id, { status: "held" }); // anchor failed → release the claim for retry
        return sendJSON(res, 200, { error: e.message, run: await runViewById(inst.id, run.incident_id, run.id) });
      }
    }
    // Abort a run: remaining pending/held steps are skipped (recorded), the run is marked aborted.
    m = p.match(/^\/api\/institutions\/([^/]+)\/playbook-runs\/([^/]+)\/abort$/);
    if (req.method === "POST" && m) {
      const inst = await store.getInstitutionBySlug(m[1]);
      if (!inst) return sendJSON(res, 404, { error: `unknown institution "${m[1]}"` });
      const run = await store.getRun(inst.id, m[2]);
      if (!run) return sendJSON(res, 404, { error: "run not found" });
      // Same per-run mutex as advanceRun: abort can't interleave with an in-flight advance.
      await db.withAdvisoryLockBlocking(`veriark:pbrun:${run.id}`, async () => {
        await store.abortRunSteps(inst.id, run.id);         // skip remaining pending/held (never 'approving')
        await store.setRunStatus(inst.id, run.id, "aborted");
      });
      await store.logAccess({ institutionId: inst.id, actorKind: "analyst", actor: analyst.username, incidentId: run.incident_id, action: "playbook_aborted", detail: `${run.playbook_key}` }).catch(() => {});
      return sendJSON(res, 200, { run: await runViewById(inst.id, run.incident_id, run.id) });
    }

    if (req.method === "GET") return serveStatic(res, p);
    sendJSON(res, 405, { error: "method not allowed" });
  } catch (e) {
    if (e.httpStatus) {
      // Intentional, caller-safe error (validation / conflict / etc.) — the message is meant for the client.
      sendJSON(res, e.httpStatus, { error: e.message });
    } else {
      // Unexpected failure — log the detail server-side and return a generic message, so an internal
      // pg / constraint / table-name detail never leaks to the client.
      console.error(`[500] ${req.method} ${req.url}:`, e && e.stack ? e.stack : e);
      sendJSON(res, 500, { error: "internal error" });
    }
  }
});

// In prod the app connects as a NON-BYPASSING role (to activate RLS) which lacks DDL rights, so
// migrations run as the DB owner in a separate deploy step and the app boots with SOC_SKIP_MIGRATE=1.
if (process.env.SOC_SKIP_MIGRATE === "1") {
  // Drift preflight: with boot-migration disabled, a schema-behind deploy would boot 200-OK and
  // fail only at the first query that touches the missing object (leaking a raw pg error). Detect
  // it up front (read-only) and REFUSE to serve, so a half-migrated deploy fails loudly here
  // instead of silently half-working. Run `npm run migrate` as the DB owner, then redeploy.
  try {
    const pending = await db.pendingMigrations();
    if (pending.length) {
      const msg = `⟦ migrations ⟧ DRIFT — ${pending.length} migration(s) on disk not recorded in schema_migrations: ${pending.join(", ")}`;
      if (process.env.SOC_STRICT_MIGRATE === "1") {
        // Strict mode: refuse to serve a schema-behind DB. Enable in prod ONLY once schema_migrations
        // is confirmed to record every applied migration (manually-applied DDL must be recorded too —
        // see PRODUCTION.md), else a bookkeeping gap would falsely block a working deploy.
        console.error(`${msg}\n⟦ migrations ⟧ REFUSING TO BOOT (SOC_STRICT_MIGRATE=1) — run \`npm run migrate\` as the DB owner (or record the applied migrations in schema_migrations), then redeploy.`);
        process.exit(1);
      }
      // Default: surface loudly but do NOT block — a bookkeeping gap (DDL applied manually without a
      // schema_migrations row) would otherwise take a WORKING deploy offline. The raw-error leak that
      // a genuinely schema-behind boot would cause is separately closed (generic 500 + server log).
      console.warn(`${msg}\n⟦ migrations ⟧ serving anyway — set SOC_STRICT_MIGRATE=1 to refuse on drift. If these were applied manually, record them in schema_migrations (PRODUCTION.md).`);
    } else {
      console.log("⟦ migrations ⟧ skipped (SOC_SKIP_MIGRATE=1) — schema up to date (0 pending)");
    }
  } catch (e) {
    // DB unreachable at boot — do NOT hard-fail on a transient; /healthz gates readiness.
    console.warn(`⟦ migrations ⟧ drift preflight could not reach the DB (${e.message}) — booting; /healthz will report readiness`);
  }
} else {
  const ran = await db.migrate();
  if (ran.length) console.log(`⟦ migrations applied ⟧ ${ran.join(", ")}`);
}
// First-admin bootstrap from env — for a fresh deploy whose DB is internal-only (no shell/seed access).
// Idempotent (upsert on username); only acts when both vars are set. Create a real lead operator.
if (process.env.BOOTSTRAP_OPERATOR_USER && process.env.BOOTSTRAP_OPERATOR_PASSWORD) {
  try {
    // CREATE-ONLY-IF-ABSENT. We must NOT re-assert role/password on an existing operator: doing so
    // would let a reboot silently re-escalate a DB-side demotion back to lead while the env stays set.
    const existing = await store.getAnalystByUsername(process.env.BOOTSTRAP_OPERATOR_USER);
    if (existing) {
      console.log(`⟦ bootstrap ⟧ operator "${existing.username}" already present (role=${existing.role}) — leaving role + password untouched`);
    } else {
      const { salt, hash } = await hashPassword(process.env.BOOTSTRAP_OPERATOR_PASSWORD);
      const a = await store.createAnalyst({ username: process.env.BOOTSTRAP_OPERATOR_USER, displayName: process.env.BOOTSTRAP_OPERATOR_NAME || process.env.BOOTSTRAP_OPERATOR_USER, passwordHash: hash, passwordSalt: salt, role: "lead" });
      console.log(`⟦ bootstrap ⟧ lead operator created: ${a.username}`);
    }
  } catch (e) { console.warn("⟦ bootstrap ⟧ operator create failed:", e.message); }
}
// Recover incidents stranded by a prior crash, expire old sessions, then sweep periodically.
await store.reapStaleApproving(reapMs).catch(() => {});
await store.reapStaleIngesting(reapMs).catch(() => {});
await store.reapExpiredSessions().catch(() => {});
await store.reapExpiredClientSessions().catch(() => {});
const reaper = setInterval(() => {
  store.reapStaleApproving(reapMs).catch(() => {});
  store.reapStaleIngesting(reapMs).catch(() => {});
  store.reapExpiredSessions().catch(() => {});
  store.reapExpiredClientSessions().catch(() => {});
}, 60_000);
reaper.unref();
// Retention: purge incidents past each institution's contracted window (logged). On boot + hourly.
// Raw events (higher volume) are purged on their own window (SOC_EVENT_RETENTION_DAYS, default 30).
const eventRetentionDays = Number(process.env.SOC_EVENT_RETENTION_DAYS || 30);
const purgeAll = async () => { await store.purgeExpiredIncidents().catch(() => {}); await store.purgeExpiredEvents(eventRetentionDays).catch(() => {}); };
await purgeAll();
const purger = setInterval(() => { purgeAll(); }, 3600_000);
purger.unref();
// SLA alerting sweep: notify on due-soon / breach. On boot + every SOC_SLA_SWEEP_MS (default 60s).
const slaSweepMs = Number(process.env.SOC_SLA_SWEEP_MS || 60_000);
await runSlaSweep().catch(() => {});
const slaSweeper = setInterval(() => { runSlaSweep().catch(() => {}); }, slaSweepMs);
slaSweeper.unref();
// Seal the audit chain head to Raptor's append-only ledger on boot + every SOC_AUDIT_ANCHOR_MS (default 60s).
const auditAnchorMs = Number(process.env.SOC_AUDIT_ANCHOR_MS || 60_000);
await checkpointAudit();
const auditAnchorer = setInterval(() => { checkpointAudit(); }, auditAnchorMs);
auditAnchorer.unref();
// D5: generate due weekly/monthly posture reports. On boot + every SOC_REPORT_SWEEP_MS (default 6h).
const reportSweepMs = Number(process.env.SOC_REPORT_SWEEP_MS || 6 * 3600_000);
await runReportSweep().catch(() => {});
const reportSweeper = setInterval(() => { runReportSweep().catch(() => {}); }, reportSweepMs);
reportSweeper.unref();
server.listen(PORT, HOST, () => {
  console.log(`\n⟦ Veriark SOC console ⟧ ${live ? "LIVE — governing via " + baseUrl : "STUB — no RAPTOR_API_KEY"}`);
  // B7 agent state — observable from logs so activation is verifiable without the authed UI.
  console.log(`⟦ AI agent ⟧ ${agentLive ? `LIVE — ${reasoner.label} (read-only; cannot act)` : "SIMULATED — no ANTHROPIC_API_KEY (deterministic stub)"}`);
  { const s = evidenceSigner.summary(); // E3 crypto-agility state
    console.log(`⟦ Evidence signing ⟧ ${s.hybrid ? "HYBRID " + s.algs.join(" + ") : s.algs.join(" + ") + " (classical-only — PQC " + (s.pqcAvailable ? "available" : "UNAVAILABLE in this runtime") + ")"} · key ${s.keyId}${s.ephemeral ? " (ephemeral demo key)" : " (provisioned)"}`); }
  console.log(`  persistent · multi-tenant · operator-authed · open  http://localhost:${PORT}\n`);
  // Raptor connectivity preflight — AFTER listen and NON-blocking, so a slow/hung Raptor can never gate
  // liveness (/healthz always answers). The client has a request timeout; this only WARNS. Read-only.
  if (live) {
    gov.authorize(operation || "soc.contain", { target: "boot-preflight", severity: "low", provider: "veriark-soc" })
      .then(() => console.log("⟦ Raptor ⟧ live governance reachable ✓"))
      .catch((e) => console.warn(`⟦ Raptor ⟧ WARNING: RAPTOR_API_KEY set but authorize failed — incidents fail closed until fixed: ${e.message}`));
  }
});

// Graceful shutdown (Gauntlet Area 9 finding — previously absent). On Railway's
// SIGTERM at every redeploy we now: stop the sweep timers, stop accepting new
// connections while letting in-flight requests finish, drain the pg pool, then exit.
// A hard timeout forces exit if a connection won't drain, so a hung request can't
// block the deploy. Idempotent via the shuttingDown guard (SIGTERM then SIGINT).
let shuttingDown = false;
const forceMs = Number(process.env.SOC_SHUTDOWN_TIMEOUT_MS || 10_000);
async function shutdown(signal) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`\n⟦ shutdown ⟧ ${signal} received — draining (stop timers → close server → drain pool)…`);
  const force = setTimeout(() => {
    console.warn(`⟦ shutdown ⟧ drain exceeded ${forceMs}ms — forcing exit`);
    process.exit(1);
  }, forceMs);
  force.unref();
  clearInterval(reaper);
  clearInterval(purger);
  clearInterval(slaSweeper);
  clearInterval(auditAnchorer);
  clearInterval(reportSweeper);
  try {
    await new Promise((resolve) => server.close(resolve)); // wait for in-flight to finish
    server.closeIdleConnections?.();                       // drop idle keep-alive sockets promptly
    await db.close();                                      // drain the pg pool
    console.log("⟦ shutdown ⟧ clean — server closed, pool drained. Exiting.");
    process.exit(0);
  } catch (e) {
    console.warn(`⟦ shutdown ⟧ error during drain: ${e.message} — exiting`);
    process.exit(1);
  }
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
