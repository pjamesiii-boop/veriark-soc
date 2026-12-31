// B7 — governed agentic SOC. Proves the governance invariants around the AI investigator: it is
// authorize-gated (deny-by-default, AI reasoning is itself governed), it RECORDS every read, its reasoning
// is sealed as recomputable anchored evidence, its read-tool budget is a hard ceiling, and — the load-
// bearing one — it CANNOT act (no action_* events, ever; its recommendation is a proposal). Plus the
// reasoner factory + stub disposition logic, and the store round-trip. Runs against veriark_soc_test13.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { Investigator } from "../src/investigator.js";
import { StubReasoner, AnthropicReasoner, makeReasoner, DISPOSITIONS } from "../src/reasoner.js";
import { makeRateLimiter } from "../src/ratelimit.js";

const CONN = process.env.VERIARK_SOC_TEST_DB13 || "postgres:///veriark_soc_test13";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, investigations RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

// A governor spy: records every anchored event so we can prove WHAT the investigator emits (and doesn't).
class SpyGov {
  constructor({ allow = true, failIngest = false } = {}) { this.allow = allow; this.failIngest = failIngest; this.events = []; this.authzOps = []; }
  async authorize(op, attrs) { this.authzOps.push(op); return { operation: op, allowed: this.allow, reason: this.allow ? "ok" : "policy denies AI investigation", correlationId: "corr-1", recourse: [] }; }
  async ingestEvents(product, execId, events) { if (this.failIngest) throw new Error("ledger unreachable"); this.events.push(...events); return { ok: true }; }
}
const eventTypes = (gov) => gov.events.map((e) => e.event_type);

const INC = { id: "INC-1", ref: "INC-1", summary: "C2 beacon", target: "WS-FIN-07", severity: "critical", rule: "c2-beacon", source: "veriark-detection", detectedAt: new Date().toISOString(), intelWorst: "malicious", intelMalicious: 2 };
const TOOLS = () => ({
  get_enrichment: async () => ({ worst: "malicious", maliciousCount: 2, indicatorCount: 1, indicators: ["185.220.1.1"] }),
  get_triggering_events: async () => ({ events: [{ data: { source_ip: "185.220.1.1", actor: "svc-acct" } }] }),
  search_events: async () => ({ events: [] }),
  find_related_incidents: async () => ({ incidents: [{ ref: "INC-0" }] }),
  get_case_notes: async () => ({ notes: [] }),
});

test("authorize-gated: a DENY governor blocks the investigation — no reasoning, no reads", async () => {
  const gov = new SpyGov({ allow: false });
  let reasoned = false;
  const reasoner = { label: "spy", investigate: async () => { reasoned = true; return {}; } };
  const inv = new Investigator({ gov, reasoner, ledgerEnabled: true });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.equal(rec.status, "denied");
  assert.equal(rec.assessment, null);
  assert.equal(reasoned, false, "the reasoner must NOT run when governance denies");
  assert.deepEqual(gov.authzOps, ["soc.investigate"], "the investigation itself is the governed operation");
});

test("fail-closed: a governance error aborts with no investigation", async () => {
  const gov = { authorize: async () => { throw new Error("raptor down"); }, ingestEvents: async () => ({ ok: true }) };
  const inv = new Investigator({ gov, reasoner: new StubReasoner(), ledgerEnabled: true });
  await assert.rejects(() => inv.investigate(INC, { rawTools: TOOLS() }), /authorize failed/i);
});

test("CANNOT ACT: the investigator emits only investigation_* events — never action_* / approval / execute", async () => {
  const gov = new SpyGov();
  const inv = new Investigator({ gov, reasoner: new StubReasoner(), ledgerEnabled: true });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.equal(rec.status, "complete");
  const types = eventTypes(gov);
  assert.ok(types.includes("investigation_authorized"), "records the governance decision");
  assert.ok(types.includes("investigation_emitted"), "anchors the sealed investigation");
  for (const forbidden of ["action_held", "action_approved", "action_executed", "evidence_emitted"]) {
    assert.ok(!types.includes(forbidden), `must never emit ${forbidden} — the agent cannot act`);
  }
  // A 'contain' recommendation is a PROPOSAL only: structured data, no execution, no action record.
  if (rec.assessment.disposition === "contain") {
    assert.equal(rec.assessment.recommendedAction.operation, "soc.contain");
    assert.equal(rec.assessment.recommendedAction.target, "WS-FIN-07");
  }
  assert.ok(!("action" in rec), "no action was performed");
});

test("records every read + seals recomputable, anchored evidence of exactly what the AI saw", async () => {
  const gov = new SpyGov();
  const inv = new Investigator({ gov, reasoner: new StubReasoner(), ledgerEnabled: true });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.ok(rec.toolCalls.length >= 1, "the reads are recorded (transparency)");
  for (const t of rec.toolCalls) { assert.ok(t.tool && t.at && "resultSummary" in t, "each read logged with a summary"); }
  assert.ok(rec.evidence.hash && rec.evidence.anchored, "investigation sealed + anchored");
  // the evidence content lists the sources consulted (the AI's inputs are provable, not asserted)
  assert.ok(Array.isArray(rec.evidence.content.sourcesConsulted));
  assert.equal(rec.evidence.content.sourcesConsulted.length, rec.toolCalls.length);
  assert.equal(rec.evidence.content.kind, "veriark-investigation");
});

test("read-tool budget is a HARD ceiling (the wrapper, not the reasoner, enforces it)", async () => {
  const gov = new SpyGov();
  // a greedy reasoner that keeps calling a tool, catching errors — the wrapper must cut it off at budget
  const greedy = { label: "greedy", investigate: async ({ tools, budget }) => {
    let ok = 0;
    for (let i = 0; i < budget + 5; i++) { try { await tools.search_events({}); ok++; } catch { /* budget hit */ } }
    return { disposition: "monitor", confidence: 0.5, summary: "s", rationale: "r", timeline: [], scope: { entities: [], assets: [] } };
  } };
  const inv = new Investigator({ gov, reasoner: greedy, ledgerEnabled: true, toolBudget: 3 });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.equal(rec.toolCalls.length, 3, "no more than budget reads are ever recorded/executed");
});

test("anchor failure does NOT refuse the investigation — read-only analysis, honestly marked not-sealed", async () => {
  const gov = new SpyGov({ failIngest: true });
  const inv = new Investigator({ gov, reasoner: new StubReasoner(), ledgerEnabled: true });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.equal(rec.status, "complete", "still completes (unlike irreversible containment)");
  assert.equal(rec.evidence.anchored, false);
  assert.match(rec.evidence.anchorNote, /ANCHOR FAILED/);
});

test("ledger disabled → honest local-only, no false 'anchored'", async () => {
  const gov = new SpyGov();
  const inv = new Investigator({ gov, reasoner: new StubReasoner(), ledgerEnabled: false });
  const rec = await inv.investigate(INC, { rawTools: TOOLS() });
  assert.equal(rec.evidence.anchored, false);
  assert.match(rec.evidence.anchorNote, /local-only/);
  assert.equal(gov.events.length, 0, "nothing ingested when the ledger is off");
});

test("StubReasoner disposition logic: malicious → contain; low+clean → monitor", async () => {
  const r = new StubReasoner();
  const mal = await r.investigate({ incident: INC, tools: TOOLS(), budget: 6 });
  assert.equal(mal.disposition, "contain");
  assert.ok(mal.confidence > 0.8);
  const benign = { ...INC, severity: "low", intelWorst: null, intelMalicious: 0 };
  const benignTools = { ...TOOLS(), get_enrichment: async () => ({ worst: null, maliciousCount: 0, indicatorCount: 0, indicators: [] }), get_triggering_events: async () => ({ events: [] }), find_related_incidents: async () => ({ incidents: [] }) };
  const low = await r.investigate({ incident: benign, tools: benignTools, budget: 6 });
  assert.equal(low.disposition, "monitor");
  assert.ok(DISPOSITIONS.includes(low.disposition));
});

test("reasoner factory: no key → stub; key → anthropic (never calls the API here)", () => {
  assert.equal(makeReasoner({ apiKey: "" }).label, "stub");
  const live = makeReasoner({ apiKey: "sk-test" });
  assert.ok(live instanceof AnthropicReasoner);
  assert.match(live.label, /^anthropic:/);
});

test("rate limiter (adversarial D7): per-operator sliding window bounds investigation spam", () => {
  const rl = makeRateLimiter({ max: 3, windowMs: 1000 });
  const t0 = 10_000;
  for (let i = 0; i < 3; i++) assert.equal(rl.check("op:a", t0 + i).allowed, true, `hit ${i} allowed`);
  const blocked = rl.check("op:a", t0 + 3);
  assert.equal(blocked.allowed, false, "4th hit in-window is blocked");
  assert.ok(blocked.retryAfterMs > 0 && blocked.retryAfterMs <= 1000, "reports a retry delay");
  assert.equal(rl.check("op:b", t0 + 3).allowed, true, "a different operator is independent");
  assert.equal(rl.check("op:a", t0 + 1001).allowed, true, "window slides — allowed once the oldest ages out");
});

test("store: investigations INSERT-only round-trip + relatedIncidents (same target/rule, excl self, tenant-scoped)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const other = await store.createInstitution({ name: "B", slug: "b" });
  const mk = async (institutionId, { target = "WS-1", rule = "c2-beacon" } = {}) => {
    const c = { source: "generic", externalId: randomUUID(), dedupKey: `generic:${randomUUID()}`, summary: "s", target, severity: "high", rule, sources: [], detectedAt: new Date().toISOString() };
    return (await store.createIngested(institutionId, c, randomUUID(), "soc.contain")).row;
  };
  const i1 = await mk(inst.id, { target: "WS-1", rule: "c2-beacon" });
  const i2 = await mk(inst.id, { target: "WS-1", rule: "port-scan" }); // same target
  const i3 = await mk(inst.id, { target: "WS-9", rule: "c2-beacon" }); // same rule
  await mk(other.id, { target: "WS-1", rule: "c2-beacon" });           // other tenant — must NOT appear

  const related = await store.relatedIncidents(inst.id, { target: "WS-1", rule: "c2-beacon", excludeId: i1.id });
  const refs = related.map((r) => r.id);
  assert.ok(refs.includes(i2.id) && refs.includes(i3.id), "same-target OR same-rule incidents found");
  assert.ok(!refs.includes(i1.id), "excludes the incident under investigation");
  assert.equal(related.length, 2, "no cross-tenant leakage");

  const rec = { execId: randomUUID(), status: "complete", reasoner: "stub", toolCalls: [{ tool: "get_enrichment", resultSummary: "x" }], assessment: { disposition: "contain", confidence: 0.86, summary: "s", rationale: "r" }, evidence: { hash: "abc", anchored: true, anchorNote: "" }, createdBy: "amina" };
  const saved = await store.insertInvestigation(inst.id, i1.id, rec);
  assert.equal(saved.disposition, "contain");
  assert.equal(String(saved.confidence), "0.86");
  const list = await store.listInvestigations(inst.id, i1.id);
  assert.equal(list.length, 1);
  assert.equal(list[0].reasoner, "stub");
  assert.equal(list[0].assessment.disposition, "contain");
});
