// Phase 1 — persistent multi-tenant core. Proves the properties the in-memory demo could not:
// durability across restart, tenant isolation, gapless per-tenant refs, the SLA clock, at-most-once
// approval, and the full governed flow persisting end-to-end. Runs against veriark_soc_test.
//
//   createdb veriark_soc_test   (once)   then:   npm test

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { SOCEngine } from "../src/soc.js";
import { MockSensor } from "../src/sensor.js";
import { EvidencePackage, canonicalize, sha256 } from "../src/evidence.js";
import { slaState } from "../src/sla.js";

const TEST_CONN = process.env.VERIARK_SOC_TEST_DB || "postgres:///veriark_soc_test";

function heldState({ severity = "critical", target = "WS-1", summary = "incident", rule = "rule", detectedAt } = {}) {
  return {
    execId: randomUUID(), operation: "soc.contain", status: "held",
    incident: { id: "tmp", summary, target, severity, rule, detectedAt: detectedAt || new Date().toISOString(), sources: ["src-1"] },
    decision: { operation: "soc.contain", allowed: true, reason: "policy_rule_matched", correlationId: "corr-1" },
    approval: null, action: null, evidence: null,
  };
}

// Offline governor — proves the persistence + governance wiring with no network/Raptor dependency.
class StubGov {
  async authorize(op, attrs) { return { operation: op, allowed: true, reason: "ok", correlationId: `stub-${attrs.target}`, recourse: [] }; }
  async ingestEvents() {}
}

let db, store;
before(async () => { db = new Db(TEST_CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("incident persists across a brand-new connection (survives a restart)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const row = await store.saveNew(inst.id, heldState({ target: "WS-FIN-07" }));

  const db2 = new Db(TEST_CONN); const store2 = new IncidentStore(db2);
  const got = await store2.get(inst.id, row.id);
  assert.equal(got.target, "WS-FIN-07");
  assert.equal(got.status, "held");
  await db2.close();
});

test("incidents never leak across institutions", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  const row = await store.saveNew(a.id, heldState());

  assert.equal((await store.list(b.id)).length, 0, "tenant B sees none of A's incidents");
  assert.equal(await store.get(b.id, row.id), null, "tenant B cannot fetch A's incident by id");
  assert.equal((await store.list(a.id)).length, 1, "tenant A sees its own");
  assert.equal((await store.get(a.id, row.id)).id, row.id);
});

test("refs are gapless per institution and independent across tenants", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  const yr = new Date().getUTCFullYear();
  const a1 = await store.saveNew(a.id, heldState());
  const a2 = await store.saveNew(a.id, heldState());
  const b1 = await store.saveNew(b.id, heldState());
  assert.equal(a1.ref, `INC-${yr}-0001`);
  assert.equal(a2.ref, `INC-${yr}-0002`);
  assert.equal(b1.ref, `INC-${yr}-0001`, "each tenant's ref counter is its own");
});

test("SLA deadline is derived from severity", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const row = await store.saveNew(a.id, heldState({ severity: "critical", detectedAt: "2026-01-01T00:00:00.000Z" }));
  assert.equal(new Date(row.sla_due_at).toISOString(), "2026-01-01T00:15:00.000Z", "critical = 15 min window");
});

test("concurrent approve-claims yield exactly one winner (at-most-once)", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const row = await store.saveNew(a.id, heldState());
  const results = await Promise.all(Array.from({ length: 8 }, () => store.claim(a.id, row.id)));
  assert.equal(results.filter(Boolean).length, 1, "only one of 8 concurrent claims wins");
  assert.equal((await store.get(a.id, row.id)).status, "approving");
});

test("full governed flow: handle → persist(held) → claim → approve → persist(resolved + evidence)", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const eng = new SOCEngine({ gov: new StubGov(), sensor: new MockSensor(), ledgerEnabled: false });

  const st = await eng.handle({ summary: "C2 beacon", target: "WS-FIN-07", severity: "critical", rule: "C2", detectedAt: new Date().toISOString(), sources: ["EDR"] });
  assert.equal(st.status, "held", "consequential action is held, not auto-run");
  const row = await store.saveNew(a.id, st);
  assert.equal(row.status, "held");

  const claimed = await store.claim(a.id, row.id);
  assert.ok(claimed, "claim wins");
  const state = {
    execId: row.exec_id, operation: row.operation, status: "held",
    incident: { id: row.ref, summary: row.summary, target: row.target, severity: row.severity, detectedAt: new Date(row.detected_at).toISOString(), rule: row.rule, sources: row.sources },
    decision: row.decision, approval: null, action: null,
  };
  await eng.approve(state, "analyst@veriark");
  assert.equal(state.status, "resolved");

  const saved = await store.update(a.id, row.id, state);
  assert.equal(saved.status, "resolved");
  assert.equal(saved.approval.approver, "analyst@veriark");
  assert.ok(saved.evidence?.hash, "evidence package persisted with an integrity hash");
  assert.equal(saved.action.action, "contain");
});

// ---- regression tests for the independent-review findings (folded 2026-12-29) ----

// Governor whose ledger is reachable for the approval anchor but FAILS on the post-action evidence
// anchor — reproduces the "resolved but not anchored" condition.
class FlakyLedgerGov {
  async authorize(op, attrs) { return { operation: op, allowed: true, reason: "ok", correlationId: `c-${attrs.target}`, recourse: [] }; }
  async ingestEvents(_p, _e, events) { if (events.some((ev) => ev.event_type === "evidence_emitted")) throw new Error("ledger unreachable"); }
}

test("REVIEW#1: anchor failure AFTER containment stays resolved+evidence (never reset to held) → no re-run", async () => {
  const eng = new SOCEngine({ gov: new FlakyLedgerGov(), sensor: new MockSensor(), ledgerEnabled: true });
  const st = await eng.handle({ summary: "x", target: "T", severity: "high", rule: "r", detectedAt: new Date().toISOString(), sources: ["s"] });
  assert.equal(st.status, "held");
  await assert.rejects(() => eng.approve(st, "analyst@veriark"), /anchored/i);
  assert.equal(st.status, "resolved", "engine did NOT roll back after the irreversible action");
  assert.ok(st.action, "containment was performed");
  assert.equal(st.evidence.anchored, false, "evidence present but unanchored");
  // the server persists this (status resolved || action), and a resolved row cannot be re-claimed,
  // so the irreversible containment can never run twice.
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const row = await store.saveNew(a.id, st);
  assert.equal(row.status, "resolved");
  assert.equal(await store.claim(a.id, row.id), null, "a resolved incident cannot be re-claimed for approval");
});

test("REVIEW#2: stale 'approving' incidents are reaped to 'failed' (crash recovery; fresh ones untouched)", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const row = await store.saveNew(a.id, heldState());
  await store.claim(a.id, row.id); // -> approving
  await db.query("UPDATE incidents SET updated_at = now() - interval '10 minutes' WHERE id = $1", [row.id]);
  const reaped = await store.reapStaleApproving(120_000);
  assert.equal(reaped.length, 1);
  const after = await store.get(a.id, row.id);
  assert.equal(after.status, "failed");
  assert.match(after.evidence.anchorNote, /interrupted/);
  const fresh = await store.saveNew(a.id, heldState());
  await store.claim(a.id, fresh.id);
  assert.equal((await store.reapStaleApproving(120_000)).length, 0, "a just-claimed incident is not reaped");
});

test("REVIEW#3: evidence is stored canonicalized — an undefined hashed field can't trigger a false tamper alarm", () => {
  const content = { incident: { id: "i", target: "T", rule: undefined }, decision: { allowed: true }, sources: ["s"] };
  const ev = new EvidencePackage(content);                          // hash over canonicalize(content): rule -> null
  const stored = JSON.parse(JSON.stringify(canonicalize(content))); // what the fixed store persists (through jsonb)
  assert.equal(sha256(stored), ev.hash, "canonicalized round-trip re-hashes to the emit hash");
  const rawRoundTrip = JSON.parse(JSON.stringify(content));         // the OLD approach dropped undefined keys
  assert.notEqual(sha256(rawRoundTrip), ev.hash, "raw round-trip WOULD have mismatched — the bug the fix closes");
});

test("REVIEW#5: SLA reports 'closed' for denied/rejected; 'met'/'breached' only for resolved", () => {
  const base = { severity: "critical", sla_due_at: "2026-01-01T00:15:00.000Z", updated_at: "2026-01-01T00:05:00.000Z" };
  assert.equal(slaState({ ...base, status: "denied" }), "closed");
  assert.equal(slaState({ ...base, status: "rejected" }), "closed");
  assert.equal(slaState({ ...base, status: "resolved" }), "met");
  assert.equal(slaState({ ...base, status: "resolved", updated_at: "2026-01-01T00:30:00.000Z" }), "breached");
});
