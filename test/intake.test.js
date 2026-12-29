// Phase 2 — alert intake. Proves: vendor shapes normalize to one canonical alert, severity maps,
// ingest is idempotent (webhook retries → one incident), the ingest token authenticates per
// institution, and the persist-first ordering holds (row exists in 'ingesting' BEFORE governance).
// Runs against veriark_soc_test2 (its own DB so it can't race phase1.test.js).

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { SOCEngine } from "../src/soc.js";
import { MockSensor } from "../src/sensor.js";
import { normalize, normalizeSeverity } from "../src/normalize.js";

const CONN = process.env.VERIARK_SOC_TEST_DB2 || "postgres:///veriark_soc_test2";
class StubGov {
  async authorize(op, attrs) { return { operation: op, allowed: true, reason: "ok", correlationId: `c-${attrs.target}`, recourse: [] }; }
  async ingestEvents() {}
}

let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("normalize: generic SIEM shape → canonical", () => {
  const c = normalize("generic", { id: "AL-9", description: "Brute force", host: "VPN-1", severity: "High", rule_name: "auth.bruteforce", sources: ["SIEM"], detected_at: "2026-01-02T03:04:05Z" });
  assert.equal(c.source, "generic");
  assert.equal(c.externalId, "AL-9");
  assert.equal(c.target, "VPN-1");
  assert.equal(c.severity, "high");
  assert.equal(c.rule, "auth.bruteforce");
  assert.equal(c.dedupKey, "generic:AL-9");
});

test("normalize: CrowdStrike Falcon shape → canonical (device/behaviors/numeric severity)", () => {
  const c = normalize("crowdstrike", {
    detection_id: "ldt:abc:123", max_severity: 85,
    device: { hostname: "WS-FIN-07", device_id: "d1" },
    behaviors: [{ display_name: "Suspicious PowerShell", tactic: "Execution", technique: "PowerShell", ioc_type: "domain" }],
    created_timestamp: "2026-01-02T03:04:05Z",
  });
  assert.equal(c.source, "crowdstrike");
  assert.equal(c.externalId, "ldt:abc:123");
  assert.equal(c.target, "WS-FIN-07");
  assert.equal(c.severity, "critical");            // 85 → critical
  assert.equal(c.rule, "Execution / PowerShell");
  assert.match(c.sources[0], /CrowdStrike Falcon detection ldt:abc:123/);
  assert.equal(c.dedupKey, "crowdstrike:ldt:abc:123");
});

test("severity mapping: numbers band, words map, unknown → medium", () => {
  assert.equal(normalizeSeverity(85), "critical");
  assert.equal(normalizeSeverity(65), "high");
  assert.equal(normalizeSeverity(45), "medium");
  assert.equal(normalizeSeverity(10), "low");
  assert.equal(normalizeSeverity("High"), "high");
  assert.equal(normalizeSeverity("informational"), "low");
  assert.equal(normalizeSeverity("wat"), "medium");
});

test("normalize: a missing id falls back to a content hash so identical retries still dedup", () => {
  const raw = { description: "no id here", host: "H" };
  const a = normalize("generic", raw);
  const b = normalize("generic", raw);
  assert.ok(a.externalId.startsWith("sha:"));
  assert.equal(a.dedupKey, b.dedupKey, "same payload → same dedup key");
});

test("createIngested is idempotent on (institution, dedup_key) — webhook retries make one incident", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const c = normalize("crowdstrike", { detection_id: "x1", device: { hostname: "H" }, max_severity: 70, behaviors: [{ display_name: "d", tactic: "T" }] });
  const first = await store.createIngested(inst.id, c, randomUUID(), "soc.contain");
  const second = await store.createIngested(inst.id, c, randomUUID(), "soc.contain");
  assert.equal(first.created, true);
  assert.equal(second.created, false, "a duplicate alert does not create a second incident");
  assert.equal(second.row.id, first.row.id, "returns the existing incident");
  assert.equal((await store.list(inst.id)).length, 1);
});

test("ingest token authenticates per institution; wrong/absent/cross-tenant rejected", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  assert.ok(a.ingestToken && b.ingestToken, "fresh institutions return a plaintext token once");
  assert.equal((await store.authenticateIngest("a", a.ingestToken)).id, a.id);
  assert.equal(await store.authenticateIngest("a", b.ingestToken), null, "B's token cannot post to A");
  assert.equal(await store.authenticateIngest("a", "vgi_wrong"), null);
  assert.equal(await store.authenticateIngest("a", ""), null);
  assert.equal(await store.authenticateIngest("nope", a.ingestToken), null);
});

test("persist-first ordering: row exists in 'ingesting' BEFORE governance, then → held (no orphan)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const eng = new SOCEngine({ gov: new StubGov(), sensor: new MockSensor(), ledgerEnabled: false });
  const c = normalize("generic", { id: "Z1", description: "C2 beacon", host: "WS-1", severity: "critical", rule_name: "c2" });
  const execId = randomUUID();

  const { row, created } = await store.createIngested(inst.id, c, execId, "soc.contain");
  assert.equal(created, true);
  assert.equal(row.status, "ingesting", "row persisted BEFORE any governance / ledger activity");
  assert.equal(row.exec_id, execId, "the row carries the execId the engine will anchor under");

  const incident = { id: row.ref, summary: row.summary, target: row.target, severity: row.severity, rule: row.rule, detectedAt: new Date(row.detected_at).toISOString(), sources: row.sources };
  const state = await eng.handle(incident, { execId });
  const updated = await store.applyDecision(inst.id, row.id, state);
  assert.equal(updated.status, "held");
  assert.equal(updated.source, "generic");
  assert.equal(updated.external_id, "Z1");
});

// ---- folds from the Phase-2 independent review (2026-12-29) ----

test("REVIEW-P2#1: stale 'ingesting' rows are reaped to 'failed' (crash recovery)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const c = normalize("generic", { id: "ing-1", description: "x", host: "H", severity: "high" });
  const { row } = await store.createIngested(inst.id, c, randomUUID(), "soc.contain"); // left in 'ingesting'
  assert.equal(row.status, "ingesting");
  await db.query("UPDATE incidents SET updated_at = now() - interval '10 minutes' WHERE id = $1", [row.id]);
  const reaped = await store.reapStaleIngesting(120_000);
  assert.equal(reaped.length, 1);
  const after = await store.get(inst.id, row.id);
  assert.equal(after.status, "failed");
  assert.match(after.evidence.anchorNote, /intake interrupted/);
});

test("REVIEW-P2#4: rotating the ingest token revokes the old one", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const old = a.ingestToken;
  assert.equal((await store.authenticateIngest("a", old)).id, a.id);
  const fresh = await store.rotateIngestToken("a");
  assert.ok(fresh && fresh !== old);
  assert.equal(await store.authenticateIngest("a", old), null, "old token no longer authenticates");
  assert.equal((await store.authenticateIngest("a", fresh)).id, a.id, "new token authenticates");
  assert.equal(await store.rotateIngestToken("nope"), null, "unknown slug → null");
});

test("REVIEW-P2#5: content-hash dedup is canonical — reordered keys dedup identically", () => {
  const a = normalize("generic", { description: "same", host: "H", extra: { x: 1, y: 2 } });
  const b = normalize("generic", { extra: { y: 2, x: 1 }, host: "H", description: "same" });
  assert.equal(a.dedupKey, b.dedupKey, "key order must not change the dedup key");
  const diff = normalize("generic", { description: "different", host: "H" });
  assert.notEqual(a.dedupKey, diff.dedupKey);
});

test("REVIEW-P2#6: array/NaN/object severity defaults to medium (never a silent downgrade to low)", () => {
  assert.equal(normalizeSeverity([90]), "medium");
  assert.equal(normalizeSeverity(NaN), "medium");
  assert.equal(normalizeSeverity(Infinity), "medium");
  assert.equal(normalizeSeverity({}), "medium");
  assert.equal(normalizeSeverity(null), "medium");
});
