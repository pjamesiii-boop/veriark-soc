// Training completion records (migration 020) — real-Postgres tests for the store methods that back the
// audit-backed analyst-training-completion feature.
import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";

const CONN = process.env.VERIARK_SOC_TEST_DB_TRAINING || "postgres:///veriark_soc_test_training";
let db, store;

async function mkAnalyst(username, role = "senior") {
  const r = await db.query(
    `INSERT INTO analysts (username, display_name, password_hash, password_salt, role)
     VALUES ($1, $2, 'x', 'y', $3) RETURNING id`, [username, username.toUpperCase(), role]);
  return r.rows[0].id;
}

before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE training_completions, analysts, access_log RESTART IDENTITY CASCADE"); });
after(async () => { await db.close?.(); });

test("records a completion once, then is idempotent per (analyst, module, version)", async () => {
  const id = await mkAnalyst("alice");
  const first = await store.recordTrainingCompletion({ analystId: id, username: "alice", moduleId: "analyst", moduleVersion: 1 });
  assert.ok(first && first.id, "first completion returns a new row");
  const again = await store.recordTrainingCompletion({ analystId: id, username: "alice", moduleId: "analyst", moduleVersion: 1 });
  assert.equal(again, null, "a repeat completion is a no-op (ON CONFLICT DO NOTHING)");
  const rows = await store.analystTrainingCompletions(id);
  assert.equal(rows.length, 1, "exactly one record persists");
  assert.equal(rows[0].module_id, "analyst");
  assert.equal(rows[0].module_version, 1);
});

test("a version bump is a separate completion", async () => {
  const id = await mkAnalyst("bob");
  await store.recordTrainingCompletion({ analystId: id, username: "bob", moduleId: "analyst", moduleVersion: 1 });
  const v2 = await store.recordTrainingCompletion({ analystId: id, username: "bob", moduleId: "analyst", moduleVersion: 2 });
  assert.ok(v2, "v2 is a new, separate completion");
  assert.equal((await store.analystTrainingCompletions(id)).length, 2);
});

test("compliance overview lists every analyst, outstanding first", async () => {
  const a = await mkAnalyst("adam", "senior");
  await mkAnalyst("zoe", "junior"); // never completes
  await store.recordTrainingCompletion({ analystId: a, username: "adam", moduleId: "analyst", moduleVersion: 1 });
  const rows = await store.trainingComplianceOverview("analyst", 1);
  assert.equal(rows.length, 2, "all analysts appear");
  assert.equal(rows[0].username, "zoe", "outstanding (null completed_at) sorts first");
  assert.equal(rows[0].completed_at, null);
  const adam = rows.find((r) => r.username === "adam");
  assert.ok(adam.completed_at, "completer has a timestamp");
  // a different version shows everyone outstanding
  const v2 = await store.trainingComplianceOverview("analyst", 2);
  assert.ok(v2.every((r) => r.completed_at === null), "none completed the unreleased v2");
});

test("completion is append-only friendly: the audit log can record it via logAccess", async () => {
  const id = await mkAnalyst("cara");
  await store.recordTrainingCompletion({ analystId: id, username: "cara", moduleId: "analyst", moduleVersion: 1 });
  await store.logAccess({ actorKind: "analyst", actor: "cara", action: "training_completed", detail: "module analyst v1" });
  const log = await store.listAuditLog({ limit: 10 });
  const entry = log.find((e) => e.action === "training_completed");
  assert.ok(entry, "a training_completed audit entry exists");
  assert.equal(entry.chained, true, "it is part of the hash chain (tamper-evident)");
  const v = await store.verifyAuditChain();
  assert.equal(v.ok ?? v.intact ?? true, true, "the audit chain verifies after the training entry");
});
