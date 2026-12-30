// C7 — tamper-evident operator audit. Proves: logAccess hash-chains entries; verifyAuditChain confirms
// an untouched chain; EDITING a recorded entry is detected; DELETING one is detected; global (no-institution)
// entries chain; the feed lists newest-first with the client name. Runs against veriark_soc_test7.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";

const CONN = process.env.VERIARK_SOC_TEST_DB7 || "postgres:///veriark_soc_test7";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, access_log RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("logAccess hash-chains entries and verifyAuditChain confirms an intact chain", async () => {
  const a = await store.createInstitution({ name: "Acme", slug: "acme" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "approve", detail: "INC-1" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "kwame", action: "qa_signoff", detail: "INC-1" });
  await store.logAccess({ actorKind: "analyst", actor: "amina", action: "operator_login", detail: "role lead" }); // global, no institution

  const v = await store.verifyAuditChain();
  assert.equal(v.ok, true, "chain intact");
  assert.equal(v.verified, 3, "all three entries verified");
  assert.equal(v.preChain, 0, "no pre-chain rows");

  const rows = (await db.query("SELECT prev_hash, hash FROM access_log ORDER BY id ASC")).rows;
  assert.equal(rows[0].prev_hash, "GENESIS", "first entry chains from GENESIS");
  assert.equal(rows[1].prev_hash, rows[0].hash, "each entry commits to the previous hash");
  assert.equal(rows[2].prev_hash, rows[1].hash, "chain is continuous");
});

test("EDITING a recorded entry is detected (hash no longer matches content)", async () => {
  const a = await store.createInstitution({ name: "Acme", slug: "acme" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "approve", detail: "legit" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "reject", detail: "second" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "note_added", detail: "third" });

  // An attacker rewrites the first entry's detail directly in the table.
  await db.query("UPDATE access_log SET detail='COVERED UP' WHERE action='approve'");
  const v = await store.verifyAuditChain();
  assert.equal(v.ok, false, "tampering detected");
  assert.equal(v.brokenAt.position, 1, "break pinpointed to the altered entry");
  assert.equal(v.brokenAt.action, "approve");
});

test("DELETING a recorded entry is detected (downstream prev_hash no longer links)", async () => {
  const a = await store.createInstitution({ name: "Acme", slug: "acme" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "approve", detail: "one" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "reject", detail: "two" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "qa_signoff", detail: "three" });

  // An attacker removes the middle entry to hide it.
  await db.query("DELETE FROM access_log WHERE action='reject'");
  const v = await store.verifyAuditChain();
  assert.equal(v.ok, false, "deletion detected");
  assert.equal(v.brokenAt.position, 2, "break at the now-orphaned successor");
  assert.equal(v.brokenAt.action, "qa_signoff");
});

test("auditHead tracks the chain head + count (the value sealed to Raptor's external ledger)", async () => {
  const a = await store.createInstitution({ name: "Acme", slug: "acme" });
  const h0 = await store.auditHead();
  assert.equal(h0.head, null); assert.equal(h0.count, 0, "no chained entries yet");
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "approve", detail: "one" });
  const h1 = await store.auditHead();
  assert.ok(h1.head && h1.count === 1, "head set after first entry");
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "reject", detail: "two" });
  const h2 = await store.auditHead();
  assert.equal(h2.count, 2, "count advances");
  assert.notEqual(h2.head, h1.head, "head advances with each entry → a fresh checkpoint is sealed");
  const newest = (await db.query("SELECT hash FROM access_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1")).rows[0].hash;
  assert.equal(h2.head, newest, "head is the hash of the newest chained row (what gets anchored)");
});

test("listAuditLog: newest-first, carries client name, and shows detached (offboarded) rows", async () => {
  const a = await store.createInstitution({ name: "Acme Bank", slug: "acme" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", action: "institution_created", detail: "onboarded Acme Bank" });
  await store.logAccess({ actorKind: "analyst", actor: "amina", action: "operator_login" });

  const feed = await store.listAuditLog({ limit: 50 });
  assert.equal(feed.length, 2);
  assert.equal(feed[0].action, "operator_login", "newest first");
  assert.equal(feed[0].institution_name, null, "a global event has no client");
  assert.equal(feed[1].institution_name, "Acme Bank", "client name joined for a client-scoped event");
  assert.ok(feed.every((r) => r.chained === true), "feed marks entries as chained");
});
