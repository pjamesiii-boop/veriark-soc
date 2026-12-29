// Phase 3 — operators. Proves: password hashing, the earned-autonomy ladder, sessions, role
// promotion, and the QA sign-off gate with separation of duties. Runs against veriark_soc_test3.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword, verifyPassword, canApprove, minRoleFor, canQA, newSessionToken, sessionTokenHash } from "../src/auth.js";

const CONN = process.env.VERIARK_SOC_TEST_DB3 || "postgres:///veriark_soc_test3";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, analyst_sessions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const mkAnalyst = async (u, role) => { const { salt, hash } = await hashPassword("pw"); return store.createAnalyst({ username: u, displayName: u, passwordHash: hash, passwordSalt: salt, role }); };

test("password hashing verifies correct, rejects wrong + tampered", async () => {
  const { salt, hash } = await hashPassword("s3cret");
  assert.equal(await verifyPassword("s3cret", salt, hash), true);
  assert.equal(await verifyPassword("wrong", salt, hash), false);
  assert.equal(await verifyPassword("s3cret", salt, hash.slice(0, -1) + (hash.endsWith("0") ? "1" : "0")), false);
});

test("earned-autonomy ladder: role rank vs severity", () => {
  assert.equal(canApprove("junior", "medium"), true);
  assert.equal(canApprove("junior", "high"), false);
  assert.equal(canApprove("junior", "critical"), false);
  assert.equal(canApprove("senior", "high"), true);
  assert.equal(canApprove("senior", "critical"), false);
  assert.equal(canApprove("lead", "critical"), true);
  assert.equal(minRoleFor("critical"), "lead");
  assert.equal(minRoleFor("high"), "senior");
  assert.equal(minRoleFor("low"), "junior");
});

test("sessions: create → resolve to analyst; delete + expiry invalidate", async () => {
  const a = await mkAnalyst("u", "senior");
  const s1 = newSessionToken();
  await store.createSession(s1.hash, a.id, new Date(Date.now() + 3_600_000));
  const got = await store.getSessionAnalyst(sessionTokenHash(s1.token));
  assert.equal(got.username, "u");
  assert.equal(got.role, "senior");
  await store.deleteSession(sessionTokenHash(s1.token));
  assert.equal(await store.getSessionAnalyst(sessionTokenHash(s1.token)), null, "deleted session gone");

  const s2 = newSessionToken();
  await store.createSession(s2.hash, a.id, new Date(Date.now() - 1000)); // already expired
  assert.equal(await store.getSessionAnalyst(sessionTokenHash(s2.token)), null, "expired session not returned");
});

test("role promotion (earning autonomy) changes what the gate allows", async () => {
  const a = await mkAnalyst("j", "junior");
  assert.equal(canApprove((await store.getAnalystById(a.id)).role, "critical"), false);
  await store.setAnalystRole(a.id, "lead");
  assert.equal(canApprove((await store.getAnalystById(a.id)).role, "critical"), true);
});

test("QA sign-off: a different lead signs a resolved incident; the approver cannot; no double-sign", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const approver = await mkAnalyst("lead1", "lead");
  const reviewer = await mkAnalyst("lead2", "lead");

  const c = { source: "generic", externalId: "x", dedupKey: "generic:x", summary: "s", target: "T", severity: "critical", rule: "r", sources: [], detectedAt: new Date().toISOString() };
  const { row } = await store.createIngested(inst.id, c, randomUUID(), "soc.contain");
  await store.applyDecision(inst.id, row.id, { status: "held", operation: "soc.contain", decision: { allowed: true } });
  await store.claim(inst.id, row.id);
  const resolved = { status: "resolved", operation: "soc.contain", approval: { approver: "lead1", at: new Date().toISOString() }, action: { vendor: "mock", action: "contain", target: "T", vendorRef: "r" }, evidence: { content: { x: 1 }, hash: "h", anchored: true, anchorNote: "" } };
  await store.update(inst.id, row.id, resolved, approver.id);

  assert.equal(await store.qaSignoff(inst.id, row.id, approver), null, "approver blocked by separation of duties");
  const signed = await store.qaSignoff(inst.id, row.id, reviewer);
  assert.ok(signed && signed.qa, "a different lead signs off");
  assert.equal(signed.qa.reviewer, "lead2");
  assert.equal(await store.qaSignoff(inst.id, row.id, reviewer), null, "cannot double-sign");
});

test("last-lead lockout guard: cannot demote the only lead; allowed once a second lead exists", async () => {
  const only = await mkAnalyst("lead1", "lead");
  await assert.rejects(() => store.setAnalystRole(only.id, "senior"), /last lead/i, "the only lead cannot be demoted");
  await mkAnalyst("lead2", "lead");
  const demoted = await store.setAnalystRole(only.id, "senior");
  assert.equal(demoted.role, "senior", "demotion allowed once another lead remains");
});

test("canQA helper reflects role + status + SoD (fail-closed on null approver)", () => {
  const lead = { id: "L", role: "lead" };
  const senior = { id: "S", role: "senior" };
  assert.equal(canQA(lead, { status: "resolved", qa: null, approver_analyst_id: "other" }), true);
  assert.equal(canQA(lead, { status: "resolved", qa: null, approver_analyst_id: "L" }), false, "approver can't QA own work");
  assert.equal(canQA(lead, { status: "resolved", qa: { x: 1 }, approver_analyst_id: "other" }), false, "already signed");
  assert.equal(canQA(lead, { status: "held", qa: null, approver_analyst_id: "other" }), false, "not resolved");
  assert.equal(canQA(senior, { status: "resolved", qa: null, approver_analyst_id: "other" }), false, "not a lead");
  assert.equal(canQA(lead, { status: "resolved", qa: null, approver_analyst_id: null }), false, "fail-closed: no recorded approver");
});
