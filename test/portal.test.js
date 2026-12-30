// Phase 5 — client trust portal. Proves: client auth + sessions, app-level per-institution isolation,
// that DB-level RLS ACTUALLY ENFORCES under a non-bypassing role (the Raptor lesson — a superuser test
// proves nothing), and client-facing report redaction. Runs against veriark_soc_test4.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword, verifyPassword, newSessionToken, sessionTokenHash } from "../src/auth.js";
import { normalize } from "../src/normalize.js";
import { buildReport } from "../src/report.js";
import { EvidencePackage } from "../src/evidence.js";

const CONN = process.env.VERIARK_SOC_TEST_DB4 || "postgres:///veriark_soc_test4";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, analyst_sessions, client_users, client_sessions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const canon = (id) => normalize("generic", { id, description: "incident " + id, host: "H-" + id, severity: "high", rule_name: "r" });

test("client auth: create user, verify password, session resolves to user + institution", async () => {
  const inst = await store.createInstitution({ name: "Accra Trust Bank", slug: "a" });
  const { salt, hash } = await hashPassword("pw");
  const cu = await store.createClientUser({ institutionId: inst.id, username: "ciso@a.test", displayName: "A CISO", passwordHash: hash, passwordSalt: salt });
  const fetched = await store.getClientUserByUsername("ciso@a.test");
  assert.ok(await verifyPassword("pw", fetched.password_salt, fetched.password_hash));
  assert.equal(await verifyPassword("wrong", fetched.password_salt, fetched.password_hash), false);
  const s = newSessionToken();
  await store.createClientSession(s.hash, cu.id, new Date(Date.now() + 3_600_000));
  const sess = await store.getClientSessionUser(sessionTokenHash(s.token));
  assert.equal(sess.username, "ciso@a.test");
  assert.equal(sess.institution_id, inst.id);
  assert.equal(sess.institution_name, "Accra Trust Bank");
  await store.deleteClientSession(sessionTokenHash(s.token));
  assert.equal(await store.getClientSessionUser(sessionTokenHash(s.token)), null, "logout invalidates the session");
});

test("app-level isolation: clientListIncidents returns ONLY the institution's incidents", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  await store.createIngested(a.id, canon("a1"), randomUUID(), "soc.contain");
  await store.createIngested(a.id, canon("a2"), randomUUID(), "soc.contain");
  await store.createIngested(b.id, canon("b1"), randomUUID(), "soc.contain");
  const aList = await store.clientListIncidents(a.id);
  const bList = await store.clientListIncidents(b.id);
  assert.equal(aList.length, 2);
  assert.equal(bList.length, 1);
  assert.ok(aList.every((r) => r.institution_id === a.id));
  assert.equal(await store.clientGetIncident(b.id, aList[0].id), null, "cross-institution fetch returns nothing");
});

test("RLS ACTUALLY ENFORCES under a NON-BYPASSING role (SET ROLE) — scoped by the GUC", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  await store.createIngested(a.id, canon("a1"), randomUUID(), "soc.contain");
  await store.createIngested(b.id, canon("b1"), randomUUID(), "soc.contain");

  await db.query("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='veriark_rls_probe') THEN CREATE ROLE veriark_rls_probe NOSUPERUSER NOBYPASSRLS; END IF; END $$;");
  await db.query("GRANT SELECT ON incidents TO veriark_rls_probe");

  await db.withTx(async (c) => {
    await c.query("SET ROLE veriark_rls_probe"); // now RLS applies (role doesn't bypass)
    await c.query("SELECT set_config('app.institution', $1, true)", [a.id]);
    const scoped = (await c.query("SELECT institution_id FROM incidents")).rows;
    assert.ok(scoped.length >= 1 && scoped.every((r) => r.institution_id === a.id), "GUC set → RLS restricts to institution A");

    await c.query("SELECT set_config('app.institution', '', true)"); // unset → operator mode
    const all = (await c.query("SELECT DISTINCT institution_id FROM incidents")).rows;
    assert.ok(all.length >= 2, "GUC unset → unrestricted (operator/maintenance)");
    await c.query("RESET ROLE");
  });

  // Sanity: the DEFAULT (superuser) connection BYPASSES RLS — proving the restriction above was RLS
  // doing real work, not just a predicate (this is exactly the check the Raptor RLS lesson demands).
  const asSuper = (await db.query("SELECT DISTINCT institution_id FROM incidents")).rows;
  assert.ok(asSuper.length >= 2, "superuser bypasses RLS and sees all tenants");
});

test("migration 007 applied the FORCE flag (regression guard — NOT an enforcement proof)", async () => {
  // Flag-only: proves the DDL ran, not that anything isolates. Enforcement is proven by the
  // read-scoping test above and the write-rejection test below.
  const r = (await db.query("SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'incidents'")).rows[0];
  assert.equal(r.relrowsecurity, true, "RLS enabled on incidents");
  assert.equal(r.relforcerowsecurity, true, "RLS FORCEd — even the table owner is subject to the tenant policy");
});

test("RLS WITH CHECK rejects a cross-tenant WRITE under a set GUC (write-side enforcement, not flags)", async () => {
  const a = await store.createInstitution({ name: "wa", slug: "wa" });
  const b = await store.createInstitution({ name: "wb", slug: "wb" });
  await db.query("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='veriark_rls_probe') THEN CREATE ROLE veriark_rls_probe NOSUPERUSER NOBYPASSRLS; END IF; END $$;");
  await db.query("GRANT USAGE ON SCHEMA public TO veriark_rls_probe");
  await db.query("GRANT SELECT, INSERT ON incidents TO veriark_rls_probe");

  await assert.rejects(
    () => db.withTx(async (c) => {
      await c.query("SET LOCAL ROLE veriark_rls_probe");                       // tx-local → auto-resets on rollback
      await c.query("SELECT set_config('app.institution', $1, true)", [a.id]); // scoped to tenant A
      // attempt to write a row for tenant B while scoped to A → WITH CHECK (= USING) must reject it
      await c.query(
        "INSERT INTO incidents (institution_id, ref, exec_id, operation, status, severity, summary, target, detected_at, sla_due_at) VALUES ($1,'WX-1',gen_random_uuid(),'process_stop','held','high','x','t',now(),now())",
        [b.id]);
    }),
    /row-level security/i,
    "a non-bypassing role scoped to A cannot INSERT a row for B");
});

test("client report is redacted: role labels, no internal UUIDs, no raw content — but same verifiable hash", () => {
  const content = {
    incident: { id: "INC", summary: "C2", target: "T", severity: "critical", detectedAt: "2026-12-29T12:00:00.000Z", rule: "C2" },
    decision: { operation: "soc.contain", allowed: true, reason: "ok", correlationId: "corr-secret" },
    approval: { approver: "amina", at: "2026-12-29T12:01:00.000Z" },
    action: { vendor: "mock-sensor", action: "contain", target: "T", vendorRef: "r" },
    chainOfCustody: { executionId: "exec-secret-uuid", events: ["alert_received", "evidence_emitted"] },
    sources: ["EDR"], generatedAt: "2026-12-29T12:01:30.000Z",
  };
  const ev = new EvidencePackage(content);
  const row = { ref: "INC-1", status: "resolved", severity: "critical", summary: "C2", target: "T", rule: "C2",
    source: "generic", external_id: "x", detected_at: "2026-12-29T12:00:00.000Z", exec_id: "exec-secret-uuid", operation: "soc.contain",
    evidence: { content, hash: ev.hash, anchored: true, anchorNote: "" },
    qa: { reviewer: "kwame", reviewerName: "Kwame Owusu", at: "2026-12-29T12:05:00.000Z" } };

  const full = buildReport({ name: "A", slug: "a" }, row);
  const red = buildReport({ name: "A", slug: "a" }, row, { redact: true });

  assert.equal(full.remediation.approvedBy, "amina");
  assert.equal(red.remediation.approvedBy, "Veriark SOC analyst", "approver username redacted to a role label");
  assert.equal(red.custody.approver, "Veriark SOC analyst");
  assert.equal(red.custody.executionId, null, "internal execution UUID removed");
  assert.equal(red.governance.correlationId, "", "internal correlation id removed");
  assert.equal(red.signoff.reviewerName, "Veriark Head of Delivery", "QA reviewer name redacted to a role label");
  assert.equal(red.integrity.recomputable, false);
  assert.equal(red.integrity.content, undefined, "raw evidence content not exposed to the client");
  assert.equal(red.integrity.hash, full.integrity.hash, "same integrity digest — still verifiable via the Raptor anchor");
});
