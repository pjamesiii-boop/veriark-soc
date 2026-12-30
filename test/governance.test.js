// Phase 6 — data governance. Proves: per-engagement DPA terms, least-privilege access logging, that
// retention is ENFORCED (a purge past the contracted window, logged), and the trust-floor artifact.
// Runs against veriark_soc_test5.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";
import { validSlaWindows } from "../src/sla.js";
import { genTempPassword, hashPassword, verifyPassword } from "../src/auth.js";
import { TRUST_FLOOR } from "../src/trust-floor.js";

const CONN = process.env.VERIARK_SOC_TEST_DB5 || "postgres:///veriark_soc_test5";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, analyst_sessions, client_users, client_sessions, access_log RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const canon = (id) => normalize("generic", { id, description: "incident " + id, host: "H", severity: "high" });

test("setEngagement updates terms; dpa_accepted_at set only when a DPA version is provided; COALESCE preserves", async () => {
  await store.createInstitution({ name: "A", slug: "a" });
  let e = await store.setEngagement("a", { dataResidency: "Ghana", retentionDays: 90 });
  assert.equal(e.data_residency, "Ghana");
  assert.equal(e.retention_days, 90);
  assert.equal(e.dpa_accepted_at, null, "no DPA version → not accepted yet");
  e = await store.setEngagement("a", { dpaVersion: "2026.1" });
  assert.equal(e.dpa_version, "2026.1");
  assert.ok(e.dpa_accepted_at, "DPA version → accepted timestamp set");
  assert.equal(e.retention_days, 90, "unspecified field preserved via COALESCE");
});

test("dpa_accepted_at stamps on a NEW version but not on a re-submit of the same version", async () => {
  await store.createInstitution({ name: "A", slug: "a" });
  const e1 = await store.setEngagement("a", { dpaVersion: "2026.1" });
  const t1 = e1.dpa_accepted_at;
  assert.ok(t1, "first version → accepted");
  const e2 = await store.setEngagement("a", { dpaVersion: "2026.1" });
  assert.equal(new Date(e2.dpa_accepted_at).getTime(), new Date(t1).getTime(), "same version → acceptance NOT re-stamped");
  const e3 = await store.setEngagement("a", { dpaVersion: "2026.2" });
  assert.ok(new Date(e3.dpa_accepted_at).getTime() >= new Date(t1).getTime(), "new version → re-stamped");
});

test("access log records per institution and lists newest-first", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  await store.logAccess({ institutionId: a.id, actorKind: "client", actor: "ciso@a", action: "listed" });
  await store.logAccess({ institutionId: a.id, actorKind: "analyst", actor: "amina", incidentId: randomUUID(), action: "viewed_report" });
  const log = await store.listAccessLog(a.id);
  assert.equal(log.length, 2);
  assert.equal(log[0].action, "viewed_report", "newest first");
  assert.equal(log[1].action, "listed");
  assert.equal(log[0].actor, "amina");
});

test("retention is ENFORCED: incidents past the window are purged, recent kept, and the purge is logged", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  await store.setEngagement("a", { retentionDays: 30 });
  const old = await store.createIngested(a.id, canon("old"), randomUUID(), "soc.contain");
  const recent = await store.createIngested(a.id, canon("recent"), randomUUID(), "soc.contain");
  await db.query("UPDATE incidents SET created_at = now() - interval '40 days' WHERE id = $1", [old.row.id]);

  const purged = await store.purgeExpiredIncidents();
  const mine = purged.find((pp) => pp.institutionId === a.id);
  assert.equal(mine.purged, 1, "one incident past the 30-day window purged");
  assert.equal(await store.clientGetIncident(a.id, old.row.id), null, "old incident deleted");
  assert.ok(await store.clientGetIncident(a.id, recent.row.id), "recent incident kept");
  const log = await store.listAccessLog(a.id);
  assert.ok(log.find((l) => l.action === "purge" && /30-day/.test(l.detail)), "the purge is logged for review");
});

test("deleteInstitution: incidents + client users CASCADE; the audit trail is RETAINED (detached), not erased", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  await store.createIngested(a.id, canon("x1"), randomUUID(), "soc.contain");
  await store.createIngested(a.id, canon("x2"), randomUUID(), "soc.contain");
  await store.createClientUser({ institutionId: a.id, username: "c@a", displayName: "C", passwordHash: "h", passwordSalt: "s" });
  await store.logAccess({ institutionId: a.id, actorKind: "client", actor: "c@a", action: "listed" });

  const r = await store.deleteInstitution(a.id);
  assert.equal(r.incidents, 2, "returns the number of incidents removed");
  assert.equal(r.clients, 1, "client users counted");
  assert.equal(r.auditRetained, 1, "audit entries retained (detached), not erased");
  assert.equal(await store.getInstitutionBySlug("a"), null, "institution gone");
  for (const tbl of ["incidents", "client_users"]) {
    const n = (await db.query(`SELECT count(*)::int AS n FROM ${tbl} WHERE institution_id = $1`, [a.id])).rows[0].n;
    assert.equal(n, 0, `${tbl} cascaded to 0`);
  }
  // the audit row SURVIVES the offboard, keeping its original institution_id (immutable — no FK to null it),
  // so the hash chain stays valid (the record that this client existed, and was deleted, is permanent).
  const kept = (await db.query("SELECT count(*)::int AS n FROM access_log WHERE institution_id = $1 AND actor = 'c@a'", [a.id])).rows[0].n;
  assert.equal(kept, 1, "the client's audit row is retained with its original institution_id");
  const v = await store.verifyAuditChain();
  assert.equal(v.ok, true, "offboard does NOT break the audit chain (institution_id is immutable in the log)");
});

test("listAll: cross-client triage — carries institution name + slug, awaiting-approval sorts first", async () => {
  const a = await store.createInstitution({ name: "Alpha Bank", slug: "alpha" });
  const b = await store.createInstitution({ name: "Beta Pay", slug: "beta" });
  const r1 = await store.createIngested(a.id, canon("x1"), randomUUID(), "soc.contain");
  const r2 = await store.createIngested(b.id, canon("x2"), randomUUID(), "soc.contain");
  await store.setStatus(a.id, r1.row.id, "resolved");
  await store.setStatus(b.id, r2.row.id, "held");

  const all = await store.listAll();
  const mine = all.filter((x) => [r1.row.id, r2.row.id].includes(x.id));
  assert.equal(mine.length, 2, "both clients' incidents appear in one list");
  assert.ok(mine.every((x) => x.institution_name && x.institution_slug), "each row carries institution name + slug");
  assert.ok(all.findIndex((x) => x.id === r2.row.id) < all.findIndex((x) => x.id === r1.row.id), "held (awaiting approval) sorts above resolved");
});

test("case management: assignment (reassignable) + append-only notes, tenant-scoped", async () => {
  const inst = await store.createInstitution({ name: "CaseCo", slug: "caseco" });
  const an = await store.createAnalyst({ username: "cmu1", displayName: "Analyst One", passwordHash: "h", passwordSalt: "s", role: "senior" });
  const inc = await store.createIngested(inst.id, canon("c1"), randomUUID(), "soc.contain");

  let row = await store.assignIncident(inst.id, inc.row.id, an.id);
  assert.equal(row.assigned_analyst_id, an.id, "assigned to the analyst");
  row = await store.assignIncident(inst.id, inc.row.id, null);
  assert.equal(row.assigned_analyst_id, null, "assignment is clearable/reassignable");

  await store.addNote(inst.id, inc.row.id, { authorAnalystId: an.id, authorName: "Analyst One", body: "first" });
  await store.addNote(inst.id, inc.row.id, { authorAnalystId: an.id, authorName: "Analyst One", body: "second" });
  const notes = await store.listNotes(inst.id, inc.row.id);
  assert.equal(notes.length, 2, "both notes recorded");
  assert.deepEqual(notes.map((n) => n.body), ["first", "second"], "append-only, chronological");

  const other = await store.createInstitution({ name: "Other", slug: "other" });
  assert.equal((await store.listNotes(other.id, inc.row.id)).length, 0, "notes are tenant-scoped");
});

test("metrics: caseload + SLA outcome (met vs breached by containment time) + breaching-now", async () => {
  const a = await store.createInstitution({ name: "Metrico", slug: "metrico" });
  const mk = async (id) => (await store.createIngested(a.id, canon(id), randomUUID(), "soc.contain")).row;
  const r1 = await mk("m1"), r2 = await mk("m2"), r3 = await mk("m3"), r4 = await mk("m4");
  // r1: resolved, contained BEFORE its SLA deadline → MET
  await db.query("UPDATE incidents SET status='resolved', detected_at=now()-interval '20 min', sla_due_at=now()+interval '40 min', approval=jsonb_build_object('approver','a','at',(now()-interval '15 min')::text) WHERE id=$1", [r1.id]);
  // r2: resolved, contained AFTER its SLA deadline → BREACHED (contained late)
  await db.query("UPDATE incidents SET status='resolved', detected_at=now()-interval '120 min', sla_due_at=now()-interval '60 min', approval=jsonb_build_object('approver','a','at',(now()-interval '10 min')::text) WHERE id=$1", [r2.id]);
  // r3: still held, already past its SLA → breaching now (presumptive breach)
  await db.query("UPDATE incidents SET status='held', sla_due_at=now()-interval '5 min' WHERE id=$1", [r3.id]);
  // r4: containment FAILED → breach (did not contain in time); must NOT vanish from the SLA number
  await db.query("UPDATE incidents SET status='failed', sla_due_at=now()-interval '30 min' WHERE id=$1", [r4.id]);

  const m = await store.metrics({ institutionId: a.id });
  assert.equal(m.counts.total, 4);
  assert.equal(m.counts.contained, 2, "two resolved");
  assert.equal(m.counts.awaiting, 1, "one held");
  assert.equal(m.counts.failed, 1, "one failed");
  assert.equal(m.counts.sla_met, 1, "r1 contained within SLA");
  assert.equal(m.counts.sla_breached, 3, "contained-late + open-past-due + failed all count as breached (honest denominator)");
  assert.equal(m.counts.open_breaching, 1, "r3 held past SLA");
  assert.ok(m.mttr.n === 2 && Number(m.mttr.mean_s) > 0, "time-to-respond computed over resolved");
});

test("per-engagement SLA windows: contracted window baked into sla_due_at at ingest; null clears to defaults", async () => {
  const a = await store.createInstitution({ name: "SlaCo", slug: "slaco" });
  // Contract a tight critical window: 5 minutes (build-time default is 15).
  const e = await store.setEngagement("slaco", { slaWindows: { critical: 5 } });
  assert.equal(e.sla_windows.critical, 5, "contracted window persisted");
  assert.equal((await store.getEngagement(a.id)).sla_windows.critical, 5, "readable via getEngagement");

  const crit = normalize("generic", { id: "s1", description: "x", host: "H", severity: "critical" });
  const r = (await store.createIngested(a.id, crit, randomUUID(), "soc.contain")).row;
  const dueMin = (new Date(r.sla_due_at).getTime() - new Date(r.detected_at).getTime()) / 60000;
  assert.ok(Math.abs(dueMin - 5) < 0.02, `sla_due_at uses the 5-min contracted window (got ${dueMin})`);

  // Clear back to defaults; a NEW critical incident uses the 15-min default (open incidents keep their window).
  const e2 = await store.setEngagement("slaco", { slaWindows: null });
  assert.equal(e2.sla_windows, null, "windows cleared to defaults");
  const crit2 = normalize("generic", { id: "s2", description: "y", host: "H", severity: "critical" });
  const r2 = (await store.createIngested(a.id, crit2, randomUUID(), "soc.contain")).row;
  const dueMin2 = (new Date(r2.sla_due_at).getTime() - new Date(r2.detected_at).getTime()) / 60000;
  assert.ok(Math.abs(dueMin2 - 15) < 0.02, `after clear, default 15-min window applies (got ${dueMin2})`);

  // Unspecified slaWindows must NOT disturb existing windows (COALESCE-equivalent via the $6 flag).
  await store.setEngagement("slaco", { slaWindows: { high: 30 } });
  const kept = await store.setEngagement("slaco", { dpaVersion: "2026.9" }); // no slaWindows key
  assert.equal(kept.sla_windows.high, 30, "omitting slaWindows preserves the contracted windows");

  // Validator rejects out-of-range + unknown severity + type-coercion tricks (a window must be a stated number).
  assert.ok(validSlaWindows({ high: 0 }).error, "rejects below-range minutes");
  assert.ok(validSlaWindows({ bogus: 10 }).error, "rejects unknown severity");
  assert.ok(validSlaWindows({ critical: true }).error, "rejects boolean (no true→1 coercion)");
  assert.ok(validSlaWindows({ high: [5] }).error, "rejects array (no [5]→5 coercion)");
  assert.ok(validSlaWindows({ low: "500" }).error, "rejects numeric string (no \"500\"→500 coercion)");
  assert.ok(validSlaWindows({ medium: 5.5 }).error, "rejects non-integer minutes");
});

test("onboarding credential: genTempPassword is unambiguous + unique, and the created client login verifies", async () => {
  const p = genTempPassword();
  assert.match(p, /^([2-9ABCDEFGHJKMNPQRSTVWXYZ]{4}-){3}[2-9ABCDEFGHJKMNPQRSTVWXYZ]{4}$/, "4 groups of 4 unambiguous chars (no 0/O/1/I/L/U)");
  const many = new Set(Array.from({ length: 200 }, () => genTempPassword()));
  assert.equal(many.size, 200, "no collisions across 200 generated passwords");

  const inst = await store.createInstitution({ name: "OnboardCo", slug: "onboardco" });
  const temp = genTempPassword();
  const { salt, hash } = await hashPassword(temp);
  const cu = await store.createClientUser({ institutionId: inst.id, username: "ciso@onboardco.com", displayName: "CISO", passwordHash: hash, passwordSalt: salt });
  assert.equal(cu.username, "ciso@onboardco.com");
  const back = await store.getClientUserByUsername("ciso@onboardco.com");
  assert.ok(back, "created login is found (the route's duplicate-refusal basis)");
  assert.ok(await verifyPassword(temp, back.password_salt, back.password_hash), "the generated one-time password actually authenticates");
  assert.ok(!(await verifyPassword("WRONG-PASS-WORD-XXXX", back.password_salt, back.password_hash)), "a wrong password is rejected");

  // Atomic create-if-absent: a duplicate username returns null (never another user's row), and the
  // original password is untouched — so the onboarding route can't hand out a temp password that won't work.
  const dup = await store.createClientUserIfAbsent({ institutionId: inst.id, username: "ciso@onboardco.com", displayName: "Impostor", passwordHash: "x", passwordSalt: "y" });
  assert.equal(dup, null, "duplicate username → null (refused atomically)");
  const still = await store.getClientUserByUsername("ciso@onboardco.com");
  assert.ok(await verifyPassword(temp, still.password_salt, still.password_hash), "original password is unchanged by the refused duplicate");
  assert.equal(still.display_name, "CISO", "display name not overwritten by the refused duplicate");
});

test("trust floor is a versioned artifact carrying the honesty refusals", () => {
  assert.ok(TRUST_FLOOR.version && TRUST_FLOOR.updated);
  assert.ok(TRUST_FLOOR.guarantees.length && TRUST_FLOOR.humanGates.length && TRUST_FLOOR.dataHandling.length);
  assert.ok(TRUST_FLOOR.willNotDo.length >= 3);
  assert.ok(TRUST_FLOOR.willNotDo.some((x) => /court-admissible/i.test(x)), "refuses the court-admissible overclaim");
  assert.ok(TRUST_FLOOR.willNotDo.some((x) => /certainty|uncertain/i.test(x)), "refuses to overstate certainty");
});
