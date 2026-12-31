// C8/C9 — RBAC depth (viewer role + per-client scope) and on-call/escalation primitives. Proves:
// canMutate reflects the read-only viewer; analyst_scopes round-trip + replace semantics; scope filtering
// on listAll / countIncidents / metrics / searchEvents (an analyst sees only assigned clients, unscoped sees
// all); soc_settings round-trip (on-call store); escalateIncident fires once, (re)assigns only when unassigned,
// and never bumps updated_at (the SLA anchor). Runs against veriark_soc_test12.
//   createdb veriark_soc_test12   (once)   then:   npm test

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword, canMutate, ROLES } from "../src/auth.js";

const CONN = process.env.VERIARK_SOC_TEST_DB12 || "postgres:///veriark_soc_test12";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => {
  await db.query("TRUNCATE incidents, institutions, analysts, analyst_sessions, analyst_scopes, events RESTART IDENTITY CASCADE");
  await db.query("TRUNCATE soc_settings");
});
after(async () => { await db.close(); });

const mkAnalyst = async (u, role) => { const { salt, hash } = await hashPassword("pw"); return store.createAnalyst({ username: u, displayName: u, passwordHash: hash, passwordSalt: salt, role }); };
const mkHeld = async (instId, sev = "high") => {
  const c = { source: "generic", externalId: randomUUID(), dedupKey: `generic:${randomUUID()}`, summary: "s", target: "T", severity: sev, rule: "r", sources: [], detectedAt: new Date().toISOString() };
  const { row } = await store.createIngested(instId, c, randomUUID(), "soc.contain");
  await store.applyDecision(instId, row.id, { status: "held", operation: "soc.contain", decision: { allowed: true } });
  return (await store.get(instId, row.id));
};

test("canMutate: viewer is read-only; junior/senior/lead can mutate; ROLES is the four-rung ladder", () => {
  assert.equal(canMutate("viewer"), false);
  assert.equal(canMutate("junior"), true);
  assert.equal(canMutate("senior"), true);
  assert.equal(canMutate("lead"), true);
  assert.equal(canMutate("bogus"), false, "unknown role fails closed (read-only)");
  assert.deepEqual(ROLES, ["viewer", "junior", "senior", "lead"]);
});

test("analyst_scopes: set → read round-trip, replace semantics, dedup, and clear", async () => {
  const a = await mkAnalyst("v", "junior");
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  const i2 = await store.createInstitution({ name: "Two", slug: "two" });
  const i3 = await store.createInstitution({ name: "Three", slug: "three" });

  assert.deepEqual(await store.analystScopes(a.id), [], "unscoped by default");

  await store.setAnalystScopes(a.id, [i1.id, i2.id, i1.id]); // dup i1
  assert.deepEqual([...await store.analystScopes(a.id)].sort(), [i1.id, i2.id].sort(), "deduped set stored");

  await store.setAnalystScopes(a.id, [i3.id]); // replace, not append
  assert.deepEqual(await store.analystScopes(a.id), [i3.id], "setAnalystScopes REPLACES the set");

  await store.setAnalystScopes(a.id, []); // clear → unscoped
  assert.deepEqual(await store.analystScopes(a.id), [], "empty set clears → unscoped (all)");
});

test("listAll / countIncidents respect scope: analyst sees only assigned clients; unscoped sees all", async () => {
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  const i2 = await store.createInstitution({ name: "Two", slug: "two" });
  await mkHeld(i1.id); await mkHeld(i1.id); await mkHeld(i2.id);

  const unscoped = await store.listAll({});
  assert.equal(unscoped.length, 3, "no scope → every client's incidents");
  assert.equal(await store.countIncidents(null), 3);

  const scoped = await store.listAll({ scopeIds: [i1.id] });
  assert.equal(scoped.length, 2, "scoped → only the assigned client");
  assert.ok(scoped.every((r) => r.institution_id === i1.id), "no cross-tenant leakage in the queue");
  assert.equal(await store.countIncidents([i1.id]), 2, "count matches scope");
});

test("metrics respects scope: totals count only assigned clients", async () => {
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  const i2 = await store.createInstitution({ name: "Two", slug: "two" });
  await mkHeld(i1.id); await mkHeld(i2.id); await mkHeld(i2.id);

  const all = await store.metrics({});
  assert.equal(all.counts.total, 3, "unscoped metrics see everything");

  const scoped = await store.metrics({ scopeIds: [i2.id] });
  assert.equal(scoped.counts.total, 2, "scoped metrics see only the assigned client");
});

test("searchEvents respects scope: cross-client only within assigned clients", async () => {
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  const i2 = await store.createInstitution({ name: "Two", slug: "two" });
  await store.insertEvents(i1.id, [{ eventType: "auth_failure", data: { source_ip: "1.1.1.1" } }]);
  await store.insertEvents(i2.id, [{ eventType: "auth_failure", data: { source_ip: "2.2.2.2" } }]);

  const all = await store.searchEvents({ eventType: "auth_failure" });
  assert.equal(all.events.length, 2, "unscoped search sees both clients");

  const scoped = await store.searchEvents({ eventType: "auth_failure", scopeIds: [i1.id] });
  assert.equal(scoped.events.length, 1, "scoped search sees only the assigned client");
  assert.equal(scoped.events[0].institution_id, i1.id);
});

// GUARD-RAIL (adversarial-review finding, Area 1): store.metrics / store.searchEvents give an explicit
// institutionId PRECEDENCE over scopeIds. That is correct for an operator-chosen single-client view, but it
// means a route that resolves a ?slug=/?institution= query param into institutionId MUST re-check that slug
// against the caller's scope — otherwise a scoped analyst reads another tenant by naming it. This test pins
// the precedence so the route-level scope guard (server.js /api/metrics + /api/events) stays load-bearing.
test("institutionId overrides scopeIds in metrics/searchEvents — route guard MUST re-check the slug", async () => {
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  const i2 = await store.createInstitution({ name: "Two", slug: "two" });
  await mkHeld(i2.id);
  await store.insertEvents(i2.id, [{ eventType: "auth_failure", data: { source_ip: "9.9.9.9" } }]);

  // analyst scoped to i1 asks (via a query param the route resolved) for i2 — the STORE returns i2's data.
  const m = await store.metrics({ institutionId: i2.id, scopeIds: [i1.id] });
  assert.equal(m.counts.total, 1, "institutionId wins over scopeIds in the store — this is why the route must guard the slug");
  const ev = await store.searchEvents({ institutionId: i2.id, scopeIds: [i1.id], eventType: "auth_failure" });
  assert.equal(ev.events.length, 1, "same precedence in searchEvents — route guard is the control, not the store");
});

test("soc_settings round-trip stores + overwrites JSON (the on-call record)", async () => {
  assert.equal(await store.getSetting("on_call"), null, "unset → null");
  await store.setSetting("on_call", { analystId: "abc" });
  assert.deepEqual(await store.getSetting("on_call"), { analystId: "abc" });
  await store.setSetting("on_call", { analystId: "xyz" });
  assert.deepEqual(await store.getSetting("on_call"), { analystId: "xyz" }, "overwrite, not duplicate");
  await store.setSetting("on_call", null);
  assert.equal(await store.getSetting("on_call"), null, "cleared on-call");
});

test("escalateIncident: fires once, assigns only when unassigned, never bumps updated_at", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const oncall = await mkAnalyst("oc", "senior");
  const held = await mkHeld(inst.id);
  const before = (await store.get(inst.id, held.id)).updated_at;

  const esc = await store.escalateIncident(inst.id, held.id, { note: "held past SLA", assignTo: oncall.id });
  assert.ok(esc, "a held incident escalates");
  assert.ok(esc.escalated_at, "escalated_at stamped");
  assert.equal(esc.assigned_analyst_id, oncall.id, "unassigned → routed to on-call");
  assert.equal(String(esc.updated_at.getTime?.() ?? esc.updated_at), String(before.getTime?.() ?? before), "updated_at NOT bumped (it anchors SLA time)");

  const again = await store.escalateIncident(inst.id, held.id, { note: "again", assignTo: oncall.id });
  assert.equal(again, null, "cannot escalate twice (guarded on escalated_at IS NULL)");
});

test("escalateIncident does not steal an already-assigned incident", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const owner = await mkAnalyst("owner", "senior");
  const oncall = await mkAnalyst("oc", "lead");
  const held = await mkHeld(inst.id);
  await store.assignIncident(inst.id, held.id, owner.id);

  const esc = await store.escalateIncident(inst.id, held.id, { note: "x", assignTo: oncall.id });
  assert.ok(esc, "assigned incident still escalates");
  assert.equal(esc.assigned_analyst_id, owner.id, "COALESCE keeps the existing owner; on-call does not steal it");
});

test("escalateIncident refuses a resolved/closed incident (only open states escalate)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const held = await mkHeld(inst.id);
  await store.claim(inst.id, held.id);
  await store.update(inst.id, held.id, {
    status: "resolved", operation: "soc.contain", approval: { approver: "x", at: new Date().toISOString() },
    action: { vendor: "mock", action: "contain", target: "T", vendorRef: "r" },
    evidence: { content: { x: 1 }, hash: "h", anchored: true, anchorNote: "" },
  });
  assert.equal(await store.escalateIncident(inst.id, held.id, { note: "n" }), null, "resolved incidents are not escalatable");
});

test("listAnalystsWithScopes returns role + scope slugs for the team view", async () => {
  const lead = await mkAnalyst("lead1", "lead");
  const v = await mkAnalyst("viewer1", "viewer");
  const i1 = await store.createInstitution({ name: "One", slug: "one" });
  await store.setAnalystScopes(v.id, [i1.id]);

  const team = await store.listAnalystsWithScopes();
  const byUser = Object.fromEntries(team.map((a) => [a.username, a]));
  assert.equal(byUser.lead1.role, "lead");
  assert.deepEqual(byUser.lead1.scopes, [], "lead unscoped");
  assert.equal(byUser.viewer1.role, "viewer");
  assert.deepEqual(byUser.viewer1.scopes, ["one"], "viewer scoped to its assigned client (by slug)");
});
