// D5 — posture reports. Proves: postureAggregate windows + counts (incidents/severity/detections/assets);
// buildPostureContent computes the honest SLA denominator and hashes recomputably; reports persist with
// their content + hash and round-trip; the cadence due-logic is correct. Runs against veriark_soc_test11.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";
import { EvidencePackage } from "../src/evidence.js";
import { buildPostureContent } from "../src/posture.js";

const CONN = process.env.VERIARK_SOC_TEST_DB11 || "postgres:///veriark_soc_test11";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, events, playbook_runs, playbook_steps, alerts, access_log, posture_reports RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const canon = (id, sev = "high") => normalize("generic", { id, description: "incident " + id, host: "H-" + id, severity: sev });

test("postureAggregate windows incidents + counts detections / severity / assets", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  await store.createIngested(a.id, canon("w1", "high"), randomUUID(), "soc.contain");
  await store.createIngested(a.id, canon("w2", "critical"), randomUUID(), "soc.contain");
  const det = normalize("veriark_detection", { id: "brute_force_auth:1.1.1.1:5", summary: "Credential attack", target: "1.1.1.1", severity: "high", rule: "x", indicators: ["1.1.1.1"] });
  await store.createIngested(a.id, det, randomUUID(), "soc.contain");
  const old = await store.createIngested(a.id, canon("old", "low"), randomUUID(), "soc.contain");
  await db.query("UPDATE incidents SET created_at = now() - interval '60 days' WHERE id = $1", [old.row.id]);

  const now = Date.now();
  const agg = await store.postureAggregate(a.id, new Date(now - 30 * 86_400_000).toISOString(), new Date(now + 60_000).toISOString());
  assert.equal(agg.incidents.total, 3, "3 in-window (the 60-day-old one is excluded)");
  assert.equal(agg.incidents.detections, 1, "one Veriark-detection incident");
  assert.equal(agg.incidents.sev_critical, 1);
  assert.equal(agg.incidents.sev_high, 2, "w1 + the detection");
  assert.ok(agg.topAssets.length >= 1 && agg.topAssets[0].n >= 1, "top assets computed");
});

test("postureAggregate SLA denominator matches the internal metric — open-past-due counts as breached", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const held = await store.createIngested(a.id, canon("latebird", "high"), randomUUID(), "soc.contain");
  await store.setStatus(a.id, held.row.id, "held");
  await db.query("UPDATE incidents SET sla_due_at = now() - interval '30 min' WHERE id = $1", [held.row.id]); // open, past SLA
  const now = Date.now();
  const agg = await store.postureAggregate(a.id, new Date(now - 30 * 86_400_000).toISOString(), new Date(now + 60_000).toISOString());
  assert.equal(agg.incidents.sla_breached, 1, "an incident open past its SLA is a breach (not hidden from the client report)");
  // and it must agree with the live operator metric for the same tenant
  const live = await store.metrics({ institutionId: a.id });
  assert.ok(live.counts.sla_breached >= 1, "the internal dashboard counts it too — report must not read more favorably");
});

test("buildPostureContent: honest SLA compliance + deterministic recomputable hash", () => {
  const agg = {
    incidents: { total: 4, contained: 3, declined: 0, blocked: 0, failed: 1, open: 0, detections: 1, sev_critical: 1, sev_high: 2, sev_medium: 1, sev_low: 0, sla_met: 3, sla_breached: 1 },
    mttr: { n: 3, mean_s: 120, median_s: 90 }, playbookRuns: 1, playbookStepsExecuted: 4, alertsSent: 2, consequentialApprovals: 5, topAssets: [{ target: "H1", n: 2 }],
  };
  const content = buildPostureContent({ name: "A", slug: "a" }, agg, { start: new Date(Date.now() - 30 * 86_400_000).toISOString(), end: new Date().toISOString(), generatedAt: new Date().toISOString() });
  assert.equal(content.sla.compliancePct, 75, "3 met / (3 met + 1 breached) = 75%");
  assert.equal(content.summary.detectionsRaised, 1);
  assert.equal(content.governance.consequentialActionsApproved, 5);
  const ev1 = new EvidencePackage(content), ev2 = new EvidencePackage(content);
  assert.equal(ev1.hash, ev2.hash, "same content → same hash");
  assert.ok(ev1.verify(), "hash recomputes over content");

  const zero = buildPostureContent({ name: "A", slug: "a" }, { ...agg, incidents: { ...agg.incidents, sla_met: 0, sla_breached: 0 } }, { start: new Date().toISOString(), end: new Date().toISOString(), generatedAt: new Date().toISOString() });
  assert.equal(zero.sla.compliancePct, null, "no concluded incidents → null, not a fake 100%");
});

test("createPostureReport round-trips content + hash; list/get; cadence due-logic", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const content = { kind: "veriark-posture-report", version: 1, x: 42 };
  const row = await store.createPostureReport(a.id, { periodStart: new Date(Date.now() - 7 * 86_400_000).toISOString(), periodEnd: new Date().toISOString(), cadence: "weekly", content, hash: "deadbeef", anchored: true, anchorNote: null, generatedBy: "amina" });
  assert.ok(row.id);
  const got = await store.getPostureReport(a.id, row.id);
  assert.deepEqual(got.content, content, "content round-trips");
  assert.equal(got.hash, "deadbeef"); assert.equal(got.anchored, true);
  const list = await store.listPostureReports(a.id);
  assert.equal(list.length, 1); assert.equal(list[0].cadence, "weekly");

  await store.setEngagement("a", { reportCadence: "weekly" });
  assert.ok(!(await store.institutionsDueForReport("weekly", 7)).some((i) => i.id === a.id), "not due — a weekly report exists in the last 7 days");
  await store.setEngagement("a", { reportCadence: "monthly" });
  assert.ok((await store.institutionsDueForReport("monthly", 30)).some((i) => i.id === a.id), "due — no monthly report yet");
  assert.equal((await store.getEngagement(a.id)).report_cadence, "monthly", "cadence persisted on the engagement");
});
