// B6 — governed response playbooks (SOAR). Proves: each step is independently authorized + gated; the
// approval is anchored BEFORE the action (hard gate — anchor fail ⇒ no action); auto-safe steps auto-run
// but are still evidenced; the run persists per-step decision/approval/evidence; a full run drives a chain
// of individually-gated, individually-evidenced actions. Runs against veriark_soc_test9.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { PlaybookEngine } from "../src/playbook.js";
import { getPlaybook, playbookCatalogue } from "../src/playbooks.js";
import { MockSensor } from "../src/sensor.js";
import { EvidencePackage } from "../src/evidence.js";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";

const INCIDENT = { id: "INC-TEST-1", summary: "C2 beacon", target: "WS-1", severity: "high", rule: "beacon", detectedAt: new Date().toISOString(), sources: [] };

class RecordingGov {
  events = []; denyOps = new Set(); failOn = null;
  async authorize(op) { return { operation: op, allowed: !this.denyOps.has(op), reason: this.denyOps.has(op) ? "policy denies" : "permitted", correlationId: `c-${op}`, recourse: [] }; }
  async ingestEvents(_p, _e, evs) { for (const e of evs) { if (this.failOn && e.event_type === this.failOn) throw new Error(`anchor failed on ${e.event_type}`); this.events.push(e.event_type); } }
}

test("authorizeStep: consequential → held, auto-safe → auto, denied-policy → denied", async () => {
  const gov = new RecordingGov();
  const eng = new PlaybookEngine({ gov, sensor: new MockSensor(), ledgerEnabled: true });
  assert.equal((await eng.authorizeStep({ action: "isolate_host", operation: "soc.isolate_host", autoSafe: false }, INCIDENT)).status, "held");
  assert.equal((await eng.authorizeStep({ action: "collect_triage", operation: "soc.collect_triage", autoSafe: true }, INCIDENT)).status, "auto");
  gov.denyOps.add("soc.block_indicator");
  assert.equal((await eng.authorizeStep({ action: "block_indicator", operation: "soc.block_indicator", autoSafe: false }, INCIDENT)).status, "denied");
});

test("executeStep: anchors approval BEFORE the action (hard gate) + produces anchored recomputable evidence", async () => {
  const gov = new RecordingGov();
  const sensor = new MockSensor();
  const eng = new PlaybookEngine({ gov, sensor, ledgerEnabled: true });
  const step = { action: "isolate_host", title: "Isolate", operation: "soc.isolate_host", autoSafe: false };
  const out = await eng.executeStep({ step, incident: INCIDENT, decision: { allowed: true, reason: "ok", correlationId: "c1" }, execId: randomUUID(), approver: "amina" });
  assert.equal(out.status, "done");
  assert.ok(out.evidence instanceof EvidencePackage && out.evidence.verify(), "recomputable evidence");
  assert.equal(out.evidence.anchored, true);
  // order: approval anchored before the action was executed
  assert.ok(gov.events.indexOf("action_approved") < gov.events.indexOf("action_executed"), "approval sealed before execution");
  assert.deepEqual(sensor.calls, ["isolate_host:WS-1"], "the action ran once");
});

test("hard gate: if the approval cannot be anchored, the action is REFUSED (sensor never called)", async () => {
  const gov = new RecordingGov(); gov.failOn = "action_approved";
  const sensor = new MockSensor();
  const eng = new PlaybookEngine({ gov, sensor, ledgerEnabled: true });
  await assert.rejects(
    () => eng.executeStep({ step: { action: "isolate_host", title: "x", operation: "soc.isolate_host", autoSafe: false }, incident: INCIDENT, decision: { allowed: true, correlationId: "c" }, execId: randomUUID(), approver: "amina" }),
    /approval could not be sealed/);
  assert.deepEqual(sensor.calls, [], "the action did NOT run when the approval couldn't be sealed");
});

test("auto-safe step executes WITHOUT an approval anchor but is still evidenced", async () => {
  const gov = new RecordingGov();
  const eng = new PlaybookEngine({ gov, sensor: new MockSensor(), ledgerEnabled: true });
  const out = await eng.executeStep({ step: { action: "collect_triage", title: "Triage", operation: "soc.collect_triage", autoSafe: true }, incident: INCIDENT, decision: { allowed: true, correlationId: "c" }, execId: randomUUID(), approver: "auto" });
  assert.equal(out.status, "done");
  assert.ok(!gov.events.includes("action_approved"), "no human-approval anchor for an auto-safe step");
  assert.ok(out.evidence.anchored && out.evidence.verify(), "auto step is still evidenced + anchored");
});

test("catalogue exposes playbooks with step + consequential-step counts", () => {
  const cat = playbookCatalogue();
  const c2 = cat.find((p) => p.key === "c2_response");
  assert.ok(c2 && c2.steps === 4 && c2.consequentialSteps === 3, "c2_response: 4 steps, 3 consequential");
});

// ---- persistence + full governed run ----
const CONN = process.env.VERIARK_SOC_TEST_DB9 || "postgres:///veriark_soc_test9";
let db, store, eng;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); eng = new PlaybookEngine({ gov: new RecordingGov(), sensor: new MockSensor(), ledgerEnabled: true }); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, playbook_runs, playbook_steps RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const mkIncident = async (instId) => (await store.createIngested(instId, normalize("generic", { id: "p1", description: "C2 beacon", host: "WS-1", severity: "high" }), randomUUID(), "soc.contain")).row;

test("createPlaybookRun seeds the run + all steps pending; claimStep is at-most-once", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const inc = await mkIncident(inst.id);
  const run = await store.createPlaybookRun(inst.id, { incidentId: inc.id, playbook: getPlaybook("c2_response"), createdBy: "amina" });
  const steps = await store.getRunSteps(inst.id, run.id);
  assert.equal(steps.length, 4);
  assert.ok(steps.every((s) => s.status === "pending"), "all steps start pending");
  assert.deepEqual(steps.map((s) => s.seq), [1, 2, 3, 4], "ordered");
  assert.equal(steps[0].operation, "soc.isolate_host");

  // put step 1 held, then two concurrent claims → exactly one wins
  await store.updateStep(inst.id, steps[0].id, { status: "held" });
  const [a, b] = await Promise.all([store.claimStep(inst.id, steps[0].id), store.claimStep(inst.id, steps[0].id)]);
  assert.equal([a, b].filter(Boolean).length, 1, "exactly one claim wins");
});

test("skip is guarded: a skip racing an approve-claim cannot clobber an in-flight step", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const inc = await mkIncident(inst.id);
  const run = await store.createPlaybookRun(inst.id, { incidentId: inc.id, playbook: getPlaybook("c2_response"), createdBy: "amina" });
  const step = (await store.getRunSteps(inst.id, run.id))[0];
  await store.updateStep(inst.id, step.id, { status: "held" });

  // approve claims it first (held → approving); a subsequent skip must be refused (not held anymore).
  const claimed = await store.claimStep(inst.id, step.id);
  assert.ok(claimed, "approve claimed the held step");
  const skipped = await store.skipStepIfHeld(inst.id, step.id, "skipped");
  assert.equal(skipped, null, "skip refused — cannot clobber an approving step");
  assert.equal((await store.getStep(inst.id, step.id)).status, "approving", "step stays approving");

  // abortRunSteps leaves the in-flight (approving) step alone, skips the still-pending ones
  await store.abortRunSteps(inst.id, run.id);
  const after = await store.getRunSteps(inst.id, run.id);
  assert.equal(after.find((s) => s.id === step.id).status, "approving", "abort does not touch the in-flight step");
  assert.ok(after.filter((s) => s.id !== step.id).every((s) => s.status === "skipped"), "pending steps skipped by abort");
});

test("full governed run: each consequential step gated + evidenced; auto step auto-runs; run completes", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const inc = await mkIncident(inst.id);
  const incident = { id: inc.ref, summary: inc.summary, target: inc.target, severity: inc.severity, rule: inc.rule, detectedAt: new Date(inc.detected_at).toISOString(), sources: [] };
  const run = await store.createPlaybookRun(inst.id, { incidentId: inc.id, playbook: getPlaybook("c2_response"), createdBy: "amina" });

  // inline advance loop (mirrors server advanceRun): authorize → auto-exec / hold; approve held steps.
  const advance = async () => {
    for (;;) {
      const step = await store.nextPendingStep(inst.id, run.id);
      if (!step) { await store.setRunStatus(inst.id, run.id, "completed"); return; }
      const def = { action: step.action, title: step.title, operation: step.operation, autoSafe: step.auto_safe };
      const auth = await eng.authorizeStep(def, incident);
      if (auth.status === "held") { await store.updateStep(inst.id, step.id, { status: "held", execId: auth.execId, decision: auth.decision }); return; }
      await store.updateStep(inst.id, step.id, { status: "approving", execId: auth.execId, decision: auth.decision });
      const out = await eng.executeStep({ step: def, incident, decision: auth.decision, execId: auth.execId, approver: "auto" });
      await store.updateStep(inst.id, step.id, { status: out.status, approval: out.approval, action: out.action, evidence: out.evidence });
    }
  };
  const approveHeld = async () => {
    const held = (await store.getRunSteps(inst.id, run.id)).find((s) => s.status === "held");
    if (!held) return false;
    const def = { action: held.action, title: held.title, operation: held.operation, autoSafe: held.auto_safe };
    const out = await eng.executeStep({ step: def, incident, decision: held.decision, execId: held.exec_id, approver: "amina" });
    await store.updateStep(inst.id, held.id, { status: out.status, approval: out.approval, action: out.action, evidence: out.evidence });
    return true;
  };

  await advance();                         // runs until the first consequential step holds
  let guard = 0;
  while ((await store.getRun(inst.id, run.id)).status === "running" && guard++ < 10) {
    if (!(await approveHeld())) break;
    await advance();
  }

  const steps = await store.getRunSteps(inst.id, run.id);
  assert.equal((await store.getRun(inst.id, run.id)).status, "completed", "run completes");
  assert.ok(steps.every((s) => s.status === "done"), "every step done");
  const consequential = steps.filter((s) => !s.auto_safe);
  assert.ok(consequential.every((s) => s.approval && s.approval.approver === "amina"), "each consequential step has a human approval");
  assert.ok(steps.every((s) => s.evidence && s.evidence.hash), "every step carries evidence");
  assert.equal(steps.find((s) => s.auto_safe).approval.approver, "auto", "the auto-safe step ran as 'auto'");
});
