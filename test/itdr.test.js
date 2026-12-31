// E4 — ITDR (identity threat detection & response), governed-native. Proves: the identity-plane
// classification + the new identity detections (MFA push-bombing, privilege escalation) fire on the
// correlation engine; the identity lens groups incidents by subject into ranked per-identity risk; and
// the account-compromise response playbook is a governed, fully-consequential identity response.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { RULES, identityRuleKeys, rulePlane, detectionCatalogue, detectKey, getRule } from "../src/rules.js";
import { buildIdentityLens } from "../src/itdr.js";
import { getPlaybook, playbookCatalogue } from "../src/playbooks.js";

const CONN = process.env.VERIARK_SOC_TEST_DB14 || "postgres:///veriark_soc_test14";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, events RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("identity-plane classification: the identity rule set is exactly the account/credential rules", () => {
  assert.deepEqual([...identityRuleKeys()].sort(), ["brute_force_auth", "impossible_travel", "mfa_bombing", "password_spray", "privilege_escalation"].sort());
  assert.equal(rulePlane("c2_beacon"), "network");
  assert.equal(rulePlane("data_exfil_volume"), "data");
  // every rule carries plane + subjectKind + a MITRE technique (honest labelling)
  for (const r of Object.values(RULES)) { assert.ok(["identity", "network", "data"].includes(r.plane)); assert.ok(r.subjectKind); assert.match(r.mitre, /^T\d{4}/); }
  const cat = detectionCatalogue().find((c) => c.key === "mfa_bombing");
  assert.equal(cat.plane, "identity"); assert.equal(cat.mitre, "T1621");
});

// Insert N events for one actor and evaluate the rule's metric (the real detection path).
const fireActor = async (instId, { eventType, actor, n, field = null, distinct = false }) => {
  const evs = [];
  for (let i = 0; i < n; i++) evs.push({ eventType, data: { actor, ...(field ? { [field]: distinct ? `${field}-${i}` : "x" } : {}) } });
  await store.insertEvents(instId, evs);
};

test("new identity detection: MFA push-bombing fires at threshold (T1621)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const rule = getRule("mfa_bombing");
  await fireActor(inst.id, { eventType: "mfa_challenge", actor: "jdoe@a", n: rule.threshold + 1 });
  const v = await store.evaluateMetric(inst.id, { eventType: rule.eventType, windowMin: rule.windowMin, groupField: rule.groupField, groupValue: "jdoe@a", metric: rule.metric });
  assert.ok(v >= rule.threshold, `metric ${v} crosses threshold ${rule.threshold}`);
  const f = rule.finding("jdoe@a", v, rule.windowMin);
  assert.match(f.summary, /MFA push-bombing/i);
  assert.equal(f.target, "jdoe@a");
});

test("new identity detection: privilege escalation fires on distinct privileges (T1098)", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const rule = getRule("privilege_escalation");
  await fireActor(inst.id, { eventType: "privilege_grant", actor: "svc@a", n: rule.threshold + 1, field: "privilege", distinct: true });
  const v = await store.evaluateMetric(inst.id, { eventType: rule.eventType, windowMin: rule.windowMin, groupField: rule.groupField, groupValue: "svc@a", metric: rule.metric });
  assert.ok(v >= rule.threshold, `distinct privileges ${v} >= ${rule.threshold}`);
});

test("account-compromise response playbook is governed + fully consequential identity actions", () => {
  const pb = getPlaybook("account_compromise");
  assert.ok(pb, "the ITDR response playbook exists");
  const actions = pb.steps.map((s) => s.action);
  assert.deepEqual(actions, ["disable_account", "revoke_sessions", "force_password_reset", "require_step_up_mfa", "notify_user"]);
  // every destructive identity action is HELD for a human (deny-by-default); only the read-only notify auto-runs
  for (const s of pb.steps) { if (s.action === "notify_user") assert.equal(s.autoSafe, true); else assert.equal(s.autoSafe, false, `${s.action} must be gated`); }
  assert.ok(playbookCatalogue().some((p) => p.key === "account_compromise"));
});

test("store.identityIncidents returns only identity-plane detections, tenant-scoped", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  const mk = async (instId, ruleKey, entity, sev = "high") => {
    const ext = detectKey(ruleKey, entity, Date.now(), 10);
    const c = { source: "veriark-detection", externalId: ext, dedupKey: `d:${randomUUID()}`, summary: "s", target: entity, severity: sev, rule: ruleKey, sources: [], detectedAt: new Date().toISOString() };
    return (await store.createIngested(instId, c, randomUUID(), "soc.contain")).row;
  };
  await mk(a.id, "impossible_travel", "jdoe@a");
  await mk(a.id, "c2_beacon", "185.1.1.1");       // network — must be excluded
  await mk(b.id, "mfa_bombing", "kwame@b");         // other tenant

  const all = await store.identityIncidents({ ruleKeys: identityRuleKeys() });
  assert.equal(all.length, 2, "only the 2 identity-plane incidents (c2_beacon excluded)");
  const scoped = await store.identityIncidents({ scopeIds: [a.id], ruleKeys: identityRuleKeys() });
  assert.equal(scoped.length, 1, "tenant-scoped to client A");
  assert.equal(scoped[0].target, "jdoe@a");
});

test("identity lens: groups by subject, ranks by risk, carries the governed-response context", () => {
  const now = Date.now();
  const row = (ruleKey, entity, status, sev, tOffset) => ({
    id: randomUUID(), ref: `INC-${Math.floor(Math.random() * 9999)}`, external_id: detectKey(ruleKey, entity, now, 10),
    target: entity, severity: sev, status, rule: ruleKey, summary: "s", institution_id: "i", institution_name: "Acme", institution_slug: "acme",
    created_at: new Date(now - tOffset).toISOString(),
  });
  const rows = [
    row("impossible_travel", "jdoe@acme", "held", "high", 1000),   // account jdoe: 2 threats, open, high
    row("mfa_bombing", "jdoe@acme", "resolved", "high", 5000),
    row("mfa_bombing", "asmith@acme", "resolved", "medium", 2000), // account asmith: 1 threat, closed, medium
    row("brute_force_auth", "9.9.9.9", "held", "high", 500),        // source 9.9.9.9: open, high
  ];
  const lens = buildIdentityLens(rows);
  // jdoe (open+high, 2 threats) and 9.9.9.9 (open+high, 1 threat) rank above asmith (closed)
  const jdoe = lens.find((x) => x.subject === "jdoe@acme");
  assert.equal(jdoe.subjectKind, "account");
  assert.equal(jdoe.threatCount, 2);
  assert.equal(jdoe.openCount, 1);
  assert.equal(jdoe.maxSeverity, "high");
  assert.ok(jdoe.threats[0].mitre, "threats carry the MITRE technique");
  const src = lens.find((x) => x.subject === "9.9.9.9");
  assert.equal(src.subjectKind, "source");
  const asmith = lens.find((x) => x.subject === "asmith@acme");
  assert.ok(lens.indexOf(jdoe) < lens.indexOf(asmith), "open+high ranks above closed");
  assert.ok(lens.indexOf(src) < lens.indexOf(asmith), "open+high source ranks above a closed account");
});
