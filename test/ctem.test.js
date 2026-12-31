// E5 — CTEM / ASM. Proves: transparent exploitability scoring (KEV > EPSS > CVSS), risk = exploitability ×
// criticality + active-threat boost, defensible ranking (the differentiator — an exposure on an asset under
// LIVE attack is prioritized, but a critical KEV crown-jewel still outranks a medium-under-attack), the
// continuous posture rollup, idempotent vendor-neutral ingest (status preserved on re-scan), tenant scoping,
// the active-threat correlation (openIncidentTargets), and the governed remediation playbook.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { exploitability, scoreExposure, prioritize, exposurePosture, EXPOSURE_STATUSES } from "../src/ctem.js";
import { getPlaybook } from "../src/playbooks.js";

const CONN = process.env.VERIARK_SOC_TEST_DB15 || "postgres:///veriark_soc_test15";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, exposures RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("exploitability uses the strongest available signal: KEV > EPSS > CVSS, with the basis recorded", () => {
  assert.equal(exploitability({ kev: true, cvss: 1 }).value, 100);
  assert.match(exploitability({ kev: true }).basis, /KEV/);
  assert.equal(exploitability({ epss: 0.5 }).value, 50);
  assert.equal(exploitability({ cvss: 7.5 }).value, 75);
  assert.equal(exploitability({ severity: "critical" }).value, 95); // fallback to severity when no CVSS/EPSS
});

test("risk = exploitability × criticality + active-threat boost; band + why are transparent", () => {
  const base = scoreExposure({ cvss: 5, criticality: "normal", severity: "medium" }, null);
  assert.equal(base.risk, 50); // 50 × 1.0
  const crown = scoreExposure({ cvss: 5, criticality: "crown_jewel", severity: "medium" }, null);
  assert.equal(crown.risk, 75); // 50 × 1.5
  const active = scoreExposure({ cvss: 5, criticality: "normal", severity: "medium" }, { ref: "INC-9" });
  assert.equal(active.risk, 110); // 50 + 60 boost
  assert.equal(active.activeThreat, true);
  assert.ok(active.why.some((w) => /ACTIVE ATTACK/.test(w) && /INC-9/.test(w)));
});

test("ranking is defensible: a critical KEV crown-jewel outranks a medium exposure under active attack", () => {
  const kevCrown = { asset: "db-01", cvss: 9.8, kev: true, criticality: "crown_jewel", severity: "critical", status: "open" };     // 100×1.5 = 150
  const medActive = { asset: "ws-02", cvss: 5, criticality: "normal", severity: "medium", status: "open" };                         // 50 + 60 = 110
  const ranked = prioritize([medActive, kevCrown], new Map([["ws-02", { ref: "INC-1" }]]));
  assert.equal(ranked[0].asset, "db-01", "KEV crown-jewel (150) ranks above medium-under-attack (110) — active boost is folded into risk, not double-counted");
  assert.equal(ranked[1].activeThreat, true);
  // and the GASP: a KEV crown-jewel that is ALSO under active attack tops everything (capped at 200)
  const topped = prioritize([kevCrown, medActive], new Map([["db-01", { ref: "INC-7" }], ["ws-02", { ref: "INC-1" }]]));
  assert.equal(topped[0].asset, "db-01");
  assert.equal(topped[0].risk, 200); // 150 + 60, capped
  assert.equal(topped[0].activeThreat, true);
});

test("exposurePosture rolls up open/KEV/under-attack/by-severity", () => {
  const exps = [
    { asset: "a", severity: "critical", kev: true, status: "open" },
    { asset: "b", severity: "high", status: "remediating" },
    { asset: "c", severity: "medium", status: "remediated" },
    { asset: "d", severity: "low", status: "accepted" },
  ];
  const po = exposurePosture(exps, new Map([["a", { ref: "INC-1" }]]));
  assert.equal(po.open, 2); // open + remediating
  assert.equal(po.kev, 1);
  assert.equal(po.underActiveAttack, 1);
  assert.equal(po.remediated, 1);
  assert.equal(po.accepted, 1);
  assert.equal(po.bySeverity.critical, 1);
});

test("ingest is idempotent (vendor-neutral re-scan) and preserves operator status", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const e = { asset: "web-01", title: "RDP exposed", severity: "high", cve: "CVE-2026-1", cvss: 7.5, source: "scanner-x" };
  const first = await store.upsertExposure(inst.id, e);
  await store.setExposureStatus(inst.id, first.id, "remediating"); // operator moves it
  const second = await store.upsertExposure(inst.id, { ...e, cvss: 8.1, kev: true }); // re-scan, data changes
  assert.equal(second.id, first.id, "same (asset,cve) upserts the same row");
  assert.equal(String(second.cvss), "8.1", "data fields refresh on re-scan");
  assert.equal(second.kev, true);
  assert.equal(second.status, "remediating", "operator-owned status is NOT clobbered by a re-scan");
  const list = await store.listExposures({ institutionId: inst.id });
  assert.equal(list.length, 1, "no duplicate row");
});

test("tenant scoping: listExposures only returns assigned clients; openIncidentTargets maps live assets", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  await store.upsertExposure(a.id, { asset: "ws-a", title: "x", severity: "high" });
  await store.upsertExposure(b.id, { asset: "ws-b", title: "y", severity: "high" });
  assert.equal((await store.listExposures({ scopeIds: [a.id] })).length, 1, "scoped to A");
  assert.equal((await store.listExposures({})).length, 2, "unscoped operator sees all");

  // an OPEN incident on ws-a makes it an active-threat asset
  const c = { source: "generic", externalId: randomUUID(), dedupKey: `d:${randomUUID()}`, summary: "s", target: "ws-a", severity: "high", rule: "r", sources: [], detectedAt: new Date().toISOString() };
  const { row } = await store.createIngested(a.id, c, randomUUID(), "soc.contain");
  await store.applyDecision(a.id, row.id, { status: "held", operation: "soc.contain", decision: { allowed: true } });
  const active = await store.openIncidentTargets([a.id]);
  assert.ok(active.has("ws-a"), "the asset under an open incident is flagged active");
  assert.equal(active.get("ws-a").ref, row.ref);
});

test("governed remediation playbook (CTEM mobilization) exists + every asset-touching step is gated", () => {
  const pb = getPlaybook("exposure_remediation");
  assert.ok(pb);
  for (const s of pb.steps) {
    if (s.action === "verify_remediation") assert.equal(s.autoSafe, true, "read-only verify auto-runs");
    else assert.equal(s.autoSafe, false, `${s.action} must be human-gated`);
  }
  assert.deepEqual(EXPOSURE_STATUSES, ["open", "remediating", "remediated", "accepted"]);
});
