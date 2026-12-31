// A4 — detection / correlation. Proves: events persist; the metric evaluator (count/distinct/sum) respects
// window + grouping; the detect key dedupes per entity/window; a fired rule's finding normalizes to a
// veriark-detection incident that enters the normal pipeline and dedupes within its window. Runs against
// veriark_soc_test10.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";
import { RULES, rulesForEventType, detectKey, detectionCatalogue, getRule, parseDetectKey } from "../src/rules.js";

const CONN = process.env.VERIARK_SOC_TEST_DB10 || "postgres:///veriark_soc_test10";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, events RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("evaluateMetric windows on INGESTION time (created_at) + grouping; backdated observed_at can't evade", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const ev = (ip, when) => ({ eventType: "auth_failure", data: { source_ip: ip, actor: "u" }, observedAt: when });
  await store.insertEvents(inst.id, Array.from({ length: 12 }, () => ev("1.1.1.1")));          // 12 recent, ip A
  await store.insertEvents(inst.id, Array.from({ length: 3 }, () => ev("2.2.2.2")));           // 3 recent, ip B
  // EVASION ATTEMPT: backdate an attack event 1h into the past. It still ARRIVED now (created_at=now),
  // so it must STILL be counted — spoofing observed_at cannot dodge the window.
  await store.insertEvents(inst.id, [ev("1.1.1.1", new Date(Date.now() - 3600_000).toISOString())]);

  const r = RULES.brute_force_auth;
  const metric = { eventType: r.eventType, windowMin: r.windowMin, groupField: r.groupField, metric: r.metric };
  const a = await store.evaluateMetric(inst.id, { ...metric, groupValue: "1.1.1.1" });
  const b = await store.evaluateMetric(inst.id, { ...metric, groupValue: "2.2.2.2" });
  assert.equal(a, 13, "the backdated event is still counted (window is by ingestion time, not spoofable observed_at)");
  assert.equal(b, 3, "B counted separately");

  // A genuinely old event (by INGESTION time) ages out: force its created_at into the past.
  await store.insertEvents(inst.id, [ev("3.3.3.3")]);
  await db.query("UPDATE events SET created_at = now() - interval '2 hours' WHERE data->>'source_ip' = '3.3.3.3'");
  const c = await store.evaluateMetric(inst.id, { ...metric, groupValue: "3.3.3.3" });
  assert.equal(c, 0, "an event ingested long ago is outside the window");
});

test("evaluateMetric distinct (port scan) counts distinct field values", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const evs = Array.from({ length: 16 }, (_, k) => ({ eventType: "connection", data: { source_ip: "9.9.9.9", dest_port: 1000 + k } }));
  evs.push({ eventType: "connection", data: { source_ip: "9.9.9.9", dest_port: 1000 } }); // duplicate port
  await store.insertEvents(inst.id, evs);
  const r = RULES.port_scan;
  const v = await store.evaluateMetric(inst.id, { eventType: r.eventType, windowMin: r.windowMin, groupField: r.groupField, groupValue: "9.9.9.9", metric: r.metric });
  assert.equal(v, 16, "16 distinct ports (duplicate not double-counted)");
  assert.ok(v >= r.threshold);
});

test("evaluateMetric sum (data exfil) sums a numeric field", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  await store.insertEvents(inst.id, [
    { eventType: "egress", data: { source_host: "H1", bytes: 700_000_000 } },
    { eventType: "egress", data: { source_host: "H1", bytes: 500_000_000 } },
    { eventType: "egress", data: { source_host: "H1", bytes: "corrupt" } }, // junk → ignored, must not crash
    { eventType: "egress", data: { source_host: "H2", bytes: 100 } },
  ]);
  const r = RULES.data_exfil_volume;
  const v = await store.evaluateMetric(inst.id, { eventType: r.eventType, windowMin: r.windowMin, groupField: r.groupField, groupValue: "H1", metric: r.metric });
  assert.equal(v, 1_200_000_000, "bytes summed for H1; a non-numeric value is ignored (no crash)");
  assert.ok(v >= r.threshold, "crosses the 1GB threshold");
});

test("detectKey dedupes per entity within a window bucket, differs across buckets", () => {
  const t0 = 1_000_000_000_000;
  const k1 = detectKey("brute_force_auth", "1.1.1.1", t0, 10);
  const k2 = detectKey("brute_force_auth", "1.1.1.1", t0 + 60_000, 10);       // same 10-min bucket
  const k3 = detectKey("brute_force_auth", "1.1.1.1", t0 + 11 * 60_000, 10);  // next bucket
  const k4 = detectKey("brute_force_auth", "2.2.2.2", t0, 10);                // different entity
  assert.equal(k1, k2, "same entity + window bucket → same key (one incident)");
  assert.notEqual(k1, k3, "next window → new key");
  assert.notEqual(k1, k4, "different entity → different key");
});

test("a fired rule normalizes to a veriark-detection incident and dedupes within the window", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const r = RULES.brute_force_auth;
  const now = Date.now();
  const f = r.finding("1.1.1.1", 12, r.windowMin);
  const finding = { id: detectKey(r.key, "1.1.1.1", now, r.windowMin), summary: f.summary, target: f.target, severity: f.severity, rule: f.rule, sources: f.sources, indicators: f.indicators, detected_at: new Date(now).toISOString() };
  const canon = normalize("veriark_detection", finding);
  assert.equal(canon.source, "veriark-detection");
  assert.match(canon.dedupKey, /^veriark-detection:brute_force_auth:1\.1\.1\.1:/);
  assert.deepEqual(canon.indicators, ["1.1.1.1"], "the source IP is carried as an indicator (→ enrichment)");

  const a = await store.createIngested(inst.id, canon, randomUUID(), "soc.contain");
  assert.equal(a.created, true, "first detection creates an incident");
  assert.equal(a.row.source, "veriark-detection");
  const b = await store.createIngested(inst.id, canon, randomUUID(), "soc.contain");
  assert.equal(b.created, false, "same detect key within the window → deduped (one incident)");
});

test("searchEvents: type/field/time/free-text filters + keyset pagination + tenant scope", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  const b = await store.createInstitution({ name: "B", slug: "b" });
  await store.insertEvents(a.id, [
    { eventType: "auth_failure", data: { source_ip: "1.1.1.1", actor: "u1" } },
    { eventType: "auth_failure", data: { source_ip: "1.1.1.1", actor: "u2" } },
    { eventType: "connection", data: { source_ip: "1.1.1.1", dest_port: 443 } },
  ]);
  await store.insertEvents(b.id, [{ eventType: "auth_failure", data: { source_ip: "9.9.9.9" } }]);

  assert.equal((await store.searchEvents({ institutionId: a.id })).events.length, 3, "A sees only its events");
  assert.equal((await store.searchEvents({})).events.length, 4, "operator (no institution) sees all tenants");
  assert.equal((await store.searchEvents({ institutionId: a.id, eventType: "auth_failure" })).events.length, 2, "type filter");
  assert.equal((await store.searchEvents({ eventType: "connection", field: "dest_port", value: "443" })).events.length, 1, "field=value filter");
  assert.equal((await store.searchEvents({ q: "9.9.9.9" })).events.length, 1, "free-text filter");
  assert.ok((await store.searchEvents({})).events[0].institution_name, "rows carry the client name (join)");

  const page1 = await store.searchEvents({ institutionId: a.id, limit: 2 });
  assert.equal(page1.events.length, 2); assert.ok(page1.nextCursor, "cursor when more");
  const page2 = await store.searchEvents({ institutionId: a.id, limit: 2, beforeId: page1.nextCursor });
  assert.equal(page2.events.length, 1); assert.equal(page2.nextCursor, null, "no more");
  const ids1 = page1.events.map((e) => e.id), ids2 = page2.events.map((e) => e.id);
  assert.ok(!ids1.some((id) => ids2.includes(id)), "pages don't overlap");
});

test("parseDetectKey + getRule reconstruct the detection→events pivot", () => {
  const key = detectKey("brute_force_auth", "1.2.3.4", 1_700_000_000_000, 10);
  const parsed = parseDetectKey(key);
  assert.equal(parsed.ruleKey, "brute_force_auth");
  assert.equal(parsed.entity, "1.2.3.4");
  const rule = getRule(parsed.ruleKey);
  assert.equal(rule.eventType, "auth_failure");
  assert.equal(rule.groupField, "source_ip");
  assert.equal(parseDetectKey("garbage"), null, "non-key → null");
  assert.equal(parseDetectKey("nosuchrule:x:1"), null, "unknown rule → null");
});

test("catalogue + rulesForEventType wiring", () => {
  assert.ok(detectionCatalogue().length >= 5, "rules catalogue populated");
  assert.ok(rulesForEventType("auth_failure").some((r) => r.key === "brute_force_auth"));
  assert.ok(rulesForEventType("connection").some((r) => r.key === "port_scan"));
  assert.equal(rulesForEventType("nonsense").length, 0);
});
