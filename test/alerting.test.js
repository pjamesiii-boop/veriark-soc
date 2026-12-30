// C5 — incident & SLA-breach alerting. Proves: the Notifier delivers / retries / gives up honestly;
// the alerts ledger dedups per (incident, trigger, channel) and CORRECTS a prior failure on retry;
// firedAlertKeys retries failures but not successes; the sweep working-set carries the client webhook;
// setEngagement sets/clears the client webhook. Runs against veriark_soc_test6.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";
import { Notifier, alertPayload, webhookBlockedReason } from "../src/notify.js";

const CONN = process.env.VERIARK_SOC_TEST_DB6 || "postgres:///veriark_soc_test6";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions, analysts, analyst_sessions, client_users, client_sessions, access_log, alerts RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

const canon = (id, sev = "high") => normalize("generic", { id, description: "incident " + id, host: "H", severity: sev });

test("Notifier: 2xx delivers (no retry); 4xx fails without retry; 5xx and network errors retry once then give up", async () => {
  process.env.SOC_ALLOW_PRIVATE_WEBHOOKS = "1"; // these use stub hosts — skip the SSRF resolver
  try {
  const calls = { ok: 0, four: 0, five: 0, net: 0 };
  const okN = new Notifier({ fetchImpl: async () => { calls.ok++; return { ok: true, status: 202 }; } });
  assert.deepEqual(await okN.post("http://x", {}), { ok: true, status: 202, detail: "delivered (HTTP 202)" });
  assert.equal(calls.ok, 1, "2xx = single call");

  const fourN = new Notifier({ fetchImpl: async () => { calls.four++; return { ok: false, status: 400 }; } });
  const r4 = await fourN.post("http://x", {});
  assert.equal(r4.ok, false); assert.equal(r4.status, 400);
  assert.equal(calls.four, 1, "4xx is NOT retried");

  const fiveN = new Notifier({ fetchImpl: async () => { calls.five++; return { ok: false, status: 503 }; } });
  const r5 = await fiveN.post("http://x", {});
  assert.equal(r5.ok, false); assert.equal(r5.status, 503);
  assert.equal(calls.five, 2, "5xx is retried once (2 attempts total)");

  const netN = new Notifier({ fetchImpl: async () => { calls.net++; throw new Error("ECONNREFUSED"); } });
  const rn = await netN.post("http://x", {});
  assert.equal(rn.ok, false); assert.equal(calls.net, 2, "network error retried once");
  assert.match(rn.detail, /ECONNREFUSED/);
  } finally { delete process.env.SOC_ALLOW_PRIVATE_WEBHOOKS; }
});

test("SSRF guard: refuses private/loopback/link-local/metadata + unresolvable; allows public; honors override", async () => {
  delete process.env.SOC_ALLOW_PRIVATE_WEBHOOKS;
  for (const u of ["http://127.0.0.1/x", "http://localhost:9000/x", "http://169.254.169.254/latest/meta-data",
                   "http://10.0.0.5/h", "http://192.168.1.10/h", "http://[::1]/h"]) {
    assert.ok(await webhookBlockedReason(u), `must block ${u}`);
  }
  assert.ok(await webhookBlockedReason("http://no-such-host.invalid/x"), "fail-closed on unresolvable host");
  assert.equal(await webhookBlockedReason("https://8.8.8.8/hook"), null, "allows a public IP");
  assert.equal(await webhookBlockedReason("https://ntfy.sh/veriark"), null, "allows a public host");
  // Override lets an on-prem client use a private self-hosted receiver.
  process.env.SOC_ALLOW_PRIVATE_WEBHOOKS = "1";
  try { assert.equal(await webhookBlockedReason("http://127.0.0.1/x"), null, "override allows private"); }
  finally { delete process.env.SOC_ALLOW_PRIVATE_WEBHOOKS; }
});

test("withAdvisoryLock: a second caller is refused while the first holds; lock frees after it completes", async () => {
  let release;
  const held = new Promise((r) => { release = r; });
  const first = db.withAdvisoryLock("test:sweep", async () => { await held; return "a"; });
  await new Promise((r) => setTimeout(r, 60)); // let the first acquire
  const second = await db.withAdvisoryLock("test:sweep", async () => "b");
  assert.equal(second.ran, false, "second refused while first holds the lock");
  release();
  const r1 = await first;
  assert.equal(r1.ran, true); assert.equal(r1.result, "a");
  const third = await db.withAdvisoryLock("test:sweep", async () => "c");
  assert.equal(third.ran, true, "lock released on a different pooled connection after first completed");
});

test("alertPayload is small + actionable: ref/severity/what/where/link, no evidence package", () => {
  const row = { ref: "INC-2026-0007", severity: "critical", summary: "C2 beacon", target: "WS-7", status: "held", sla_due_at: "2026-12-30T00:00:00Z" };
  const p = alertPayload({ trigger: "new_incident", channel: "operator", row, institutionName: "Acme", link: "https://soc/" });
  assert.match(p.title, /INC-2026-0007/);
  assert.equal(p.incident.ref, "INC-2026-0007");
  assert.equal(p.incident.institution, "Acme");
  assert.equal(p.priority, 5, "critical → highest priority");
  assert.equal(p.link, "https://soc/");
  assert.ok(!("evidence" in p) && !("content" in p.incident), "no evidence/content leaks into an alert");
});

test("alerts ledger dedups per (incident,trigger,channel); a prior FAILED is corrected to sent on retry; sent/skipped are final", async () => {
  const inst = await store.createInstitution({ name: "A", slug: "a" });
  const inc = (await store.createIngested(inst.id, canon("c1"), randomUUID(), "soc.contain")).row;

  const first = await store.recordAlert({ institutionId: inst.id, incidentId: inc.id, trigger: "new_incident", channel: "operator", status: "failed", detail: "timeout" });
  assert.ok(first, "first record inserts");
  assert.equal(first.status, "failed");

  // firedAlertKeys must EXCLUDE the failed one so the sweep retries it.
  let keys = await store.firedAlertKeys(inc.id);
  assert.ok(!keys.has("new_incident:operator"), "failed alert is retryable (not in fired set)");

  const retry = await store.recordAlert({ institutionId: inst.id, incidentId: inc.id, trigger: "new_incident", channel: "operator", status: "sent", detail: "delivered (HTTP 200)" });
  assert.ok(retry, "retry updates the failed row");
  assert.equal(retry.status, "sent", "ledger corrected failed → sent");

  keys = await store.firedAlertKeys(inc.id);
  assert.ok(keys.has("new_incident:operator"), "sent alert is now final (in fired set)");

  const again = await store.recordAlert({ institutionId: inst.id, incidentId: inc.id, trigger: "new_incident", channel: "operator", status: "sent", detail: "x" });
  assert.equal(again, null, "a sent alert is final — re-record is a no-op (returns null)");

  const all = await store.alertsForIncident(inst.id, inc.id);
  assert.equal(all.length, 1, "exactly one row for that (incident,trigger,channel) — dedup held");
});

test("openIncidentsForSweep returns only open incidents with an SLA deadline, carrying the client webhook", async () => {
  const a = await store.createInstitution({ name: "A", slug: "a" });
  await store.setEngagement("a", { alertWebhookUrl: "https://hooks.example/a" });
  const open = (await store.createIngested(a.id, canon("o1"), randomUUID(), "soc.contain")).row;
  await store.setStatus(a.id, open.id, "held");
  const done = (await store.createIngested(a.id, canon("o2"), randomUUID(), "soc.contain")).row;
  await store.setStatus(a.id, done.id, "resolved");

  const rows = await store.openIncidentsForSweep();
  const mine = rows.filter((r) => [open.id, done.id].includes(r.id));
  assert.equal(mine.length, 1, "only the open incident is in the sweep set");
  assert.equal(mine[0].id, open.id);
  assert.equal(mine[0].alert_webhook_url, "https://hooks.example/a", "carries the client webhook for the sweep");
  assert.ok(mine[0].institution_name === "A" && mine[0].sla_due_at, "carries name + deadline");
});

test("setEngagement sets, preserves, and clears the client alert webhook (flag semantics, not COALESCE)", async () => {
  await store.createInstitution({ name: "A", slug: "a" });
  let e = await store.setEngagement("a", { alertWebhookUrl: "https://hooks.example/a" });
  assert.equal(e.alert_webhook_url, "https://hooks.example/a", "set");
  e = await store.setEngagement("a", { dpaVersion: "2026.1" }); // omit webhook
  assert.equal(e.alert_webhook_url, "https://hooks.example/a", "omitting webhook preserves it");
  e = await store.setEngagement("a", { alertWebhookUrl: null }); // explicit clear
  assert.equal(e.alert_webhook_url, null, "null clears to operator-only");
});
