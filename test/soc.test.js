import { test } from "node:test";
import assert from "node:assert/strict";
import { SOCEngine, Status } from "../src/soc.js";
import { MockSensor } from "../src/sensor.js";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

// StubGov stands in for Raptor. It mirrors the real contracts: ingestEvents REQUIRES a UUID
// execution id and a non-empty idempotency key per event (so the client is proven against them).
class StubGov {
  constructor({ allow = true, ingestFails = false } = {}) {
    this.allow = allow;
    this.ingestFails = ingestFails;
    this.ingested = [];
  }
  async authorize(operation, attrs) {
    const allowed = this.allow && attrs.severity !== "blocked";
    return { operation, allowed, reason: allowed ? "policy_allows" : "policy_rule_denied", correlationId: "corr-1", recourse: [] };
  }
  async ingestEvents(_product, execId, events) {
    if (!UUID.test(execId)) throw new Error(`execution_id must be a UUID, got ${execId}`);
    for (const e of events) if (!e.idempotency_key) throw new Error("idempotency_key required");
    if (this.ingestFails) throw new Error("ledger unavailable");
    this.ingested.push(...events);
  }
}

const incident = () => ({
  id: "INC-2026-0042", summary: "C2 beacon from finance workstation", target: "WS-FIN-07",
  severity: "critical", rule: "C2 beacon to known-bad", detectedAt: "2026-12-29T00:00:00Z",
});

test("governed flow: held → approve → resolved → anchored evidence that verifies", async () => {
  const sensor = new MockSensor();
  const eng = new SOCEngine({ gov: new StubGov(), sensor });

  const st = await eng.handle(incident());
  assert.equal(st.status, Status.HELD, "consequential action must be held for a human");
  assert.match(st.execId, UUID, "execution id must be a UUID (Raptor ledger contract)");
  assert.equal(sensor.calls.length, 0, "sensor must not fire before approval");

  await assert.rejects(() => eng.approve(st, ""), /approver required/);

  await eng.approve(st, "analyst@veriark");
  assert.equal(st.status, Status.RESOLVED);
  assert.deepEqual(sensor.calls, ["contain:WS-FIN-07"]);
  assert.ok(st.evidence.verify(), "evidence integrity must verify");
  assert.ok(st.evidence.anchored, "evidence must be anchored to the ledger");
  assert.equal(st.evidence.content.approval.approver, "analyst@veriark");
  assert.equal(st.evidence.content.decision.correlationId, "corr-1");

  // Tamper detection: mutate governance content → digest no longer verifies.
  st.evidence.content.approval.approver = "attacker";
  assert.equal(st.evidence.verify(), false, "tampered evidence must not verify");

  // Double-approve blocked.
  await assert.rejects(() => eng.approve(st, "again"), /not held/);
});

test("concurrent double-approve: exactly one containment fires (TOCTOU closed)", async () => {
  const sensor = new MockSensor();
  const eng = new SOCEngine({ gov: new StubGov(), sensor });
  const st = await eng.handle(incident());
  assert.equal(st.status, Status.HELD);

  // Two approvals fired without awaiting the first — the window a naive guard would miss.
  const results = await Promise.allSettled([eng.approve(st, "alice"), eng.approve(st, "bob")]);
  const fulfilled = results.filter((r) => r.status === "fulfilled").length;
  const rejected = results.filter((r) => r.status === "rejected").length;

  assert.equal(fulfilled, 1, "exactly one approve may succeed");
  assert.equal(rejected, 1, "the concurrent second approve must be rejected");
  assert.equal(sensor.calls.length, 1, "exactly ONE containment may fire for one held incident");
  assert.equal(st.status, Status.RESOLVED);
});

test("deny blocks: the sensor is never reached", async () => {
  const sensor = new MockSensor();
  const eng = new SOCEngine({ gov: new StubGov({ allow: false }), sensor });
  const inc = incident(); inc.severity = "blocked";
  const st = await eng.handle(inc);
  assert.equal(st.status, Status.DENIED);
  assert.equal(sensor.calls.length, 0, "a denied action must never reach the sensor");
});

test("hard gate: if approval cannot be anchored, the action is refused", async () => {
  const sensor = new MockSensor();
  const eng = new SOCEngine({ gov: new StubGov({ ingestFails: true }), sensor });
  const st = await eng.handle(incident());
  assert.equal(st.status, Status.HELD);
  await assert.rejects(() => eng.approve(st, "analyst"), /could not be anchored/);
  assert.equal(sensor.calls.length, 0, "no containment when the approval cannot be recorded");
  assert.equal(st.status, Status.HELD, "incident stays held on anchor failure");
});

test("fail closed: a governance error yields no action", async () => {
  const sensor = new MockSensor();
  const badGov = { authorize: async () => { throw new Error("raptor down"); }, ingestEvents: async () => {} };
  const eng = new SOCEngine({ gov: badGov, sensor });
  await assert.rejects(() => eng.handle(incident()), /no action taken/);
  assert.equal(sensor.calls.length, 0);
});
