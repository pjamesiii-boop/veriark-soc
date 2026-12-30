// RaptorClient — the HTTP boundary to the governed-AI platform. These lock the DURABILITY guard:
// `anchored` must never be set on anything but an explicit Raptor persistence ack. (Independent
// adversarial review, 2026-12-29: a 2xx alone was trusted as proof of a ledger write.)

import { test } from "node:test";
import assert from "node:assert/strict";
import { RaptorClient, RaptorError } from "../src/raptor.js";

const UUID = "11111111-1111-1111-1111-111111111111";
const fakeFetch = (status, bodyObj) => async () => ({
  ok: status >= 200 && status < 300,
  status,
  text: async () => JSON.stringify(bodyObj),
});

test("ingestEvents resolves ONLY on an explicit persistence ack (201 ok:true)", async () => {
  const c = new RaptorClient({ baseUrl: "https://x", apiKey: "rpt_test", fetchImpl: fakeFetch(201, { ok: true, count: 2 }) });
  const r = await c.ingestEvents("veriark-soc", UUID, [{}, {}]);
  assert.equal(r.ok, true);
});

test("ingestEvents REFUSES a soft-failure 2xx (ok:false) — so `anchored` can never be a false positive", async () => {
  const c = new RaptorClient({ baseUrl: "https://x", apiKey: "rpt_test", fetchImpl: fakeFetch(200, { ok: false }) });
  await assert.rejects(() => c.ingestEvents("veriark-soc", UUID, [{}]), RaptorError);
});

test("ingestEvents throws on a non-2xx error from Raptor (error surfaced, not swallowed)", async () => {
  const c = new RaptorClient({ baseUrl: "https://x", apiKey: "rpt_test", fetchImpl: fakeFetch(500, { ok: false, error: "internal_error" }) });
  await assert.rejects(() => c.ingestEvents("veriark-soc", UUID, [{}]), /Raptor returned 500/);
});

test("authorize maps the verdict fields faithfully", async () => {
  const c = new RaptorClient({ baseUrl: "https://x", apiKey: "rpt_test", fetchImpl: fakeFetch(200, { allowed: true, reason: "policy_rule_matched", correlation_id: "abc", operation: "process_stop" }) });
  const v = await c.authorize("process_stop", {});
  assert.equal(v.allowed, true);
  assert.equal(v.reason, "policy_rule_matched");
  assert.equal(v.correlationId, "abc");
});
