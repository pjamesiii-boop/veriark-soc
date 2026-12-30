// A5 — threat-intel enrichment. Proves: IOC extraction is accurate + conservative; the (simulated)
// provider resolves known-bad → malicious deterministically and labels itself simulated; the rollup is
// correct; the real-connector seam is inert; enrichment persists on the incident at ingest. Pure tests
// need no DB; the persistence test runs against veriark_soc_test8.

import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { extractIocs, classifyIoc } from "../src/ioc.js";
import { MockIntelProvider, ProcuredIntelProvider, enrichIndicators } from "../src/intel.js";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { normalize } from "../src/normalize.js";

test("extractIocs: finds IPs, domains, and hashes; skips redacted, filenames, and dedupes; flags private IPs", () => {
  const iocs = extractIocs({
    texts: [
      "C2 beacon to 185.220.101.5 and 185.220.101.5 again", // duplicate → one entry
      "DNS lookup: evil-c2.example dropped payload.exe",     // domain yes, payload.exe no
      "internal host 10.0.0.5 scanned",                      // private IP → flagged
      "redacted 185.220.x.x not an IP",                      // not a valid IP or domain
      "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ],
  });
  const vals = iocs.map((i) => i.value);
  assert.ok(vals.includes("185.220.101.5"), "IP extracted");
  assert.equal(vals.filter((v) => v === "185.220.101.5").length, 1, "deduped");
  assert.ok(vals.includes("evil-c2.example"), "domain extracted");
  assert.ok(!vals.includes("payload.exe"), "a filename is NOT a domain");
  assert.ok(!vals.some((v) => v.includes("x.x")), "redacted token is not an IOC");
  assert.ok(vals.includes("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"), "sha256 extracted");
  const priv = iocs.find((i) => i.value === "10.0.0.5");
  assert.ok(priv && priv.private === true, "private IP flagged, not dropped");
});

test("extractIocs: version strings + netmasks are NOT mistaken for IP IOCs (E2 guard)", () => {
  const iocs = extractIocs({ texts: [
    "nginx version 1.2.3.4 running",     // version-adjacent → skip
    "upgraded to v9.8.7.6 last night",   // v-prefixed → skip
    "subnet mask 255.255.255.0",         // netmask → skip
    "default route 0.0.0.0",             // reserved → skip
    "beacon to 8.8.4.4",                 // a real routable quad → kept
  ] });
  const vals = iocs.map((i) => i.value);
  assert.deepEqual(vals, ["8.8.4.4"], "only the genuine routable IP is extracted as an IOC");
});

test("classifyIoc + explicit indicators (strings and {type,value})", () => {
  assert.equal(classifyIoc("8.8.8.8"), "ipv4");
  assert.equal(classifyIoc("evil.example"), "domain");
  assert.equal(classifyIoc("d41d8cd98f00b204e9800998ecf8427e"), "md5");
  assert.equal(classifyIoc("not an ioc"), null);
  assert.equal(classifyIoc("report.pdf"), null, "a filename is not an IOC");
  const iocs = extractIocs({ texts: [], explicit: ["45.137.21.9", { type: "domain", value: "bad.example" }, "garbage"] });
  assert.deepEqual(iocs.map((i) => i.value).sort(), ["45.137.21.9", "bad.example"]);
});

test("MockIntelProvider: known-bad → malicious, deterministic, and labeled simulated", async () => {
  const p = new MockIntelProvider();
  assert.equal(p.simulated, true);
  const bad = await p.lookup({ type: "ipv4", value: "185.220.101.5" });
  assert.equal(bad.verdict, "malicious");
  assert.equal(bad.source, "simulated");
  const a = await p.lookup({ type: "domain", value: "random-unseen.example" });
  const b = await p.lookup({ type: "domain", value: "random-unseen.example" });
  assert.equal(a.verdict, b.verdict, "same indicator → same verdict (deterministic)");
  const priv = await p.lookup({ type: "ipv4", value: "10.0.0.5", private: true });
  assert.equal(priv.verdict, "clean", "internal address → clean");
});

test("enrichIndicators: rolls up worst verdict + counts + honest summary; carries the simulated flag", async () => {
  const p = new MockIntelProvider();
  const enr = await enrichIndicators(p, [
    { type: "ipv4", value: "185.220.101.5" },     // malicious (known-bad)
    { type: "domain", value: "evil-c2.example" }, // malicious (known-bad)
    { type: "ipv4", value: "10.0.0.5", private: true }, // clean
  ], { at: "2026-12-30T00:00:00.000Z" });
  assert.equal(enr.worst, "malicious");
  assert.equal(enr.maliciousCount, 2);
  assert.equal(enr.simulated, true);
  assert.match(enr.summary, /2 of 3 indicators known-malicious/);
  assert.equal(enr.indicators.length, 3);
  assert.ok(enr.indicators[0].typeLabel, "indicators carry a human type label");
});

test("ProcuredIntelProvider is inert until a real feed is wired", async () => {
  const p = new ProcuredIntelProvider();
  assert.equal(p.simulated, false);
  await assert.rejects(() => p.lookup({ type: "ipv4", value: "1.2.3.4" }), /not configured/);
});

// ---- persistence ----
const CONN = process.env.VERIARK_SOC_TEST_DB8 || "postgres:///veriark_soc_test8";
let db, store;
before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE incidents, institutions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close(); });

test("createIngested persists the enrichment record on the incident", async () => {
  const a = await store.createInstitution({ name: "Acme", slug: "acme" });
  const canon = normalize("generic", { id: "e1", description: "C2 beacon", host: "WS-1", severity: "critical" });
  const enr = await enrichIndicators(new MockIntelProvider(), [{ type: "ipv4", value: "185.220.101.5" }]);
  const { row } = await store.createIngested(a.id, canon, randomUUID(), "soc.contain", enr);
  assert.ok(row.enrichment, "enrichment stored");
  assert.equal(row.enrichment.worst, "malicious");
  assert.equal(row.enrichment.maliciousCount, 1);
  assert.equal(row.enrichment.simulated, true);
  // and it survives a re-read
  const back = await store.get(a.id, row.id);
  assert.equal(back.enrichment.indicators[0].value, "185.220.101.5");
});
