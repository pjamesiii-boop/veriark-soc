// Watch one governed incident become an evidence-grade work product.
//
//   node bin/demo.js                      # STUB governor (zero config, clearly labeled)
//   RAPTOR_API_KEY=rpt_… node bin/demo.js # govern LIVE against real Raptor
//   RAPTOR_BASE_URL=https://raptor.harpyits.com (default)

import { SOCEngine, Status } from "../src/soc.js";
import { MockSensor } from "../src/sensor.js";
import { RaptorClient } from "../src/raptor.js";

// A clearly-labeled local stand-in used only when no RAPTOR_API_KEY is set. NOT real governance.
class StubGov {
  async authorize(operation, attrs) {
    return { operation, allowed: true, reason: "[STUB] policy allows (demo)", correlationId: `stub-${attrs.target}`, recourse: [] };
  }
  async ingestEvents() { /* no ledger in stub mode */ }
}

const baseUrl = process.env.RAPTOR_BASE_URL || "https://raptor.harpyits.com";
const apiKey = process.env.RAPTOR_API_KEY || "";

let gov, ledgerEnabled, mode;
if (apiKey) {
  gov = new RaptorClient({ baseUrl, apiKey });
  ledgerEnabled = true;
  mode = `LIVE — governing via real Raptor at ${baseUrl}`;
} else {
  gov = new StubGov();
  ledgerEnabled = false;
  mode = "STUB — no RAPTOR_API_KEY; local stub governor (NOT real governance). Set RAPTOR_API_KEY=rpt_… to govern live.";
}

const eng = new SOCEngine({ gov, sensor: new MockSensor(), ledgerEnabled, operation: process.env.SOC_OPERATION || undefined });

const incident = {
  id: "INC-2026-0042",
  summary: "C2 beacon from a finance workstation to a known-bad host",
  target: "WS-FIN-07",
  severity: "critical",
  rule: "C2 beacon to known-bad 185.220.x.x",
  detectedAt: new Date().toISOString(),
  sources: ["EDR detection event #4471", "threat-intel match: 185.220.x.x (C2)"],
};

const step = (n, label, detail) => console.log(`  [${n}] ${label.padEnd(10)} ${detail}`);

console.log(`\n⟦ Veriark SOC ⟧ ${mode}\n`);
step("1", "INCIDENT", `${incident.summary} — ${incident.target} (${incident.severity})`);

const st = await eng.handle(incident);
step("2", "GOVERNED", `Raptor: allowed=${st.decision.allowed} — "${st.decision.reason}" (corr ${st.decision.correlationId})`);

if (st.status === Status.DENIED) {
  step("3", "BLOCKED", "Raptor denied containment — the asset was NOT touched. Incident recorded.");
  process.exit(0);
}
step("3", "HELD", "containment is consequential → paused for human approval. Nothing has run.");

step("4", "APPROVAL", "SOC analyst analyst@veriark reviews and approves…");
try {
  await eng.approve(st, "analyst@veriark");
} catch (e) {
  step("5", "REFUSED", e.message);
  console.log("\n" + "─".repeat(60));
  console.log("The safety gate fired: a consequential action was NOT performed because");
  console.log("its approval could not be RECORDED in Raptor. No provable action = no action.");
  console.log("(This run's key lacks the events:ingest capability — grant it, or use a key");
  console.log(" that has it, and this same run produces an anchored evidence package.)");
  process.exit(0);
}
step("5", "CONTAINED", `${st.action.vendor} → ${st.action.action} on ${st.action.target} (ref ${st.action.vendorRef})`);

console.log("\n" + st.evidence.renderReport());

console.log("\n" + "─".repeat(60));
console.log("The deliverable is the evidence package — reproducible, governed,");
console.log("and (in live mode) chained into Raptor's append-only ledger. That");
console.log("is the thing a board, an auditor, or a regulator will accept — and");
console.log("the thing a generic SOC cannot produce.");
