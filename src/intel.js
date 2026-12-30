// Threat-intel enrichment. Vendor-neutral: a provider takes indicators and returns a reputation verdict
// per indicator. We never bet on a specific feed — the provider is swappable (MockIntelProvider for
// demo/tests; ProcuredIntelProvider is the real-connector seam, inert until a client's feed is wired).
// HONESTY (non-negotiable for a security product): the Mock provider is SIMULATED and says so — invented
// reputation must never be presented as real threat intelligence.

import { createHash } from "node:crypto";
import { IOC_TYPE_LABEL } from "./ioc.js";

export const VERDICTS = ["malicious", "suspicious", "clean", "unknown"];
const RANK = { malicious: 3, suspicious: 2, clean: 1, unknown: 0 };
export const worstRank = (v) => RANK[v] ?? 0;

// A small curated known-bad set for the demo — recognizable + deterministic. NOT a real feed.
const KNOWN_BAD = new Map([
  ["185.220.101.5", "Tor exit relay / known C2 infrastructure"],
  ["45.137.21.9", "Cobalt Strike C2 beacon host"],
  ["193.142.146.35", "High-volume credential-stuffing source"],
  ["evil-c2.example", "Known command-and-control domain"],
  ["malware-drop.example", "Malware distribution host"],
]);

export class MockIntelProvider {
  get simulated() { return true; }
  get name() { return "simulated"; }
  async lookup(indicator) {
    const v = indicator.value;
    if (KNOWN_BAD.has(v)) return { verdict: "malicious", detail: `${KNOWN_BAD.get(v)} (simulated feed)`, source: "simulated" };
    if (indicator.private) return { verdict: "clean", detail: "internal/private address", source: "simulated" };
    // Deterministic pseudo-reputation: the same indicator always resolves the same way (demo variety,
    // honestly simulated). Mostly clean/unknown; a deterministic slice reads as suspicious.
    const n = parseInt(createHash("sha256").update(v).digest("hex").slice(0, 8), 16) % 100;
    if (n < 8) return { verdict: "suspicious", detail: "elevated reports in the last 90 days (simulated feed)", source: "simulated" };
    if (n < 55) return { verdict: "clean", detail: "no adverse reports (simulated feed)", source: "simulated" };
    return { verdict: "unknown", detail: "no data (simulated feed)", source: "simulated" };
  }
}

// Real-connector seam — vendor-neutral. Inert until a client's actual intel feed + credentials are wired
// (mirrors ProcuredSensor). Keeping it a seam avoids betting the product on any one vendor.
export class ProcuredIntelProvider {
  get simulated() { return false; }
  get name() { return "procured"; }
  async lookup() {
    throw new Error("ProcuredIntelProvider: not configured — wire the client's threat-intel feed + credentials before use");
  }
}

// Run each indicator through the provider and roll up a verdict. Per-indicator failures degrade to
// 'unknown' — enrichment is best-effort CONTEXT, never a hard gate on ingest. Returns the record stored
// on the incident and fed (as scalar attributes) to the governance decision.
export async function enrichIndicators(provider, indicators, { at } = {}) {
  const results = [];
  for (const ind of indicators) {
    let r;
    try { r = await provider.lookup(ind); }
    catch { r = { verdict: "unknown", detail: "lookup failed", source: provider.name }; }
    results.push({
      type: ind.type, typeLabel: IOC_TYPE_LABEL[ind.type] || ind.type, value: ind.value,
      private: !!ind.private, verdict: r.verdict, detail: r.detail, source: r.source,
    });
  }
  const maliciousCount = results.filter((r) => r.verdict === "malicious").length;
  const suspiciousCount = results.filter((r) => r.verdict === "suspicious").length;
  const worst = results.reduce((w, r) => (RANK[r.verdict] > RANK[w] ? r.verdict : w), "unknown");
  const summary = results.length === 0 ? "No indicators found in this alert"
    : maliciousCount ? `${maliciousCount} of ${results.length} indicator${results.length === 1 ? "" : "s"} known-malicious`
    : suspiciousCount ? `${suspiciousCount} of ${results.length} indicator${results.length === 1 ? "" : "s"} suspicious`
    : `${results.length} indicator${results.length === 1 ? "" : "s"} checked — none adverse`;
  return { provider: provider.name, simulated: !!provider.simulated, enrichedAt: at || new Date().toISOString(), indicators: results, worst, maliciousCount, suspiciousCount, summary };
}
