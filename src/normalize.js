// Alert normalization — the "detection" half of the SOC. External sources (EDR/SIEM/webhook) speak
// different shapes; the normalizer maps each to ONE canonical alert the governed pipeline understands.
// Adding a source = adding an adapter here; nothing downstream changes. Vendor-neutral by design
// (Veriark procures/OEMs whatever a client runs). Push model: sources POST to our ingest endpoint —
// a real vendor PULL (polling their API) needs their credentials and is a later increment.

import { createHash } from "node:crypto";
import { canonicalize } from "./evidence.js";

// Canonical alert: { externalId, source, summary, target, severity, rule, sources[], detectedAt, dedupKey }
const SEV_WORDS = {
  critical: "critical", severe: "critical", high: "high", medium: "medium", moderate: "medium",
  low: "low", info: "low", informational: "low", warning: "medium", warn: "medium",
};

function sevFromNumber(n) {
  // Common EDR 0–100 scale (CrowdStrike-style). Bands chosen to map onto our 4 levels.
  if (n >= 80) return "critical";
  if (n >= 60) return "high";
  if (n >= 40) return "medium";
  return "low";
}

export function normalizeSeverity(v) {
  if (typeof v === "number") return Number.isFinite(v) ? sevFromNumber(v) : "medium"; // NaN/Infinity → medium
  if (typeof v === "string" && /^\d+$/.test(v.trim())) return sevFromNumber(Number(v));
  if (v == null || typeof v === "object") return "medium"; // arrays/objects/null → medium (don't silently downgrade)
  return SEV_WORDS[String(v).toLowerCase().trim()] ?? "medium";
}

const str = (v) => (v == null ? "" : String(v));
const arr = (v) => (Array.isArray(v) ? v.map(String).filter(Boolean) : null);
const iso = (v) => { const d = v ? new Date(v) : new Date(); return isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString(); };

export const ADAPTERS = {
  // A generic/SIEM-ish JSON alert with flexible field names.
  generic(a) {
    return {
      source: "generic",
      externalId: str(a.id ?? a.alert_id ?? a.uuid ?? a.event_id),
      summary: str(a.summary ?? a.description ?? a.message ?? a.title ?? "Security alert"),
      target: str(a.target ?? a.asset ?? a.host ?? a.hostname ?? a.device ?? "unknown"),
      severity: normalizeSeverity(a.severity ?? a.sev ?? a.priority ?? "medium"),
      rule: str(a.rule ?? a.rule_name ?? a.detection ?? a.signature ?? ""),
      sources: arr(a.sources) ?? [a.source_system, a.sensor].filter(Boolean).map(str),
      indicators: arr(a.indicators ?? a.iocs) ?? [], // explicit IOCs a structured source provides (optional)
      detectedAt: iso(a.detected_at ?? a.timestamp ?? a.time),
    };
  },

  // Veriark's OWN correlation-rule finding (A4). The SOC raised this itself from raw events; `id` is the
  // detect key (ruleKey:entity:bucket) so repeated matches within a window dedupe to one incident.
  veriark_detection(a) {
    return {
      source: "veriark-detection",
      externalId: str(a.id),
      summary: str(a.summary ?? "Veriark correlation detection"),
      target: str(a.target ?? "unknown"),
      severity: normalizeSeverity(a.severity ?? "medium"),
      rule: str(a.rule ?? ""),
      sources: arr(a.sources) ?? [],
      indicators: arr(a.indicators ?? a.iocs) ?? [],
      detectedAt: iso(a.detected_at ?? a.timestamp),
    };
  },

  // CrowdStrike Falcon detection-ish shape (device{}, behaviors[], severity number).
  crowdstrike(a) {
    const dev = a.device ?? {};
    const beh = (Array.isArray(a.behaviors) && a.behaviors[0]) || a.behavior || {};
    const rule = [beh.tactic, beh.technique].filter(Boolean).join(" / ");
    const extId = str(a.detection_id ?? a.composite_id ?? a.id);
    return {
      source: "crowdstrike",
      externalId: extId,
      summary: str(beh.display_name ?? a.description ?? "CrowdStrike Falcon detection"),
      target: str(dev.hostname ?? dev.device_id ?? a.hostname ?? "unknown"),
      severity: normalizeSeverity(a.max_severity ?? a.severity ?? beh.severity ?? "medium"),
      rule: rule || str(beh.display_name ?? ""),
      sources: [extId && `CrowdStrike Falcon detection ${extId}`, beh.ioc_type && `IOC type: ${beh.ioc_type}`].filter(Boolean),
      detectedAt: iso(a.created_timestamp ?? a.timestamp),
    };
  },
};

// normalize maps a raw vendor alert (under the named source, default generic) to a canonical alert
// and derives a stable dedup key. If the source gave no id, we hash the payload so retries of an
// identical alert still deduplicate.
export function normalize(source, raw) {
  const adapter = ADAPTERS[source] ?? ADAPTERS.generic;
  const c = adapter(raw ?? {});
  // Canonicalize before hashing so a re-serialized payload with reordered keys still dedups.
  if (!c.externalId) c.externalId = "sha:" + createHash("sha256").update(JSON.stringify(canonicalize(raw ?? {}))).digest("hex").slice(0, 24);
  c.dedupKey = `${c.source}:${c.externalId}`;
  return c;
}
