// E5 — CTEM prioritization + posture. Transparent, DETERMINISTIC risk scoring (not a black box; every
// score shows its reasons). Exploitability uses the strongest available signal the client's scanner
// supplied: CISA KEV (actively exploited) > FIRST EPSS (exploit probability) > CVSS (v3.1/v4.0 severity).
// The differentiator — and the governed-native edge no standalone ASM tool has — is the ACTIVE-THREAT
// boost: an exposure on an asset that is ALSO the target of an open incident floats to the top. The
// running SOC informs exposure prioritization.

export const CRITICALITY_MULT = Object.freeze({ crown_jewel: 1.5, high: 1.25, normal: 1.0, low: 0.7 });
const SEV_CVSS = Object.freeze({ critical: 9.5, high: 7.5, medium: 5, low: 2.5 }); // fallback when no CVSS supplied
const ACTIVE_BOOST = 60; // an exposure on an asset under active attack jumps the queue

// Exploitability 0..100 from the strongest available signal, with the basis recorded (transparency).
export function exploitability(e) {
  if (e.kev) return { value: 100, basis: "CISA KEV — actively exploited in the wild" };
  const epss = Number(e.epss);
  if (e.epss != null && Number.isFinite(epss)) return { value: Math.round(Math.max(0, Math.min(1, epss)) * 100), basis: `EPSS ${(Math.max(0, Math.min(1, epss)) * 100).toFixed(0)}% exploit probability` };
  const cvss = Number(e.cvss) || SEV_CVSS[String(e.severity).toLowerCase()] || 5;
  return { value: Math.round(Math.min(10, cvss) * 10), basis: Number(e.cvss) ? `CVSS ${cvss}${e.cvss_version ? " (" + e.cvss_version + ")" : ""}` : `severity ${e.severity}` };
}

// Score one exposure. activeIncident = the open incident on this asset (or null). Decorates the exposure
// with { risk, riskBand, exploit, activeThreat, why[] }.
export function scoreExposure(e, activeIncident = null) {
  const ex = exploitability(e);
  const mult = CRITICALITY_MULT[String(e.criticality).toLowerCase()] ?? 1.0;
  let risk = ex.value * mult;
  const activeThreat = Boolean(activeIncident);
  if (activeThreat) risk += ACTIVE_BOOST;
  risk = Math.round(Math.max(0, Math.min(200, risk)));
  const band = risk >= 130 ? "critical" : risk >= 90 ? "high" : risk >= 50 ? "medium" : "low";
  const why = [ex.basis, `${e.criticality} asset`, activeThreat ? `UNDER ACTIVE ATTACK (${activeIncident.ref})` : null].filter(Boolean);
  return { ...e, risk, riskBand: band, exploit: ex.value, activeThreat, activeIncidentRef: activeIncident?.ref ?? null, why };
}

// Prioritize exposures against the assets with OPEN incidents (activeByAsset: Map asset -> {ref,id}).
// Sorted by active-threat first, then risk, then KEV.
export function prioritize(exposures, activeByAsset = new Map()) {
  const scored = exposures.map((e) => scoreExposure(e, activeByAsset.get(e.asset) || null));
  // Sort by RISK (the +60 active-threat boost is already folded into risk — don't double-count it with an
  // active-first primary sort, which would let a medium-under-attack beat a critical KEV crown-jewel). Use
  // active-threat then KEV only as tiebreakers at equal risk.
  scored.sort((a, b) =>
    (b.risk - a.risk) ||
    ((b.activeThreat ? 1 : 0) - (a.activeThreat ? 1 : 0)) ||
    ((b.kev ? 1 : 0) - (a.kev ? 1 : 0)));
  return scored;
}

// Continuous exposure posture (the CTEM "continuous" rollup) over a client's exposures.
export function exposurePosture(exposures, activeByAsset = new Map()) {
  const open = exposures.filter((e) => e.status === "open" || e.status === "remediating");
  const scored = open.map((e) => scoreExposure(e, activeByAsset.get(e.asset) || null));
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const e of open) { const s = String(e.severity).toLowerCase(); if (s in bySeverity) bySeverity[s]++; }
  return {
    total: exposures.length,
    open: open.length,
    kev: open.filter((e) => e.kev).length,
    underActiveAttack: scored.filter((e) => e.activeThreat).length,
    remediated: exposures.filter((e) => e.status === "remediated").length,
    accepted: exposures.filter((e) => e.status === "accepted").length,
    bySeverity,
    topRisk: scored.reduce((m, e) => Math.max(m, e.risk), 0),
  };
}

export const EXPOSURE_STATUSES = Object.freeze(["open", "remediating", "remediated", "accepted"]);
export const ASSET_KINDS = Object.freeze(["host", "account", "service", "endpoint"]);
export const CRITICALITIES = Object.freeze(["low", "normal", "high", "crown_jewel"]);
