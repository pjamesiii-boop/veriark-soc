// The SLA clock. Veriark's managed-SOC commits to a response window by severity. These are the DEFAULT
// windows; a signed engagement can override them per-institution (institutions.sla_windows) — at which
// point the SLA is a real client commitment, not a build-time default. The resolved window is baked into
// each incident's sla_due_at AT INGEST, so changing an engagement's windows affects only FUTURE incidents.

export const SLA_MINUTES = Object.freeze({ critical: 15, high: 60, medium: 240, low: 1440 });
export const SEVERITIES = ["critical", "high", "medium", "low"];

// windows (optional) = a per-engagement override { critical, high, medium, low } in MINUTES.
export function slaMinutes(severity, windows = null) {
  const sev = String(severity).toLowerCase();
  const w = windows && Number(windows[sev]);
  if (Number.isFinite(w) && w > 0) return w;
  return SLA_MINUTES[sev] ?? SLA_MINUTES.medium;
}

export function slaDueAt(detectedAt, severity, windows = null) {
  return new Date(new Date(detectedAt).getTime() + slaMinutes(severity, windows) * 60_000);
}

// Validate a client-supplied SLA-windows object → { windows } (provided severities as integer minutes)
// or { error }. Bounds: 1 .. 10080 minutes (7 days). Partial overrides allowed; empty → null (use defaults).
export function validSlaWindows(obj) {
  if (obj === null || obj === undefined) return { windows: null };
  if (typeof obj !== "object" || Array.isArray(obj)) return { error: "slaWindows must be an object of severity → minutes" };
  const out = {};
  for (const [k, v] of Object.entries(obj)) {
    const sev = String(k).toLowerCase();
    if (!SEVERITIES.includes(sev)) return { error: `unknown severity "${k}" (use critical/high/medium/low)` };
    // Require an actual JSON number — reject booleans/strings/arrays that Number() would silently coerce
    // (true→1, [5]→5, "5e2"→500). The window is a contractual commitment; it must be stated, not inferred.
    if (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 10080) return { error: `${sev} window must be an integer 1–10080 minutes` };
    out[sev] = v;
  }
  return { windows: Object.keys(out).length ? out : null };
}

const OPEN = new Set(["ingesting", "held", "approving"]);

// slaState reports the clock for an incident row (snake_case) or view (camelCase). Terminal incidents
// stop the clock: 'met' if they closed before the deadline, else 'breached'. Open incidents report
// 'open' | 'due_soon' (within the last quarter of the window) | 'breached'.
export function slaState(incident, now = new Date()) {
  const due = new Date(incident.sla_due_at ?? incident.slaDueAt);
  const status = incident.status;
  if (!OPEN.has(status)) {
    if (status !== "resolved") return "closed"; // denied/rejected/failed have no SLA outcome to report
    // Resolution time = the human-approval (containment) timestamp — STABLE: it does not move when the
    // row is later touched (assignment, QA sign-off). Fall back to updated_at only if no approval exists.
    const appr = incident.approval;
    const closedAt = new Date((appr && appr.at) || incident.updated_at || incident.updatedAt || now);
    return closedAt <= due ? "met" : "breached";
  }
  const msLeft = due.getTime() - now.getTime();
  if (msLeft < 0) return "breached";
  // "due soon" = within the last quarter of THIS incident's OWN window (derived from its baked-in
  // sla_due_at − detected_at), so it respects a per-engagement window without re-deriving from severity.
  const detectedAt = incident.detected_at ?? incident.detectedAt;
  const windowMs = detectedAt ? Math.max(1, due.getTime() - new Date(detectedAt).getTime()) : slaMinutes(incident.severity) * 60_000;
  if (msLeft <= 0.25 * windowMs) return "due_soon";
  return "open";
}
