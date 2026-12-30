// The SLA clock. Veriark's managed-SOC commits to a response window by severity; Phase 1 tracks that
// clock and exposes its state so the incident queue can surface what is at risk of breaching. These
// windows are build-time defaults — a real engagement's SLA comes from the signed service agreement
// (Phase 6, "Scope + DPA"); nothing here is a client-facing commitment yet.

export const SLA_MINUTES = Object.freeze({ critical: 15, high: 60, medium: 240, low: 1440 });

export function slaMinutes(severity) {
  return SLA_MINUTES[String(severity).toLowerCase()] ?? SLA_MINUTES.medium;
}

export function slaDueAt(detectedAt, severity) {
  return new Date(new Date(detectedAt).getTime() + slaMinutes(severity) * 60_000);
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
  if (msLeft <= 0.25 * slaMinutes(incident.severity) * 60_000) return "due_soon";
  return "open";
}
