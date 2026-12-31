// E4 — ITDR identity lens logic (pure, testable). Groups identity-plane detection incidents by their
// SUBJECT (account/credential-source, parsed from external_id → rule) into per-identity risk: max severity,
// open/total threat counts, the threat list (with the MITRE technique), and last-seen. Ranked so the most
// urgent identity (has-open, highest severity, most threats, most recent) sorts first.

import { parseDetectKey, getRule } from "./rules.js";

export const SEV_RANK = Object.freeze({ critical: 4, high: 3, medium: 2, low: 1 });
export const CLOSED_STATUS = new Set(["resolved", "rejected", "denied", "failed"]);

export function buildIdentityLens(rows) {
  const map = new Map(); // `${subjectKind}|${subject}` -> group
  for (const r of rows) {
    const parsed = parseDetectKey(r.external_id);
    const rule = parsed && getRule(parsed.ruleKey);
    if (!rule || rule.plane !== "identity") continue; // defensive: only identity-plane subjects
    const subject = parsed.entity;
    const key = `${rule.subjectKind}|${subject}`;
    let g = map.get(key);
    if (!g) { g = { subjectKind: rule.subjectKind, subject, clients: new Set(), threats: [], maxSeverity: "low", openCount: 0, totalCount: 0, lastSeen: null }; map.set(key, g); }
    const open = !CLOSED_STATUS.has(r.status);
    g.threats.push({ rule: rule.key, name: rule.name, mitre: rule.mitre, severity: r.severity, status: r.status, open, incidentId: r.id, ref: r.ref, slug: r.institution_slug, client: r.institution_name, at: r.created_at });
    g.clients.add(r.institution_name);
    g.totalCount++; if (open) g.openCount++;
    if ((SEV_RANK[r.severity] || 0) > (SEV_RANK[g.maxSeverity] || 0)) g.maxSeverity = r.severity;
    if (!g.lastSeen || new Date(r.created_at) > new Date(g.lastSeen)) g.lastSeen = r.created_at;
  }
  const out = [...map.values()].map((g) => ({
    subjectKind: g.subjectKind, subject: g.subject, clients: [...g.clients], maxSeverity: g.maxSeverity,
    openCount: g.openCount, threatCount: g.totalCount, lastSeen: g.lastSeen,
    threats: g.threats.sort((a, b) => new Date(b.at) - new Date(a.at)),
  }));
  out.sort((a, b) =>
    (b.openCount > 0) - (a.openCount > 0) ||
    (SEV_RANK[b.maxSeverity] - SEV_RANK[a.maxSeverity]) ||
    (b.threatCount - a.threatCount) ||
    (new Date(b.lastSeen) - new Date(a.lastSeen)));
  return out;
}
