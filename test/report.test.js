// Phase 4 — the evidence-grade report. buildReport/renderReportHTML are pure (no DB), so these are
// plain unit tests: the slide-9 taxonomy is complete, QA presence toggles sign-off, integrity
// recompute reflects tampering, and the rendered document is complete and HTML-escaped.

import { test } from "node:test";
import assert from "node:assert/strict";
import { buildReport, renderReportHTML } from "../src/report.js";
import { EvidencePackage } from "../src/evidence.js";

const evContent = {
  incident: { id: "INC-2026-0001", summary: "C2 beacon", target: "WS-FIN-07", severity: "critical", detectedAt: "2026-12-29T12:00:00.000Z", rule: "C2" },
  decision: { operation: "soc.contain", allowed: true, reason: "policy_rule_matched", correlationId: "corr-1" },
  approval: { approver: "amina", at: "2026-12-29T12:01:00.000Z" },
  action: { vendor: "mock-sensor", action: "contain", target: "WS-FIN-07", vendorRef: "ref-1" },
  chainOfCustody: { executionId: "exec-uuid", events: ["alert_received", "governance_decision", "action_held", "action_approved", "action_executed", "evidence_emitted"] },
  sources: ["EDR detection #4471"],
  generatedAt: "2026-12-29T12:01:30.000Z",
};
const ev = new EvidencePackage(evContent);
const inst = { name: "Accra Trust Bank", slug: "accra-trust-bank" };
const row = {
  ref: "INC-2026-0001", status: "resolved", severity: "critical", summary: "C2 beacon", target: "WS-FIN-07",
  rule: "C2", source: "crowdstrike", external_id: "ldt:9f:777", detected_at: "2026-12-29T12:00:00.000Z",
  exec_id: "exec-uuid", operation: "soc.contain",
  evidence: { content: evContent, hash: ev.hash, anchored: true, anchorNote: "" },
  qa: { reviewer: "kwame", reviewerName: "Kwame Owusu", at: "2026-12-29T12:05:00.000Z" },
};

test("buildReport produces the full slide-9 taxonomy", () => {
  const r = buildReport(inst, row);
  assert.equal(r.ref, "INC-2026-0001");
  assert.equal(r.finding.affectedAsset, "WS-FIN-07");
  assert.equal(r.finding.intakeSource, "CrowdStrike Falcon");
  assert.equal(r.severityAssessment.level, "critical");
  assert.match(r.severityAssessment.rationale, /containment/i);
  assert.equal(r.governance.verdict, "ALLOWED");
  assert.equal(r.remediation.vendor, "mock-sensor");
  assert.equal(r.remediation.approvedBy, "amina");
  assert.equal(r.custody.executionId, "exec-uuid");
  assert.equal(r.integrity.hash, ev.hash);
  assert.equal(r.integrity.verified, true);
  assert.ok(r.integrity.recomputeSteps.length >= 4);
  assert.equal(r.signoff.signed, true);
  assert.equal(r.signoff.reviewerName, "Kwame Owusu");
  assert.ok(r.timeline.find((t) => t.event === "evidence_emitted"));
  assert.ok(r.timeline.find((t) => t.event === "qa_signoff"), "qa_signoff appended to the timeline");
});

test("buildReport without QA → sign-off pending, no qa_signoff event", () => {
  const r = buildReport(inst, { ...row, qa: null });
  assert.equal(r.signoff.signed, false);
  assert.equal(r.timeline.find((t) => t.event === "qa_signoff"), undefined);
});

test("integrity.verified flips false when the stored hash no longer matches the content", () => {
  const r = buildReport(inst, { ...row, evidence: { ...row.evidence, hash: "deadbeef" } });
  assert.equal(r.integrity.verified, false);
});

test("renderReportHTML yields a complete, HTML-escaped document (every free-text field)", () => {
  const X = "<script>alert(1)</script>";
  const rep = buildReport(inst, {
    ...row, summary: X, target: X, rule: X, external_id: X,
    evidence: { ...row.evidence, content: {
      ...evContent, sources: [X],
      approval: { approver: X, at: "2026-12-29T12:01:00.000Z" },
      action: { ...evContent.action, vendorRef: X },
    } },
  });
  const html = renderReportHTML(rep);
  assert.match(html, /^<!doctype html>/i);
  assert.ok(html.includes("Evidence Package — INC-2026-0001"), "ref in the title/header");
  assert.ok(html.includes(rep.integrity.hash), "integrity hash rendered");
  assert.ok(html.includes("Verify this record yourself"), "recompute/verify section present");
  // NO unescaped sink across summary / target / rule / external_id / sources / approver / vendorRef
  assert.ok(!html.includes("<script>alert(1)</script>"), "no unescaped XSS sink in any field");
  assert.ok(html.includes("&lt;script&gt;"), "the payload is present but escaped");
});
