// The evidence-grade incident report — "we make the evidence the product." Takes a resolved incident
// row (+ its anchored evidence package + QA sign-off) and produces the defensible work product a
// client's board, auditor, or court will accept: structured to the Veriark report taxonomy (Finding ·
// Severity · Timeline/Reproduce · Governance · Remediation · Evidence & chain-of-custody · Integrity ·
// Sign-off), and — the moat — carrying the integrity hash + Raptor anchor + a RECOMPUTE recipe so a
// skeptical third party can verify it offline, with zero trust in Veriark.

import { EvidencePackage } from "./evidence.js";

const EVENT_LABELS = {
  alert_received: "Alert received and normalized",
  governance_decision: "Risk assessed and decision recorded",
  action_held: "Response held for human authorization",
  action_approved: "Human approval recorded (sealed BEFORE the action ran)",
  action_executed: "Containment executed",
  evidence_emitted: "Evidence record sealed in the ledger",
  qa_signoff: "QA sign-off by the Head of Delivery",
};

const SEV_RATIONALE = {
  critical: "Active or imminent compromise of a production asset — immediate containment warranted.",
  high: "Significant exposure with a credible path to compromise — prompt response required.",
  medium: "Elevated risk requiring timely review and containment.",
  low: "Low-severity signal recorded for completeness and trend analysis.",
};

const SOURCE_LABEL = { crowdstrike: "CrowdStrike Falcon", generic: "Direct / webhook" };

// Plain-language translation for the client deliverable — no internal operation codes or tool names on
// a board/auditor-facing document (USER-GRADE Pillar 4 / Design Baseline §11).
const OP_LABELS = { process_stop: "Stop the malicious process", "soc.contain": "Contain the endpoint (isolate the host)" };
const opLabel = (op) => OP_LABELS[op] || (op ? String(op).replace(/[._]/g, " ") : "the recommended action");
const reasonLabel = (r) => !r ? "" : /stub/i.test(r) ? "demo mode — no live governance connected" : ({ policy_rule_matched: "matched an approved response policy", policy_default_deny: "no policy permits this — blocked by default", no_active_policy: "no active policy — blocked by default" })[r] || String(r).replace(/[._]/g, " ");
const toolLabel = (v) => !v ? "—" : v === "mock-sensor" ? "simulated — no live security tool connected" : v;

const RECOMPUTE_STEPS = [
  "Take the evidence content object below (the `content` field).",
  "Canonicalize it: recursively sort every object's keys; map any `undefined` to `null`.",
  "JSON.stringify the canonical object (no whitespace).",
  "Compute SHA-256 over that string.",
  "It must equal the Integrity hash below — and the same hash is recorded in an independent append-only ledger under this case reference (the evidence-sealed event). If either differs, the record was altered.",
];

// buildReport: institution + incident row → a structured report object (used for both JSON and HTML).
export function buildReport(institution, row, opts = {}) {
  const redact = opts.redact === true; // client-facing: role labels, no internal UUIDs, no raw content
  const ev = row.evidence ? new EvidencePackage(row.evidence.content) : null;
  if (ev) { ev.anchored = row.evidence.anchored; ev.anchorNote = row.evidence.anchorNote ?? ""; }
  const c = ev ? ev.content : {};
  const sev = String(row.severity).toLowerCase();

  const timeline = (c.chainOfCustody?.events ?? []).map((e, n) => ({
    seq: n + 1, event: e, label: EVENT_LABELS[e] ?? e,
  }));
  if (row.qa && !timeline.find((t) => t.event === "qa_signoff")) {
    timeline.push({ seq: timeline.length + 1, event: "qa_signoff", label: EVENT_LABELS.qa_signoff });
  }

  return {
    institution: { name: institution.name, slug: institution.slug },
    ref: row.ref,
    status: row.status,
    generatedAt: new Date().toISOString(),

    finding: {
      summary: row.summary,
      detectionRule: row.rule ?? "—",
      affectedAsset: row.target,
      intakeSource: SOURCE_LABEL[row.source] ?? row.source ?? "—",
      externalId: row.external_id ?? null,
      detectedAt: row.detected_at,
    },
    severityAssessment: { level: sev, rationale: SEV_RATIONALE[sev] ?? SEV_RATIONALE.medium },
    timeline,
    governance: {
      operation: c.decision?.operation ?? row.operation,
      verdict: c.decision?.allowed ? "ALLOWED" : "DENIED",
      reason: c.decision?.reason ?? "",
      correlationId: redact ? "" : (c.decision?.correlationId ?? ""),
    },
    remediation: {
      performed: Boolean(c.action),
      vendor: c.action?.vendor ?? null,
      action: c.action?.action ?? null,
      target: c.action?.target ?? row.target,
      vendorRef: c.action?.vendorRef ?? null,
      approvedBy: redact ? (c.approval ? "Veriark SOC analyst" : null) : (c.approval?.approver ?? null),
      approvedAt: c.approval?.at ?? null,
      outcome: c.action ? "Containment performed and recorded." : "No response action performed.",
    },
    custody: {
      executionId: redact ? null : (c.chainOfCustody?.executionId ?? row.exec_id),
      approver: redact ? (c.approval ? "Veriark SOC analyst" : null) : (c.approval?.approver ?? null),
      tooling: c.action?.vendor ?? null,
      sources: c.sources ?? row.sources ?? [],
    },
    integrity: ev ? {
      hash: ev.hash,
      verified: ev.hash === row.evidence.hash,
      anchored: ev.anchored,
      anchorNote: ev.anchorNote,
      executionId: redact ? null : (c.chainOfCustody?.executionId ?? row.exec_id),
      recomputable: !redact,
      recomputeSteps: RECOMPUTE_STEPS,
      content: redact ? undefined : c,
    } : null,
    signoff: row.qa
      ? { signed: true,
          reviewer: redact ? "Veriark Head of Delivery" : row.qa.reviewer,
          reviewerName: redact ? "Veriark Head of Delivery" : (row.qa.reviewerName ?? row.qa.reviewer),
          at: row.qa.at }
      : { signed: false },
  };
}

// --- standalone, branded, print-friendly HTML document (the client's deliverable) ---

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch])); // escapes ' too → safe in single- AND double-quoted attrs
const fmt = (d) => { try { return new Date(d).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC"); } catch { return String(d); } };

export function renderReportHTML(r) {
  const row = (l, v) => `<div class="row"><span class="l">${esc(l)}</span><span class="v">${v}</span></div>`;
  // Steps only; package-level seal status is stated once in the header pill + §7 (no false per-event precision).
  const timeline = r.timeline.map((t) => `<li><span class="seq">${t.seq}</span><div><div class="te">${esc(t.label)}</div></div></li>`).join("");
  const sources = (r.custody.sources || []).map((s) => `<li>${esc(s)}</li>`).join("") || "<li>—</li>";
  const steps = r.integrity ? r.integrity.recomputeSteps.map((s, i) => `<li>${esc(s)}</li>`).join("") : "";
  const signoff = r.signoff.signed
    ? `<span class="pill ok">✓ QA-signed by ${esc(r.signoff.reviewerName)} · ${esc(fmt(r.signoff.at))}</span>`
    : `<span class="pill warn">Pending QA sign-off</span>`;
  const anchored = r.integrity?.anchored
    ? `<span class="pill ok">● Sealed in an append-only ledger</span>`
    : `<span class="pill warn">Not sealed to the ledger — ${esc(r.integrity?.anchorNote || "")}</span>`;

  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Veriark — Evidence Package · ${esc(r.ref)}</title>
<style>
  :root{--navy:#0b1f3a;--navy2:#12325c;--ink:#1a2230;--muted:#5b6678;--line:#e5e9f0;--bg:#f4f6fa;--orange:#e4621f;--green:#0f8a4d;--mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
  .wrap{max-width:860px;margin:0 auto;padding:28px 20px 72px}
  header{background:linear-gradient(135deg,var(--navy),var(--navy2));color:#fff;border-radius:14px;padding:26px 30px;box-shadow:0 8px 30px rgba(11,31,58,.18)}
  header .k{letter-spacing:.14em;font-size:12px;color:#9fb4d4;text-transform:uppercase}
  header h1{margin:6px 0 2px;font-size:23px}
  header p{margin:2px 0 0;color:#c9d6ea;font-size:13.5px}
  .pills{margin-top:14px;display:flex;gap:10px;flex-wrap:wrap}
  .pill{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:999px;font-size:12.5px;font-weight:600}
  .pill.ok{background:rgba(15,138,77,.14);color:#8ff0bf;border:1px solid rgba(143,240,191,.35)}
  .pill.warn{background:rgba(228,98,31,.14);color:#ffcba6;border:1px solid rgba(228,98,31,.4)}
  .card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:20px 24px;margin-top:16px}
  .card h2{margin:0 0 12px;font-size:12px;letter-spacing:.12em;text-transform:uppercase;color:var(--orange)}
  .row{display:flex;justify-content:space-between;gap:16px;padding:7px 0;border-bottom:1px dashed var(--line)}
  .row:last-child{border-bottom:0}.row .l{color:var(--muted)}.row .v{text-align:right;font-weight:600}
  .sev{display:inline-block;padding:2px 10px;border-radius:6px;font-weight:700;text-transform:uppercase;font-size:12px}
  .sev.critical{background:#fde7e7;color:#b11}.sev.high{background:#fcefe0;color:#b4610f}.sev.medium{background:#e7f0fd;color:#245}.sev.low{background:#eef1f5;color:#556}
  .chain{list-style:none;margin:0;padding:0}
  .chain li{display:grid;grid-template-columns:28px 1fr;gap:12px;align-items:start;padding:10px 0;border-bottom:1px solid var(--line)}
  .chain li:last-child{border-bottom:0}
  .seq{width:28px;height:28px;border-radius:50%;background:var(--navy);color:#fff;display:grid;place-items:center;font-size:12px;font-weight:700}
  .te{font-weight:600}.tc{color:var(--muted);font-size:12.5px;margin-top:2px}
  code,.mono{font-family:var(--mono);font-size:12.5px;color:#243;word-break:break-all}
  ol,ul{margin:4px 0 0;padding-left:20px}ol li,ul li{margin:4px 0}
  .verify{background:#0b1f3a;color:#dce6f5;border-radius:14px;padding:20px 24px;margin-top:16px}
  .verify h2{color:#8ff0bf}.verify code{color:#bfe}
  .hashbox{background:#09182d;border:1px solid #1d3b5a;border-radius:8px;padding:10px 12px;margin-top:8px;word-break:break-all;font-family:var(--mono);font-size:12.5px;color:#9fe6c2}
  .foot{color:var(--muted);font-size:12.5px;margin-top:22px;text-align:center}
  @media print{body{background:#fff}.card,.verify,header{box-shadow:none}.wrap{max-width:none}}
</style></head><body><div class="wrap">
  <header>
    <img src="/assets/veriark-logo-white@2x.png" alt="Veriark" style="height:30px;width:auto;display:block;margin-bottom:12px">
    <div class="k">Managed Security (SOC) · Governed Incident Response</div>
    <h1>Evidence Package — ${esc(r.ref)}</h1>
    <p>Client: ${esc(r.institution.name)} · Generated ${esc(fmt(r.generatedAt))}</p>
    <p>Reproducible · human-gated · anchored to an append-only ledger · defensible to a board, auditor, or regulator.</p>
    <div class="pills">${signoff}${anchored}</div>
  </header>

  <div class="card"><h2>1 · Finding</h2>
    ${row("Summary", esc(r.finding.summary))}
    ${row("Detection rule", esc(r.finding.detectionRule))}
    ${row("Affected asset", esc(r.finding.affectedAsset))}
    ${row("Intake source", esc(r.finding.intakeSource) + (r.finding.externalId ? ` · <span class="mono">${esc(r.finding.externalId)}</span>` : ""))}
    ${row("Detected", esc(fmt(r.finding.detectedAt)))}
  </div>

  <div class="card"><h2>2 · Severity &amp; impact</h2>
    ${row("Severity", `<span class="sev ${esc(r.severityAssessment.level)}">${esc(r.severityAssessment.level)}</span>`)}
    ${row("Assessment", esc(r.severityAssessment.rationale))}
  </div>

  <div class="card"><h2>3 · Timeline &amp; reproducibility</h2>
    <p style="color:var(--muted);font-size:13px;margin:0 0 8px">Each step is a hash-chained event in an append-only ledger; the ordered sequence IS the reproducible record of what happened and when.</p>
    <ul class="chain">${timeline}</ul>
  </div>

  <div class="card"><h2>4 · Governance decision</h2>
    ${row("Recommended response", esc(opLabel(r.governance.operation)))}
    ${row("Decision", `${r.governance.verdict === "ALLOWED" ? "PERMITTED" : "BLOCKED"}${reasonLabel(r.governance.reason) ? " · " + esc(reasonLabel(r.governance.reason)) : ""}`)}
    ${r.governance.correlationId ? row("Decision reference", `<span class="mono">${esc(r.governance.correlationId)}</span>`) : ""}
  </div>

  <div class="card"><h2>5 · Response &amp; remediation</h2>
    ${row("Action performed", r.remediation.performed ? `Contained ${esc(r.remediation.target)} · ${esc(toolLabel(r.remediation.vendor))}` : "None")}
    ${r.remediation.vendorRef ? row("Vendor reference", `<span class="mono">${esc(r.remediation.vendorRef)}</span>`) : ""}
    ${row("Approved by", esc(r.remediation.approvedBy ?? "—"))}
    ${r.remediation.approvedAt ? row("Approved at", esc(fmt(r.remediation.approvedAt))) : ""}
    ${row("Outcome", esc(r.remediation.outcome))}
  </div>

  <div class="card"><h2>6 · Evidence &amp; chain of custody</h2>
    ${r.custody.executionId ? row("Case reference", `<span class="mono">${esc(r.custody.executionId)}</span>`) : ""}
    ${row("Analyst (approver)", esc(r.custody.approver ?? "—"))}
    ${row("Response tooling", esc(toolLabel(r.custody.tooling)))}
    <div style="margin-top:10px;color:var(--muted);font-size:12px;letter-spacing:.06em;text-transform:uppercase">Sources</div>
    <ul>${sources}</ul>
  </div>

  <div class="verify"><h2>7 · Integrity &amp; verification</h2>
    ${!r.integrity ? "<p>No evidence package is available for this incident.</p>" : r.integrity.recomputable ? `
    <p style="margin:0 0 6px;color:#c9d6ea">Verify this record yourself — offline, with zero trust in Veriark:</p>
    <ol>${steps}</ol>
    <div style="margin-top:12px;color:#9fb4d4;font-size:12px">Integrity (SHA-256 of the canonical evidence content)</div>
    <div class="hashbox">${esc(r.integrity.hash)}</div>
    <p style="margin-top:10px;font-size:12.5px;color:#c9d6ea">Recompute status: ${r.integrity.verified ? "VALID ✓ (content re-hashes to the stored digest)" : "INVALID ✗"} · Anchored: ${r.integrity.anchored ? "YES" : "NO"}</p>
    ` : `
    <p style="margin:0 0 6px;color:#c9d6ea">This record is <strong>tamper-evident</strong>: its SHA-256 digest is recorded in an independent append-only ledger — any change to the record breaks the ledger chain.</p>
    <div style="margin-top:12px;color:#9fb4d4;font-size:12px">Integrity (SHA-256)</div>
    <div class="hashbox">${esc(r.integrity.hash)}</div>
    <p style="margin-top:10px;font-size:12.5px;color:#c9d6ea">Sealed in an independent append-only ledger: ${r.integrity.anchored ? "YES ✓" : "NO"}. The full byte-level recomputable record is held by Veriark and available to your auditor under engagement terms.</p>
    `}
  </div>

  <div class="card"><h2>8 · Sign-off</h2>
    ${r.signoff.signed
      ? row("QA sign-off", `${esc(r.signoff.reviewerName)} · ${esc(fmt(r.signoff.at))} <span class="mono">(attestation recorded in the append-only ledger)</span>`)
      : `<p style="margin:0;color:var(--muted)">Pending QA sign-off by a lead (Head of Delivery). The work product is not yet finalized for client delivery.</p>`}
  </div>

  <div class="foot">Veriark — "we make the evidence the product." Governed incident response · ${esc(r.ref)} · ${esc(r.institution.name)}</div>
</div></body></html>`;
}
