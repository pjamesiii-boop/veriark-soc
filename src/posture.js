// D5 — posture report: content builder + branded printable HTML. The content object is the EXACT structure
// the integrity hash is computed over (via EvidencePackage), so a client can recompute it and confirm the
// report wasn't altered; tamper-evidence comes from that hash being anchored in Raptor's append-only ledger.

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtDate = (t) => new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
const fmtDur = (s) => { s = Number(s); if (!s || s < 0) return "—"; if (s < 60) return `${Math.round(s)}s`; if (s < 3600) return `${Math.round(s / 60)}m`; return `${(s / 3600).toFixed(1)}h`; };

// Build the hashable content object for an institution's posture over a period.
export function buildPostureContent(institution, agg, { start, end, generatedAt }) {
  const inc = agg.incidents;
  const concluded = inc.sla_met + inc.sla_breached;
  const compliancePct = concluded ? Math.round((inc.sla_met / concluded) * 100) : null;
  const days = Math.max(1, Math.round((new Date(end) - new Date(start)) / 86_400_000));
  // Complete outcome breakdown as ABSOLUTES (every nonzero status bucket) — never "X of N", which
  // misleads whenever declined/blocked/open exist. Declined is framed as a deliberate no-action.
  const outcome = [
    inc.contained ? `${inc.contained} contained` : null,
    inc.failed ? `${inc.failed} could not be contained` : null,
    inc.open ? `${inc.open} still open` : null,
    inc.declined ? `${inc.declined} reviewed — no action needed` : null,
    inc.blocked ? `${inc.blocked} blocked by policy` : null,
  ].filter(Boolean).join(" · ");
  return {
    kind: "veriark-posture-report", version: 1,
    institution: { name: institution.name, slug: institution.slug },
    period: { start: new Date(start).toISOString(), end: new Date(end).toISOString(), days },
    generatedAt: new Date(generatedAt).toISOString(),
    // Value-forward headline — plain language, derived from the real aggregates, so the client sees the
    // value delivered this period at a glance before the detail tables.
    valueSummary: {
      // Headline states the complete total only — no partial subset that invites misleading subtraction.
      // The full outcome breakdown (incl. any failures) is the first point, right beneath it.
      headline: inc.total === 0
        ? `Over the last ${days} day${days === 1 ? "" : "s"}, no incidents required action — Veriark monitored your environment continuously.`
        : `Over the last ${days} day${days === 1 ? "" : "s"}, Veriark handled ${inc.total} incident${inc.total === 1 ? "" : "s"}.`,
      points: [
        ...(outcome ? [outcome] : []),
        ...(inc.detections ? [`${inc.detections} first surfaced by Veriark's own detection (not reported to us by your own tools)`] : []),
        compliancePct === null ? "No incident reached an SLA deadline this period" : `${compliancePct}% on-time containment (${inc.sla_met} of ${concluded} measured; excludes incidents still within their SLA window)`,
        `${agg.consequentialApprovals} consequential action${agg.consequentialApprovals === 1 ? "" : "s"} governed, human-approved, and recorded to the evidence ledger`,
      ],
    },
    summary: {
      incidentsHandled: inc.total, contained: inc.contained, declined: inc.declined,
      blocked: inc.blocked, failed: inc.failed, open: inc.open,
      bySeverity: { critical: inc.sev_critical, high: inc.sev_high, medium: inc.sev_medium, low: inc.sev_low },
      detectionsRaised: inc.detections,
    },
    sla: {
      met: inc.sla_met, breached: inc.sla_breached, compliancePct,
      note: "Compliance over concluded incidents (contained-in-time vs contained-late / failed). Time to respond is measured from alert detection, not breach start — no mean-time-to-detect is reported.",
    },
    response: {
      resolvedCount: agg.mttr.n, medianSeconds: Number(agg.mttr.median_s || 0), meanSeconds: Number(agg.mttr.mean_s || 0),
      playbookRuns: agg.playbookRuns, playbookStepsExecuted: agg.playbookStepsExecuted,
    },
    alerting: { sent: agg.alertsSent },
    governance: {
      consequentialActionsApproved: agg.consequentialApprovals,
      statement: "Every consequential response action in this period was authorized by the governance engine, approved by a named human before execution, and sealed as recomputable, ledger-anchored evidence.",
    },
    topAssets: agg.topAssets.map((a) => ({ target: a.target, incidents: a.n })),
  };
}

export function renderPostureHTML(report) {
  const c = report.content;
  const anchored = report.anchored
    ? `<span class="pill ok">● Sealed in Raptor's append-only ledger</span>`
    : `<span class="pill warn">Not sealed to the ledger — ${esc(report.anchorNote || "integrity is local-only")}</span>`;
  const sevRow = (label, n, cls) => n > 0 ? `<span class="sevchip ${cls}">${esc(label)} ${esc(n)}</span>` : "";
  const stat = (big, label, sub) => `<div class="stat"><div class="big">${big}</div><div class="slabel">${esc(label)}</div>${sub ? `<div class="ssub">${esc(sub)}</div>` : ""}</div>`;
  const pct = c.sla.compliancePct;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Veriark Posture Report — ${esc(c.institution.name)}</title>
<style>
  :root{--navy:#0b1424;--panel:#111f36;--line:#1d3b5a;--ink:#e8eefb;--muted:#9fb2d0;--faint:#6b7f9e;--mono:ui-monospace,Menlo,monospace;--green:#2ee08a;--amber:#ff9a3c;--red:#ff5d6c}
  *{box-sizing:border-box} body{margin:0;background:#0a1120;color:var(--ink);font:15px/1.55 -apple-system,Segoe UI,Roboto,sans-serif}
  .wrap{max-width:860px;margin:0 auto;padding:40px 28px}
  .mast{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:18px;margin-bottom:8px}
  .mast .brand{font-size:22px;font-weight:800;letter-spacing:.02em}
  .mast .brand span{color:var(--green)}
  .mast .k{font-size:12px;color:var(--faint);text-transform:uppercase;letter-spacing:.08em}
  h1{font-size:26px;margin:18px 0 2px} .sub{color:var(--muted);font-size:14px;margin-bottom:4px}
  .pills{margin:14px 0 24px;display:flex;gap:8px;flex-wrap:wrap}
  .pill{font-size:12px;font-weight:600;padding:4px 11px;border-radius:999px;border:1px solid var(--line)}
  .pill.ok{color:var(--green);background:rgba(46,224,138,.1);border-color:rgba(46,224,138,.35)}
  .pill.warn{color:var(--amber);background:rgba(255,154,60,.1);border-color:rgba(255,154,60,.35)}
  .card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin-bottom:16px}
  .card h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--faint);margin:0 0 14px}
  .stats{display:flex;flex-wrap:wrap;gap:22px 34px}
  .stat .big{font-size:30px;font-weight:800;font-variant-numeric:tabular-nums}
  .stat .big.good{color:var(--green)} .stat .big.warn{color:var(--amber)} .stat .big.bad{color:var(--red)}
  .stat .slabel{font-size:12.5px;color:var(--muted)} .stat .ssub{font-size:11px;color:var(--faint)}
  .sevchips{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
  .sevchip{font-size:12px;padding:3px 10px;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
  .sevchip.critical,.sevchip.high{color:#ffb3bd;border-color:rgba(255,93,108,.4);background:rgba(255,93,108,.08)}
  .sevchip.medium{color:var(--amber);border-color:rgba(255,154,60,.35)}
  .gov{font-size:14px;color:var(--ink);line-height:1.6}
  table{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:6px}
  td,th{text-align:left;padding:7px 4px;border-bottom:1px solid var(--line);color:var(--muted)}
  th{color:var(--faint);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
  .hashbox{background:#09182d;border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-top:10px;word-break:break-all;font-family:var(--mono);font-size:12.5px;color:#9fe6c2}
  .note{font-size:12px;color:var(--faint);line-height:1.5;margin-top:10px}
  .foot{color:var(--faint);font-size:11.5px;text-align:center;margin-top:28px;border-top:1px solid var(--line);padding-top:16px}
  @media print{body{background:#fff;color:#111}.card{background:#f6f8fc;border-color:#d4deec}.wrap{max-width:none}}
</style></head><body><div class="wrap">
  <div class="mast"><div class="brand">VERI<span>ARK</span></div><div class="k">Managed Security · Posture Report</div></div>
  <h1>${esc(c.institution.name)}</h1>
  <div class="sub">Security posture · ${esc(fmtDate(c.period.start))} – ${esc(fmtDate(c.period.end))} (${esc(c.period.days)} days)</div>
  <div class="sub">Generated ${esc(fmtDate(c.generatedAt))}${report.cadence && report.cadence !== "on_demand" ? ` · ${esc(report.cadence)} cadence` : ""}</div>
  <div class="pills">${anchored}<span class="pill ok">✓ Recomputable integrity hash</span></div>
${c.valueSummary ? `  <div class="card" style="border-color:#2a5a8f;background:#0f2038">
    <h2 style="color:#8ab6ff">This period, at a glance</h2>
    <p style="font-size:17px;margin:2px 0 10px;color:var(--ink)">${esc(c.valueSummary.headline)}</p>
    <ul style="margin:0;padding-left:20px;color:var(--muted)">${c.valueSummary.points.map((x) => `<li style="margin:4px 0">${esc(x)}</li>`).join("")}</ul>
  </div>` : ""}

  <div class="card"><h2>Incidents handled</h2>
    <div class="stats">
      ${stat(c.summary.incidentsHandled, "total incidents")}
      ${stat(`<span class="good">${c.summary.contained}</span>`, "contained")}
      ${stat(c.summary.declined, "declined (no action)")}
      ${stat(`<span class="${c.summary.failed ? "bad" : ""}">${c.summary.failed}</span>`, "failed")}
      ${stat(c.summary.open, "still open")}
      ${stat(`<span class="warn">${c.summary.detectionsRaised}</span>`, "raised by Veriark detection", "the SOC's own findings")}
    </div>
    <div class="sevchips">
      ${sevRow("Critical", c.summary.bySeverity.critical, "critical")}${sevRow("High", c.summary.bySeverity.high, "high")}
      ${sevRow("Medium", c.summary.bySeverity.medium, "medium")}${sevRow("Low", c.summary.bySeverity.low, "low")}
    </div>
  </div>

  <div class="card"><h2>SLA compliance &amp; response</h2>
    <div class="stats">
      ${stat(`<span class="${pct === null ? "" : pct >= 90 ? "good" : pct >= 75 ? "warn" : "bad"}">${pct === null ? "—" : pct + "%"}</span>`, "SLA compliance", `${c.sla.met} met · ${c.sla.breached} breached`)}
      ${stat(fmtDur(c.response.medianSeconds), "median time to respond", `mean ${fmtDur(c.response.meanSeconds)} · ${c.response.resolvedCount} contained`)}
      ${stat(c.response.playbookRuns, "governed playbook runs", `${c.response.playbookStepsExecuted} steps executed`)}
      ${stat(c.alerting.sent, "alerts delivered")}
    </div>
    <div class="note">${esc(c.sla.note)}</div>
  </div>

  <div class="card"><h2>Governance posture</h2>
    <div class="gov">${esc(c.governance.statement)}</div>
    <div class="stats" style="margin-top:14px">${stat(`<span class="good">${c.governance.consequentialActionsApproved}</span>`, "consequential actions — all human-approved & sealed")}</div>
  </div>

  ${c.topAssets.length ? `<div class="card"><h2>Most-affected assets</h2>
    <table><thead><tr><th>Asset</th><th>Incidents</th></tr></thead><tbody>
    ${c.topAssets.map((a) => `<tr><td>${esc(a.target)}</td><td>${esc(a.incidents)}</td></tr>`).join("")}
    </tbody></table></div>` : ""}

  <div class="card"><h2>Report integrity</h2>
    <div class="note">This report's integrity hash is computed over its exact content (SHA-256). Re-deriving the hash from the content below confirms the report has not been altered; because the hash is ${report.anchored ? "sealed into Raptor's independent append-only ledger" : "(in this environment) recorded locally only"}, a wholesale rewrite is detectable against that external record.</div>
    <div class="hashbox">sha256: ${esc(report.hash)}</div>
  </div>

  <div class="foot">Veriark Managed Security · governed, provable incident response · report id ${esc(report.id || "—")}</div>
</div></body></html>`;
}
