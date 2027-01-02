const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let me = null; // current analyst { id, username, displayName, role }
let institutions = [];
let currentSlug = "__all__"; // "__all__" = unified cross-client triage view (default)
let incidents = [];      // the queue for the current scope (all clients, or one)
let selected = null;
let roster = [];         // analyst roster (for assignment)
let rosterById = {};     // id -> display name
let metricsOpen = false; // the SLA/metrics dashboard is showing (vs incident detail)
let onboardState = null; // the client-onboarding wizard's step state (lead only), null when not onboarding
let auditOpen = false;   // the operator audit log is showing (lead only)
let eventsOpen = false;  // the event-search surface is showing
let eventsCtx = null;    // pivot context { incidentRef, rule, entity } when viewing a detection's triggering events
let eventsState = { filters: {}, nextCursor: null, rows: [] }; // event-search paging state
let teamOpen = false;    // the team/RBAC + on-call admin is showing (lead only)
let identityOpen = false; // the ITDR identity lens is showing (E4)
let exposureOpen = false; // the CTEM/ASM exposure surface is showing (E5)

async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: "same-origin", headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

// Earned-autonomy ladder — mirrors src/auth.js (the SERVER enforces; this only reflects it in the UI).
const RANK = { viewer: 0, junior: 1, senior: 2, lead: 3 };
const NEED = { low: 1, medium: 1, high: 2, critical: 3 };
const canApprove = (role, sev) => (RANK[role] ?? 0) >= (NEED[String(sev).toLowerCase()] ?? 3);
const minRoleFor = (sev) => ["junior", "senior", "lead"].find((r) => RANK[r] >= (NEED[String(sev).toLowerCase()] ?? 3)) || "lead";

async function boot() {
  const who = (await api("GET", "/api/auth/me")).body;
  me = who.analyst;
  if (!me) return showLogin();
  $("#loginOverlay").hidden = true;

  $("#whoName").textContent = me.displayName;
  const rc = $("#whoRole"); rc.textContent = me.role; rc.className = `rolechip ${me.role}`;
  $("#who").hidden = false;
  $("#logout").onclick = async () => { await api("POST", "/api/auth/logout"); location.reload(); };

  const cfg = (await api("GET", "/api/config")).body;
  const live = $("#live");
  live.hidden = false;
  $("#liveTxt").textContent = cfg.live ? "LIVE · governed enforcement" : "DEMO · simulated decisions (not connected to live governance)";
  if (!cfg.live) live.style.filter = "grayscale(.5)";

  await loadInstitutions("__all__");
  $("#inst").onchange = () => { currentSlug = $("#inst").value; selected = null; metricsOpen = false; onboardState = null; auditOpen = false; eventsOpen = false; eventsCtx = null; teamOpen = false; identityOpen = false; exposureOpen = false; refresh(); };

  const ro = (await api("GET", "/api/analysts")).body;
  roster = ro.analysts || [];
  rosterById = Object.fromEntries(roster.map((a) => [a.id, a.displayName || a.display_name || a.username]));

  const clearModes = () => { metricsOpen = false; onboardState = null; auditOpen = false; eventsOpen = false; eventsCtx = null; teamOpen = false; identityOpen = false; exposureOpen = false; };
  $("#identityBtn").onclick = () => { clearModes(); identityOpen = true; selected = null; renderQueue(); renderIdentity(); };
  $("#exposureBtn").onclick = () => { clearModes(); exposureOpen = true; selected = null; renderQueue(); renderExposure(); };
  $("#eventsBtn").onclick = () => { clearModes(); eventsOpen = true; selected = null; renderQueue(); renderEvents(); };
  $("#metricsBtn").onclick = () => { clearModes(); metricsOpen = true; selected = null; renderQueue(); renderMetrics(); };
  // viewer is read-only: hide the mutating demo/action controls (the server also enforces this).
  if (me.role === "viewer") {
    for (const id of ["#simulate", "#simAttack"]) { const b = $(id); if (b) b.hidden = true; }
    const rc = $("#whoRole"); if (rc) rc.title = "read-only access";
  } else {
    $("#simulate").onclick = simulate;
    $("#simAttack").onclick = simulateAttack;
  }
  if (me.role === "lead") {
    const ob = $("#onboardBtn"); ob.hidden = false; ob.onclick = () => { clearModes(); renderOnboard(true); };
    const ab = $("#auditBtn"); ab.hidden = false; ab.onclick = () => { clearModes(); auditOpen = true; selected = null; renderQueue(); renderAudit(); };
    const tb = $("#teamBtn"); tb.hidden = false; tb.onclick = () => { clearModes(); teamOpen = true; selected = null; renderQueue(); renderTeam(); };
  }
  await refresh();
}

// Load (or reload) the client-institution dropdown, selecting `slug` if it exists (else All clients).
async function loadInstitutions(slug) {
  const d = (await api("GET", "/api/institutions")).body;
  institutions = d.institutions || [];
  const sel = $("#inst");
  sel.innerHTML = `<option value="__all__">All clients</option>` + institutions.map((i) => `<option value="${esc(i.slug)}">${esc(i.name)}</option>`).join("");
  const val = slug && institutions.some((i) => i.slug === slug) ? slug : "__all__";
  sel.value = val; currentSlug = val;
}

function showLogin() {
  $("#who").hidden = true;
  $("#loginOverlay").hidden = false;
  const form = $("#loginForm");
  form.onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("#loginBtn"); btn.disabled = true; btn.textContent = "Signing in…";
    const r = await api("POST", "/api/auth/login", { username: $("#u").value, password: $("#pw").value });
    if (r.status === 200) { location.reload(); return; }
    const err = $("#loginErr"); err.hidden = false; err.textContent = r.body.error || "Sign-in failed";
    btn.disabled = false; btn.textContent = "Sign in";
  };
  $("#u").focus();
}

// Load the queue for the current scope. "All clients" → cross-client (capped, with a truncation signal so
// a full buffer is never mistaken for "all clear"); a specific client → that client's FULL list fetched
// server-side, so it can never be starved below the cross-client cap by other tenants' volume.
async function refresh() {
  let truncated = false, total = 0;
  if (currentSlug === "__all__") {
    const d = (await api("GET", "/api/incidents")).body;
    incidents = d.incidents || [];
    total = d.total ?? incidents.length; truncated = Boolean(d.truncated);
  } else {
    const inst = institutions.find((i) => i.slug === currentSlug) || { name: currentSlug, slug: currentSlug };
    const d = (await api("GET", `/api/institutions/${currentSlug}/incidents`)).body;
    incidents = (d.incidents || []).map((i) => ({ ...i, institution: { name: inst.name, slug: inst.slug } }));
  }
  const scope = currentSlug === "__all__" ? "All clients" : ((institutions.find((i) => i.slug === currentSlug) || {}).name || currentSlug);
  const held = incidents.filter((i) => i.status === "held").length;
  const trunc = truncated ? ` · showing ${incidents.length} of ${total} — pick a client to see all of theirs` : "";
  $("#queueHead").textContent = `Triage queue — ${scope}${held ? ` · ${held} awaiting approval` : ""}${trunc}`;
  renderQueue();
  if (onboardState) renderOnboard(false);
  else if (exposureOpen) renderExposure();
  else if (identityOpen) renderIdentity();
  else if (teamOpen) renderTeam();
  else if (eventsOpen) renderEvents();
  else if (auditOpen) renderAudit();
  else if (metricsOpen) renderMetrics();
  else if (selected) { const s = incidents.find((i) => i.id === selected); if (s) renderDetail(s); else showEmpty(); }
  else showEmpty();
}

function showEmpty() {
  const all = currentSlug === "__all__";
  const name = all ? "any client" : ((institutions.find((i) => i.slug === currentSlug) || {}).name || "this client");
  const d = $("#detail");
  if (!incidents.length) {
    d.innerHTML = `<div class="empty"><div>
      <div class="eh">${all ? "No incidents across your clients" : `No incidents for ${esc(name)} yet`}</div>
      <div class="es">The queue is clear. Simulate an incoming alert to watch the process: the risk is
        assessed, the containment is held for your approval, and a sealed evidence record is produced.</div>
      <button class="btn primary" id="simulate2">⚡ Simulate incoming alert</button></div></div>`;
    const s2 = $("#simulate2"); if (s2) s2.onclick = simulate;
  } else {
    d.innerHTML = `<div class="empty"><div>
      <div class="eh">${incidents.length} incident${incidents.length === 1 ? "" : "s"} ${all ? "across your clients" : `for ${esc(name)}`}</div>
      <div class="es">Select an incident from the queue to review its decision and evidence.</div></div></div>`;
  }
}

const STATUS = {
  ingesting: ["b-approving", "RECEIVING"],
  held: ["b-held", "AWAITING APPROVAL"], approving: ["b-approving", "IN PROGRESS"],
  resolved: ["b-resolved", "CONTAINED"], denied: ["b-denied", "BLOCKED"],
  rejected: ["b-rejected", "DECLINED"], failed: ["b-denied", "FAILED"],
};
function sourceLabel(s) { return ({ crowdstrike: "CrowdStrike Falcon", generic: "Direct / webhook", "veriark-detection": "Veriark detection rule" })[s] || s || "—"; }
function detectChip(i) { return i.incident && i.incident.source === "veriark-detection" ? `<span class="dchip">⬡ detection</span>` : ""; }
// E4: mark identity-plane incidents so the identity threat surface is visible in the main triage queue.
function planeChip(i) { return i.plane === "identity" ? `<span class="dchip" style="color:#c7b3ff;border-color:rgba(150,120,255,.45);background:rgba(150,120,255,.12)">🪪 identity</span>` : ""; }
// C9: a held incident that breached SLA with no resolution is auto-escalated to on-call — surface it loudly.
function escChip(i) { return i.escalated ? `<span class="dchip esc" title="Auto-escalated: held past SLA">⬆ escalated</span>` : ""; }
// C8: a viewer has read-only access. The server enforces this; the UI just doesn't show dead action controls.
const readOnly = () => me && me.role === "viewer";

// E3: render an evidence package's hybrid signature (classical Ed25519 + post-quantum ML-DSA-65) + its
// verification. "" when unsigned (older evidence). The post-quantum chip is the gasp: this evidence can't
// be forged even by a quantum computer, and anyone can verify it offline with the published key.
function sigRow(e) {
  if (!e || !e.signatures || !e.signatures.length) return "";
  const v = e.sigVerify || {};
  const chips = e.signatures.map((s) => {
    const r = (v.results || []).find((x) => x.alg === s.alg);
    const ok = r ? r.verified : null;
    const mark = ok === true ? "✓" : ok === false ? "✗" : "·";
    const pqc = s.alg === "ml-dsa-65";
    return `<span class="sigchip ${pqc ? "pqc" : ""} ${ok === true ? "ok" : ok === false ? "bad" : "unk"}">${pqc ? "🛡 Post-quantum · ML-DSA-65" : "Ed25519"} ${mark}</span>`;
  }).join("");
  const line = v.allVerified ? "Signatures valid — authenticity is cryptographically proven, not just asserted."
    : v.anyVerified ? "Partially verified (the signing key may have rotated since)."
    : "Not verified against the currently published key (ephemeral/rotated demo key).";
  // Downgrade honesty (adversarial-review fold): PQC advertised but this evidence has no PQC signature.
  const pqcWarn = v.pqcMissing
    ? `<div class="sigwarn">⚠ No post-quantum signature on this evidence — only the classical (Ed25519) signature is present. Authenticity is not quantum-resistant here.</div>` : "";
  return `<div class="sigbox">
    <div class="siglabel">Evidence signature <span class="sighint">— hybrid classical + post-quantum, verifiable offline</span></div>
    <div class="sigchips">${chips}</div>
    ${pqcWarn}
    <div class="signote">${esc(line)} <a href="/api/evidence-keys" target="_blank" rel="noopener">published key ↗</a></div>
  </div>`;
}
function badge(st) { const [c, t] = STATUS[st] || ["b-rejected", String(st).toUpperCase()]; return `<span class="badge ${c}">${t}</span>`; }

// --- plain-language translation: never show internal tokens/codes on the glass (USER-GRADE Pillar 4) ---
const OP_LABEL = { process_stop: "Stop the malicious process", "soc.contain": "Contain the endpoint (isolate the host)" };
const opLabel = (op) => OP_LABEL[op] || (op ? String(op).replace(/[._]/g, " ") : "the recommended action"); // never assume "Contain" for an unmapped op — misrepresents the real action
const EVENT_LABEL = { alert_received: "Alert received", governance_decision: "Risk assessed, decision recorded", action_held: "Held for human approval", action_approved: "Approved by analyst", action_executed: "Containment carried out", evidence_emitted: "Evidence record sealed", qa_signoff: "Quality sign-off by a lead" };
const eventLabel = (e) => EVENT_LABEL[e] || String(e).replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
const reasonLabel = (r) => !r ? "" : /stub/i.test(r) ? "demo mode — no live governance connected" : ({ policy_rule_matched: "matched an approved response policy", policy_default_deny: "no policy permits this — blocked by default", no_active_policy: "no active policy — blocked by default" })[r] || String(r).replace(/[._]/g, " ");
const toolLabel = (v) => v === "mock-sensor" ? "simulated — no live security tool connected" : (v || "—");

function minsTo(iso) { return Math.round((new Date(iso).getTime() - Date.now()) / 60000); }
function slaChip(sla) {
  if (!sla || sla.state === "closed") return "";
  const m = minsTo(sla.dueAt);
  const txt = {
    open: `SLA: on track${m >= 0 ? ` · ${m}m left` : ""}`,
    due_soon: `SLA: due soon${m >= 0 ? ` · ${m}m left` : ""}`,
    breached: `SLA: breached${m < 0 ? ` · ${Math.abs(m)}m over` : ""}`,
    met: "SLA: met in time",
  }[sla.state] || `SLA: ${esc(sla.state)}`;
  return `<span class="sla sla-${esc(sla.state)}">${esc(txt)}</span>`;
}

// At-a-glance intel chip for the triage queue — only shown when an alert carries an adverse indicator,
// so known-malicious alerts jump out of the list. (The full breakdown is on the incident detail.)
const VERDICT_LABEL = { malicious: "Known malicious", suspicious: "Suspicious", clean: "Clean", unknown: "No intel" };
function intelChip(enr) {
  if (!enr || (enr.worst !== "malicious" && enr.worst !== "suspicious")) return "";
  const n = enr.worst === "malicious" ? enr.maliciousCount : enr.suspiciousCount;
  const sim = enr.simulated ? " (sim)" : "";
  return `<span class="iverd iv-${enr.worst}">⚑ ${n} ${enr.worst === "malicious" ? "malicious" : "suspicious"} IOC${n === 1 ? "" : "s"}${sim}</span>`;
}

// Full threat-intel card for the incident detail — the extracted indicators + their reputation. Honest:
// when the provider is simulated (no real feed wired), it says so loudly.
function intelCard(i) {
  const enr = i.enrichment;
  if (!enr) return `<div class="card"><h3>Threat intelligence</h3><div class="es" style="font-size:13px">No indicators (IPs, domains, file hashes) were found in this alert to enrich.</div></div>`;
  const rows = (enr.indicators || []).map((r) => `
    <div class="iocrow">
      <span class="iverd iv-${esc(r.verdict)}">${esc(VERDICT_LABEL[r.verdict] || r.verdict)}</span>
      <div class="iocmain"><span class="ioctype">${esc(r.typeLabel || r.type)}</span><code class="iocval">${esc(r.value)}</code>${r.private ? `<span class="iocpriv">internal</span>` : ""}</div>
      <div class="iocdetail">${esc(r.detail || "")}</div>
    </div>`).join("");
  const worstClass = enr.worst === "malicious" ? "bad" : enr.worst === "suspicious" ? "warn" : "ok";
  return `<div class="card">
    <h3>Threat intelligence ${enr.simulated ? `<span class="simbadge" title="No live threat-intel feed is connected; these verdicts are simulated for demonstration.">SIMULATED FEED</span>` : ""}</h3>
    <div class="intelsum intelsum-${worstClass}">${esc(enr.summary)}</div>
    <div class="ioclist">${rows}</div>
  </div>`;
}

function renderQueue() {
  const list = $("#list");
  if (!incidents.length) { list.innerHTML = ""; return; }
  list.innerHTML = incidents.map((i) => `
    <div class="inc ${i.id === selected ? "sel" : ""}" data-id="${i.id}" tabindex="0" role="button" aria-label="Incident ${esc(i.ref)} for ${esc(i.institution ? i.institution.name : "")}">
      <span class="sev ${esc(i.incident.severity)}" aria-hidden="true"></span>
      <div><div class="t">${esc(i.incident.summary)}</div>
        <div class="m"><b class="client">${esc(i.institution ? i.institution.name : "")}</b> · ${esc(i.ref)} · ${esc(i.incident.target)} · ${esc(i.incident.severity)}${i.assignedAnalystId ? ` · <span class="assignee">${esc(rosterById[i.assignedAnalystId] || "assigned")}</span>` : ""}</div></div>
      <div class="r">${badge(i.status)}${slaChip(i.sla)}${escChip(i)}${planeChip(i)}${detectChip(i)}${intelChip(i.enrichment)}</div>
    </div>`).join("");
  for (const el of list.querySelectorAll(".inc")) {
    const open = () => { metricsOpen = false; onboardState = null; auditOpen = false; eventsOpen = false; eventsCtx = null; teamOpen = false; identityOpen = false; exposureOpen = false; selected = el.dataset.id; renderQueue(); renderDetail(incidents.find((i) => i.id === selected)); };
    el.onclick = open;
    el.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } };
  }
}

function govCard(i) {
  const allowed = i.decision && i.decision.allowed;
  const reason = reasonLabel(i.decision ? i.decision.reason : "");
  return `<div class="card"><h3>Decision &amp; gate</h3>
    <div class="kv"><span class="l">Recommended response</span><span class="v">${esc(opLabel(i.operation))}</span></div>
    <div class="kv"><span class="l">Decision</span><span class="v"><span class="verdict ${allowed ? "v-allow" : "v-deny"}">${allowed ? "PERMITTED" : "BLOCKED"}</span>${reason ? " " + esc(reason) : ""}</span></div>
    <div class="note">Assessed by the governance engine on the same path as live enforcement — not a preview. Nothing runs until a human approves.</div></div>`;
}

function evidenceCard(i) {
  const e = i.evidence; const c = e.content; const anchored = e.anchored;
  // The chain lists the steps; anchor status is stated ONCE at the package level below. The evidence
  // package carries only a package-level `anchored` flag — a per-row ✓ would falsely imply per-event seal
  // precision and, on a partial-anchor failure, mislabel already-sealed early steps as "local".
  const chain = (c.chainOfCustody.events || []).map((ev, n) =>
    `<li><span class="n">${n + 1}</span><span>${esc(eventLabel(ev))}</span></li>`).join("");
  return `<div class="card flash"><h3>Evidence record</h3>
    <div class="kv"><span class="l">Response carried out</span><span class="v">Contained ${esc(i.action.target)} · <span class="muted">${esc(toolLabel(i.action.vendor))}</span></span></div>
    <div class="kv"><span class="l">Approved by</span><span class="v">${esc(c.approval.approver)}</span></div>
    <div style="margin-top:14px;color:var(--muted);font-size:12px;letter-spacing:.08em;text-transform:uppercase">Chain of custody</div>
    <ul class="chain">${chain}</ul>
    <div class="kv" style="margin-top:12px"><span class="l">Tamper-check (SHA-256)</span><span class="v mono">${esc(e.hash.slice(0, 32))}…</span></div>
    <div class="kv"><span class="l">Re-check</span><span class="v">${e.verified ? "Valid ✓" : "Invalid ✗"}</span></div>
    ${sigRow(e)}
    <div style="margin-top:14px">${anchored
      ? `<span class="anchored">● Sealed in the append-only ledger</span>`
      : `<span class="badge b-denied">Not sealed to the ledger — ${esc(e.anchorNote || "")}</span>`}</div>
    <div style="margin-top:14px"><a class="btn ghost" style="text-decoration:none;display:inline-block" href="/api/institutions/${esc(i.institution.slug)}/incidents/${esc(i.id)}/report.html" target="_blank" rel="noopener">📄 Open evidence report ↗</a></div></div>`;
}

// QA sign-off — the Head-of-Delivery gate. Shows the signed attestation, or the sign-off action for an
// eligible lead, or an honest waiting/why-not state. Separation of duties is enforced server-side.
function qaCard(i) {
  if (i.qa) {
    return `<div class="qa"><h3>Quality sign-off</h3>
      <div class="qa-signed">✓ QA-signed by ${esc(i.qa.reviewerName || i.qa.reviewer)} · ${esc(new Date(i.qa.at).toLocaleString())}</div>
      <div class="note" style="margin-top:10px">A lead reviewed this work product and signed off. The sign-off is recorded in the append-only ledger as an attestation — it references the evidence hash and never alters the package.</div></div>`;
  }
  const eligible = me.role === "lead" && i.approverId && me.id !== i.approverId;
  if (eligible) {
    return `<div class="qa"><h3>Quality sign-off</h3>
      <div class="note" style="margin-bottom:12px">This work product is contained and sealed but <b>not yet signed off</b>. As Head of Delivery, review it and sign off — it becomes a defensible deliverable for the client's board or auditor.</div>
      <button class="btn primary" id="qaBtn">✔ QA sign-off</button></div>`;
  }
  const why = me.role !== "lead" ? "Awaiting QA sign-off by a lead (Head of Delivery)."
    : me.id === i.approverId ? "You approved this containment — separation of duties means a different lead must QA-sign it."
    : "Awaiting QA sign-off by a lead.";
  return `<div class="qa"><h3>Quality sign-off</h3><div class="note">${esc(why)}</div></div>`;
}

// Case card — assignment + append-only activity notes (operational; never in the client report/evidence).
function caseCard(i) {
  const assigned = i.assignedAnalystId;
  // viewer: read-only — show the assignee and notes, but no assign/take controls or note composer.
  if (readOnly()) {
    return `<div class="card"><h3>Case</h3>
      <div class="kv"><span class="l">Assigned to</span><span class="v">${assigned ? esc(rosterById[assigned] || "assigned") : "Unassigned"}</span></div>
      <div class="caselabel">Activity notes</div>
      <div class="notes" id="notesList"><div class="note muted">Loading…</div></div></div>`;
  }
  const opts = `<option value="">Unassigned</option>` + roster.map((a) => {
    const name = esc(a.displayName || a.display_name || a.username);
    const you = me && a.id === me.id ? " (you)" : "";
    return `<option value="${esc(a.id)}"${a.id === assigned ? " selected" : ""}>${name}${you}</option>`;
  }).join("");
  const canTake = me && assigned !== me.id;
  return `<div class="card"><h3>Case</h3>
    <div class="kv"><span class="l">Assigned to</span><span class="v casev">
      <select id="assignSel" aria-label="Assign this case">${opts}</select>
      ${canTake ? `<button class="btn" id="takeCase" type="button">Take</button>` : ``}</span></div>
    <div class="caselabel">Activity notes</div>
    <div class="notes" id="notesList"><div class="note muted">Loading…</div></div>
    <form id="noteForm">
      <textarea id="noteBody" rows="2" placeholder="Add an investigation note…" aria-label="New note"></textarea>
      <button class="btn primary" id="addNote" type="submit">Add note</button>
    </form></div>`;
}

async function loadNotes(i) {
  const el = $("#notesList"); if (!el) return;
  const d = (await api("GET", `/api/institutions/${i.institution.slug}/incidents/${i.id}/notes`)).body;
  const notes = d.notes || [];
  el.innerHTML = notes.length
    ? notes.map((n) => `<div class="note"><div class="nmeta">${esc(n.author_name)} · ${esc(new Date(n.created_at).toLocaleString())}</div><div class="nbody">${esc(n.body)}</div></div>`).join("")
    : `<div class="note muted">No notes yet — add the first investigation note.</div>`;
}

function renderDetail(i) {
  if (!i) return showEmpty();
  i.institution = i.institution || { slug: currentSlug, name: "" }; // defensive: all actions/links deref i.institution.slug
  const d = $("#detail");
  let action = "";
  if (i.status === "held") {
    const allowed = canApprove(me.role, i.incident.severity);
    const controls = readOnly()
      ? `<div class="gatenote">Your role is <b>viewer</b> — read-only access. You can review this incident but cannot approve or decline it.</div>`
      : allowed
      ? `<div class="actions"><button class="btn primary" id="approve">✔ Approve containment</button><button class="btn danger" id="reject">Decline — take no action</button></div>`
      : `<div class="gatenote">Approving a <b>${esc(i.incident.severity)}</b> containment requires a <b>${esc(minRoleFor(i.incident.severity))}</b> — your role is <b>${esc(me.role)}</b>. The incident stays held for a higher-level analyst. You can still decline.</div>
         <div class="actions"><button class="btn danger" id="reject">Decline — take no action</button></div>`;
    action = `<div class="hold"><div class="big"><span class="pulse" aria-hidden="true"></span> Awaiting human authorization</div>
      <div class="note" style="margin-top:8px">This containment is consequential. It was assessed as permitted, but <b>nothing has run</b> — an analyst must approve first. The approval is recorded in the ledger <b>before</b> the action executes.</div>
      ${controls}</div>`;
  } else if (i.status === "approving") {
    action = `<div class="card"><h3>In progress</h3><div>Approval recorded — containment is running and the evidence record is being sealed.</div></div>`;
  } else if (i.status === "resolved") {
    action = evidenceCard(i) + qaCard(i);
  } else if (i.status === "denied") {
    action = `<div class="card"><h3>Blocked by governance</h3><div>Governance <b>blocked</b> this action — the asset was not touched. The incident is recorded.</div></div>`;
  } else if (i.status === "rejected") {
    action = `<div class="card"><h3>Declined by analyst</h3><div>The analyst declined the containment. No action taken; the decision is recorded.</div></div>`;
  } else if (i.status === "failed") {
    action = `<div class="card"><h3>Action failed — not sealed</h3><div class="mono">${esc(i.evidence ? i.evidence.anchorNote : "")}</div></div>`;
  }

  d.innerHTML = `
    <div class="card"><h3>Incident ${esc(i.ref)} ${badge(i.status)} ${slaChip(i.sla)} ${escChip(i)}</h3>
      <div class="kv"><span class="l">Detection</span><span class="v">${esc(i.incident.rule)}</span></div>
      <div class="kv"><span class="l">Affected asset</span><span class="v">${esc(i.incident.target)} (${esc(i.incident.severity)})</span></div>
      <div class="kv"><span class="l">Summary</span><span class="v">${esc(i.incident.summary)}</span></div>
      <div class="kv"><span class="l">Sources</span><span class="v">${(i.incident.sources || []).map(esc).join(" · ")}</span></div>
      <div class="kv"><span class="l">Intake source</span><span class="v">${esc(sourceLabel(i.incident.source))}${i.incident.externalId ? ` · <span class="mono">${esc(i.incident.externalId)}</span>` : ""}</span></div>
      <div class="alertline" id="alertLine"></div>
      ${i.incident.source === "veriark-detection" ? `<div style="margin-top:10px"><button class="btn sm" id="pivotEvents">🔎 View triggering events →</button></div>` : ""}
    </div>
    ${intelCard(i)}
    ${govCard(i)}
    <div id="investigateSection"></div>
    ${action}
    <div id="pbSection"></div>
    ${caseCard(i)}`;

  const ap = $("#approve");
  if (ap) ap.onclick = async () => {
    ap.disabled = true; ap.textContent = "Recording approval…";
    const r = await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/approve`);
    await refresh();
    if (r.body.error) showError(`Could not complete: ${r.body.error}`);
  };
  const rj = $("#reject");
  if (rj) rj.onclick = async () => { await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/reject`); await refresh(); };
  const qb = $("#qaBtn");
  if (qb) qb.onclick = async () => {
    qb.disabled = true; qb.textContent = "Signing off…";
    const r = await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/qa`);
    await refresh();
    if (r.body.error) showError(`QA sign-off failed: ${r.body.error}`);
  };
  // case management: assignment + append-only notes
  const asel = $("#assignSel");
  if (asel) asel.onchange = async () => {
    await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/assign`, { analystId: asel.value || null });
    await refresh();
  };
  const take = $("#takeCase");
  if (take) take.onclick = async () => {
    await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/assign`, { analystId: me.id });
    await refresh();
  };
  const nf = $("#noteForm");
  if (nf) nf.onsubmit = async (e) => {
    e.preventDefault();
    const ta = $("#noteBody"); const text = ta.value.trim();
    if (!text) return;
    const btn = $("#addNote"); btn.disabled = true;
    const r = await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/notes`, { body: text });
    if (r.body.note) { ta.value = ""; await loadNotes(i); } else if (r.body.error) showError(r.body.error);
    btn.disabled = false;
  };
  const pe = $("#pivotEvents");
  if (pe) pe.onclick = () => openTriggeringEvents(i);
  loadNotes(i);
  loadAlerts(i);
  loadPlaybooks(i);
  loadInvestigations(i);
}

// ---- B7: governed agentic SOC — the AI investigation panel (watchable; AI recommends, human decides) ----
// Human meaning for each disposition (never render the raw enum) + its intent color.
const DISPO = {
  contain: { label: "Recommends containment", cls: "d-contain", hint: "The AI judges this a real threat — review and approve the containment above, or decline." },
  monitor: { label: "Recommends monitoring", cls: "d-monitor", hint: "Not enough to contain. Keep watching; revisit if the signal recurs." },
  dismiss_false_positive: { label: "Likely a false positive", cls: "d-dismiss", hint: "The AI found no real threat. You can decline containment with context." },
  run_playbook: { label: "Recommends a playbook", cls: "d-playbook", hint: "A codified response playbook fits this incident — run it from the playbooks below." },
  inconclusive: { label: "Inconclusive", cls: "d-inconclusive", hint: "The AI could not reach a confident verdict. Investigate manually." },
};
const TOOL_LABEL = {
  get_enrichment: "Checked threat intelligence", get_triggering_events: "Reviewed the triggering events",
  search_events: "Searched the event store", find_related_incidents: "Looked for related incidents",
  get_case_notes: "Read the analyst notes",
};
const confBand = (c) => c >= 0.75 ? "high" : c >= 0.5 ? "moderate" : c > 0 ? "low" : "none";

async function loadInvestigations(i) {
  const el = $("#investigateSection"); if (!el) return;
  const d = (await api("GET", `/api/institutions/${i.institution.slug}/incidents/${i.id}/investigations`)).body;
  renderInvestigate(i, d.investigations || [], { agentLive: d.agentLive, reasoner: d.reasoner });
}

function reasonerLabelHuman(reasoner, agentLive) {
  // Honest framing (USER-GRADE Pillar 5): say plainly whether a real model ran or the simulated analyst did.
  if (!reasoner || reasoner === "stub") return { text: "Simulated analyst — no live model connected", live: false };
  return { text: `Live AI analyst (${esc(reasoner.replace(/^anthropic:/, ""))})`, live: true };
}

function renderInvestigate(i, runs, meta) {
  const el = $("#investigateSection"); if (!el) return;
  const latest = runs[0] || null;
  const rl = reasonerLabelHuman(meta.reasoner, meta.agentLive);
  const canRun = !readOnly();

  // Header + run control. Orientation (Pillar 1): one line on what this is + the sovereignty frame.
  const runBtn = canRun
    ? `<button class="btn primary" id="runInvestigate">🤖 ${latest ? "Re-investigate" : "Investigate with AI"}</button>`
    : `<span class="muted" style="font-size:12px">Read-only — ask a responder to run an AI investigation.</span>`;
  const head = `<div class="card agentcard"><div class="agenthead">
      <div><h3>AI investigation</h3>
      <div class="agentsub">A governed AI analyst investigates this incident <b>read-only</b> — it recommends, <b>you decide</b>. Every source it reads is recorded and its reasoning is sealed to the ledger. It cannot act.</div></div>
      <div class="agentctl">${runBtn}</div></div>
      <div class="reasonerline ${rl.live ? "live" : "sim"}">${rl.live ? "●" : "○"} ${esc(rl.text)}</div>
      <div id="investBody">${latest ? investigationBody(latest) : investigationEmpty()}</div>
      ${runs.length > 1 ? `<div class="agentprior">${runs.length - 1} earlier investigation${runs.length - 1 === 1 ? "" : "s"} on record</div>` : ""}
    </div>`;
  el.innerHTML = head;

  const btn = $("#runInvestigate");
  if (btn) btn.onclick = async () => {
    btn.disabled = true;
    runningState();
    const r = await api("POST", `/api/institutions/${i.institution.slug}/incidents/${i.id}/investigations`);
    if (r.status === 201 && r.body.investigation) {
      await playInvestigation(r.body.investigation);   // the gasp: replay the AI's real steps, then the verdict
      loadInvestigations(i);                            // settle to the persisted view
    } else {
      $("#investBody").innerHTML = `<div class="gatenote">${esc(r.body.error || "Investigation could not run.")}</div>`;
      btn.disabled = false;
    }
  };
}

// Guided empty state (Pillar 6): orient + the single action, never a blank.
function investigationEmpty() {
  return `<div class="investempty">
    <div class="ie-ic">🧭</div>
    <div>No AI investigation yet. Run one to get a recorded, governed triage assessment — what happened, how confident, and a recommended disposition you can act on.</div>
  </div>`;
}

function runningState() {
  const b = $("#investBody"); if (!b) return;
  b.innerHTML = `<div class="investrun"><span class="spin" aria-hidden="true"></span> <span>AI analyst investigating — reading the evidence under governance…</span></div>`;
}

// Show-don't-narrate: reveal the agent's ACTUAL recorded reads one by one, then land the verdict.
async function playInvestigation(inv) {
  const b = $("#investBody"); if (!b) return;
  const steps = inv.toolCalls || [];
  b.innerHTML = `<div class="investsteps" id="investSteps"></div>`;
  const host = $("#investSteps");
  for (const s of steps) {
    const line = document.createElement("div");
    line.className = "stepline";
    line.innerHTML = `<span class="st-ic">🔎</span><span class="st-l">${esc(TOOL_LABEL[s.tool] || s.tool)}</span><span class="st-r">${esc(s.resultSummary || "")}</span>`;
    host.appendChild(line);
    requestAnimationFrame(() => line.classList.add("in"));
    await new Promise((r) => setTimeout(r, prefersReducedMotion() ? 0 : 420));
  }
  await new Promise((r) => setTimeout(r, prefersReducedMotion() ? 0 : 260));
  b.innerHTML = investigationBody(inv, { flash: true });
}

function prefersReducedMotion() { return window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches; }

function investigationBody(inv, { flash = false } = {}) {
  const a = inv.assessment || {};
  const dispo = DISPO[a.disposition] || DISPO.inconclusive;
  const c = inv.confidence == null ? 0 : inv.confidence;
  const pct = Math.round(c * 100);
  const band = confBand(c);
  const seal = inv.evidence && inv.evidence.anchored
    ? `<span class="sealed">🔒 Reasoning sealed to the ledger · <span class="mono">${esc((inv.evidence.hash || "").slice(0, 16))}…</span></span>`
    : `<span class="notsealed">Not sealed — ${esc(inv.evidence?.anchorNote || "no live ledger")}</span>`;
  const steps = (inv.toolCalls || []).map((s) =>
    `<li><span class="st-ic">🔎</span><span class="st-l">${esc(TOOL_LABEL[s.tool] || s.tool)}</span><span class="st-r">${esc(s.resultSummary || "")}</span></li>`).join("");
  const timeline = (a.timeline || []).length
    ? `<div class="invsub">Timeline</div><ul class="invtl">${a.timeline.map((t) => `<li>${esc(t)}</li>`).join("")}</ul>` : "";
  const scopeBits = [...(a.scope?.assets || []).map((x) => `<span class="scopetag asset">${esc(x)}</span>`), ...(a.scope?.entities || []).map((x) => `<span class="scopetag ent">${esc(x)}</span>`)].join("");
  const scope = scopeBits ? `<div class="invsub">Scope</div><div class="scoperow">${scopeBits}</div>` : "";

  return `<div class="investverdict ${flash ? "flash" : ""}">
    <div class="verdicttop">
      <span class="dispo ${dispo.cls}">${esc(dispo.label)}</span>
      <div class="confwrap" title="How confident the AI is in this verdict">
        <div class="confbar conf-${band}"><span style="width:${pct}%"></span></div>
        <span class="conflbl">${pct}% confidence · ${band}</span>
      </div>
    </div>
    <div class="verdictsum">${esc(a.summary || "")}</div>
    <div class="invsub">What the AI examined <span class="invsubnote">— every source recorded</span></div>
    <ul class="invsteps">${steps || `<li class="muted">No sources were read.</li>`}</ul>
    ${timeline}
    ${scope}
    <div class="invsub">Reasoning</div>
    <div class="invrationale">${esc(a.rationale || "")}</div>
    <div class="sovereign">
      <div class="sov-ic">⚖️</div>
      <div><b>This is a recommendation — nothing has run.</b> ${esc(dispo.hint)} The AI is read-only; it cannot contain, isolate, or act. You stay the decision-maker.</div>
    </div>
    ${sigRow(inv.evidence)}
    <div class="invfoot">${seal}</div>
  </div>`;
}

// ---- governed response playbooks (SOAR) on the incident detail ----
const PB_STEP_ICON = { pending: "○", held: "◆", approving: "…", done: "✓", denied: "⛔", failed: "✗", skipped: "—" };
async function loadPlaybooks(i) {
  const el = $("#pbSection"); if (!el) return;
  const slug = i.institution.slug;
  const [runsR, catR] = await Promise.all([
    api("GET", `/api/institutions/${slug}/incidents/${i.id}/playbook-runs`),
    api("GET", "/api/playbooks"),
  ]);
  renderPlaybooks(i, (runsR.body && runsR.body.runs) || [], (catR.body && catR.body.playbooks) || []);
}

function pbStepRow(i, run, s) {
  const sev = i.incident.severity;
  const eligible = canApprove(me.role, sev);
  let right = "";
  if (s.status === "held") {
    right = readOnly()
      ? `<div class="pbgate">Held — read-only (viewer)</div>`
      : eligible
      ? `<div class="pbacts"><button class="btn primary sm" data-approve="${s.id}">Approve</button><button class="btn sm" data-skip="${s.id}">Skip</button></div>`
      : `<div class="pbgate">Needs a ${esc(minRoleFor(sev))} to approve · <button class="btn sm" data-skip="${s.id}">Skip</button></div>`;
  } else if (s.status === "done") {
    right = `<div class="pbev">${s.approval ? `by ${esc(s.approval.approver)}` : ""}${s.evidence ? ` · <span class="${s.evidence.anchored ? "s-ok" : "s-bad"}">evidence ${esc((s.evidence.hash || "").slice(0, 10))}…${s.evidence.anchored ? " ✓ anchored" : " ⚠ not anchored"}</span>` : ""}</div>`;
  } else if (s.status === "denied") {
    right = `<div class="pbev s-bad">denied by governance${s.detail ? ` · ${esc(s.detail)}` : ""}</div>`;
  } else if (s.status === "failed") {
    right = `<div class="pbev s-bad">failed${s.detail ? ` · ${esc(s.detail)}` : ""}</div>`;
  } else if (s.status === "skipped") {
    right = `<div class="pbev">${esc(s.detail || "skipped")}</div>`;
  } else if (s.status === "pending") {
    right = `<div class="pbev">queued</div>`;
  } else if (s.status === "approving") {
    right = `<div class="pbev">running…</div>`;
  }
  return `<div class="pbstep pb-${s.status}">
    <span class="pbicon">${PB_STEP_ICON[s.status] || "•"}</span>
    <div class="pbmain"><div class="pbtitle">${esc(s.title)}${s.autoSafe ? ` <span class="pbauto">auto · read-only</span>` : ""}</div>
      ${s.decision && s.decision.reason ? `<div class="pbreason">${esc(s.decision.reason)}</div>` : ""}</div>
    ${right}
  </div>`;
}

function renderPlaybooks(i, runs, catalogue) {
  const el = $("#pbSection"); if (!el) return;
  const slug = i.institution.slug;
  const runsHtml = runs.map((run) => {
    const statusCls = run.status === "completed" ? "s-ok" : run.status === "aborted" ? "s-bad" : "s-held";
    const done = run.steps.filter((s) => s.status === "done").length;
    return `<div class="pbrun">
      <div class="pbrunhead"><b>${esc(run.playbookName)}</b> <span class="pbrunstat ${statusCls}">${esc(run.status)}</span>
        <span class="pbrunmeta">${done}/${run.steps.length} executed${run.createdBy ? ` · started by ${esc(run.createdBy)}` : ""}</span>
        ${run.status === "running" ? `<button class="btn sm ghost" data-abort="${run.id}" style="margin-left:auto">Abort</button>` : ""}</div>
      <div class="pbsteps">${run.steps.map((s) => pbStepRow(i, run, s)).join("")}</div>
    </div>`;
  }).join("");
  const picker = `<div class="pbpick">
      <select id="pbSelect">${catalogue.map((p) => `<option value="${esc(p.key)}">${esc(p.name)} — ${p.consequentialSteps} gated step${p.consequentialSteps === 1 ? "" : "s"}</option>`).join("")}</select>
      <button class="btn primary" id="pbStart">Run playbook</button><span class="wizmsg" id="pbMsg"></span>
    </div>`;
  el.innerHTML = `<div class="card">
    <h3>Governed response playbook</h3>
    <div class="es" style="font-size:12.5px;margin-bottom:12px">A playbook runs as a sequence of steps — each consequential step is governed, approved by a human (by role), executed, and sealed as its own evidence. Read-only steps run automatically.</div>
    ${runsHtml}
    ${runs.some((r) => r.status === "running") ? "" : picker}
  </div>`;

  const start = $("#pbStart");
  if (start) start.onclick = async () => {
    const key = $("#pbSelect").value; const msg = $("#pbMsg");
    msg.textContent = "Starting…"; start.disabled = true;
    const r = await api("POST", `/api/institutions/${slug}/incidents/${i.id}/playbook`, { playbookKey: key });
    if (r.status >= 400) { start.disabled = false; msg.textContent = (r.body && r.body.error) || `error ${r.status}`; msg.className = "wizmsg bad"; return; }
    await loadPlaybooks(i);
  };
  for (const btn of el.querySelectorAll("[data-approve]")) btn.onclick = () => pbStepAction(i, "approve", btn.dataset.approve);
  for (const btn of el.querySelectorAll("[data-skip]")) btn.onclick = () => pbStepAction(i, "skip", btn.dataset.skip);
  for (const btn of el.querySelectorAll("[data-abort]")) btn.onclick = async () => {
    await api("POST", `/api/institutions/${slug}/playbook-runs/${btn.dataset.abort}/abort`); await loadPlaybooks(i);
  };
}

async function pbStepAction(i, kind, stepId) {
  const slug = i.institution.slug;
  const body = kind === "skip" ? { reason: "" } : undefined;
  const r = await api("POST", `/api/institutions/${slug}/playbook-steps/${stepId}/${kind}`, body);
  if (r.body && r.body.error) showError(r.body.error);
  await loadPlaybooks(i);
}

// Notifications fired for this incident (new-incident + SLA triggers), newest delivery state per channel.
async function loadAlerts(i) {
  const line = $("#alertLine");
  if (!line) return;
  const r = await api("GET", `/api/institutions/${i.institution.slug}/incidents/${i.id}/alerts`);
  const alerts = (r.body && r.body.alerts) || [];
  if (!alerts.length) { line.innerHTML = `<span class="skip">No alerts fired for this incident.</span>`; return; }
  const label = { new_incident: "New-incident", sla_due_soon: "SLA due-soon", sla_breached: "SLA breach" };
  const cls = (s) => s === "sent" ? "ok" : s === "failed" ? "bad" : "skip";
  const mark = (s) => s === "sent" ? "✓" : s === "failed" ? "— failed" : "· skipped";
  line.innerHTML = `<span class="l" style="color:var(--faint)">Notifications:</span>` + alerts.map((a) =>
    `<span class="${cls(a.status)}">${esc(label[a.trigger] || a.trigger)} → ${esc(a.channel)} ${mark(a.status)}</span>`).join("");
}

function showError(msg) {
  const d = $("#detail");
  const bar = document.createElement("div");
  bar.className = "inlineerr";
  bar.textContent = msg;
  d.prepend(bar);
}

async function simulate() {
  const slug = currentSlug === "__all__" ? (institutions[0] && institutions[0].slug) : currentSlug;
  if (!slug) return;
  const r = await api("POST", `/api/institutions/${slug}/incidents`);
  if (r.body.incident) { selected = r.body.incident.id; await refresh(); }
  else if (r.body.error) showError(r.body.error);
}

// A4 demo: post a burst of raw auth-failure events so the SOC's brute-force rule fires and raises its OWN
// incident (a detection, not a relayed alert). Shows the SOC generating a finding.
async function simulateAttack() {
  const slug = currentSlug === "__all__" ? (institutions[0] && institutions[0].slug) : currentSlug;
  if (!slug) return;
  const r = await api("POST", `/api/institutions/${slug}/simulate-attack`);
  if (r.body && r.body.detections && r.body.detections.length) { metricsOpen = false; onboardState = null; auditOpen = false; selected = null; await refresh(); }
  else if (r.body && r.body.error) showError(r.body.error);
  else { await refresh(); showError(`Ingested ${r.body ? r.body.ingested : 0} events — threshold not crossed (no detection raised)`); }
}

function fmtDur(s) {
  if (s == null || isNaN(s)) return "—";
  s = Math.max(0, Math.round(Number(s)));
  if (s < 60) return `${s}s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m`;
  const h = Math.floor(m / 60), rm = m % 60;
  if (h < 24) return rm ? `${h}h ${rm}m` : `${h}h`;
  const d = Math.floor(h / 24), rh = h % 24;
  return rh ? `${d}d ${rh}h` : `${d}d`;
}

// SLA/metrics dashboard — aggregated over ALL incidents for the current scope (all clients, or one).
async function renderMetrics() {
  const el = $("#detail");
  el.innerHTML = `<div class="empty"><div class="eh">Loading metrics…</div></div>`;
  const q = currentSlug === "__all__" ? "" : `?slug=${encodeURIComponent(currentSlug)}`;
  const body = (await api("GET", `/api/metrics${q}`)).body;
  const detRules = ((await api("GET", "/api/detection-rules")).body || {}).rules || [];
  const c = (body.metrics && body.metrics.counts) || {};
  const mt = (body.metrics && body.metrics.mttr) || {};
  const win = body.slaWindows || {};
  const contracted = Boolean(body.slaContracted);
  const single = currentSlug !== "__all__";
  const isLead = (me && me.role === "lead");
  // Alerting config is lead-only + per-client, so only fetch it when we'll render the editor.
  const eng = (single && isLead) ? (await api("GET", `/api/institutions/${encodeURIComponent(currentSlug)}/engagement`)).body.engagement : null;
  const cfg = (single && isLead) ? (await api("GET", "/api/config")).body : {};
  // Posture reports are per-client (any operator may generate/view).
  const postReports = single ? (((await api("GET", `/api/institutions/${encodeURIComponent(currentSlug)}/posture-reports`)).body || {}).reports || []) : [];
  const scope = currentSlug === "__all__" ? "All clients" : ((institutions.find((i) => i.slug === currentSlug) || {}).name || currentSlug);
  const concluded = (c.sla_met || 0) + (c.sla_breached || 0);
  const pct = concluded ? Math.round((c.sla_met / concluded) * 100) : null;
  const slaLabel = single
    ? (contracted ? "Contracted SLA for this client" : "SLA windows (default — not yet contracted for this client)")
    : "Default SLA windows (contracted per client under each engagement)";
  const slaTail = contracted
    ? "These are the response deadlines agreed with this client."
    : "Defaults apply until a window is contracted for the engagement.";
  const editor = (single && isLead) ? `
    <form id="slaForm" class="slaform">
      <div class="slaformhead">${contracted ? "Edit" : "Set"} contracted SLA — minutes to respond, by severity</div>
      <div class="slainputs">
        ${["critical", "high", "medium", "low"].map((s) => `<label class="slai">${s}<input type="number" min="1" max="10080" step="1" id="sla-${s}" value="${esc(win[s] ?? "")}"></label>`).join("")}
      </div>
      <div class="slaactions">
        <button class="btn primary" type="submit">Save contracted SLA</button>
        ${contracted ? `<button class="btn" type="button" id="slaReset">Reset to defaults</button>` : ``}
        <span class="slamsg" id="slaMsg"></span>
      </div>
      <div class="slahint">Applies to incidents ingested after saving — open incidents keep the deadline they were created under. Only a lead (Head of Delivery) can change contracted terms.</div>
    </form>` : ``;
  const webhook = (eng && eng.alert_webhook_url) || "";
  const alertEditor = (single && isLead) ? `
    <form id="alertForm" class="slaform">
      <div class="slaformhead">Alerting — notify on new incidents awaiting approval & SLA breaches</div>
      <div class="slahint">Operator channel (Veriark team): <b>${cfg.operatorAlertConfigured ? "configured ✓" : "not configured"}</b>${cfg.operatorAlertConfigured ? "" : " — set <code>SOC_OPERATOR_ALERT_WEBHOOK</code> in the environment"}. The client channel below is optional — it posts a short notice (incident ref, severity, a link; never the evidence) to this client's own endpoint: ntfy, a Slack incoming webhook, or any URL that accepts a POST.</div>
      <div class="slainputs">
        <label class="slai alertwide">client alert webhook URL<input type="url" id="alertUrl" placeholder="https://…  (blank = operator channel only)" value="${esc(webhook)}"></label>
      </div>
      <div class="slaactions">
        <button class="btn primary" type="submit">Save alert channel</button>
        ${webhook ? `<button class="btn" type="button" id="alertClear">Remove client channel</button>` : ``}
        <span class="slamsg" id="alertMsg"></span>
      </div>
    </form>` : ``;
  // Posture reports (D5) — single-client only.
  const fmtDS = (t) => new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
  const postRows = postReports.length ? postReports.map((r) => `
      <tr><td>${esc(fmtDS(r.periodStart))} – ${esc(fmtDS(r.periodEnd))}</td>
        <td>${esc(r.cadence === "on_demand" ? "on demand" : r.cadence)}</td>
        <td>${r.anchored ? `<span class="s-ok">✓ sealed</span>` : `<span class="s-bad">⚠ local</span>`}</td>
        <td>${esc(r.generatedBy || "—")}</td>
        <td><a class="btn sm" href="/api/institutions/${esc(currentSlug)}/posture-reports/${esc(r.id)}.html" target="_blank" rel="noopener">Open ↗</a></td></tr>`).join("")
    : `<tr><td colspan="5" style="color:var(--faint);padding:14px">No posture reports yet — generate one.</td></tr>`;
  const cadenceSel = isLead ? `<label class="postcad">Auto-generate <select id="postCadence">${["off", "weekly", "monthly"].map((v) => `<option value="${v}"${eng && eng.report_cadence === v ? " selected" : ""}>${v}</option>`).join("")}</select></label>` : "";
  const postureCard = single ? `<div class="postcard">
    <div class="mlabel">Posture reports <span class="mhint">periodic, verifiable, client-facing deliverable</span></div>
    <div class="postgen">
      <select id="postDays"><option value="7">Last 7 days</option><option value="30" selected>Last 30 days</option><option value="90">Last 90 days</option></select>
      <button class="btn primary" id="postGen">Generate report</button>${cadenceSel}<span class="wizmsg" id="postMsg"></span>
    </div>
    <table class="audtable" style="margin-top:12px"><thead><tr><th>Period</th><th>Cadence</th><th>Integrity</th><th>By</th><th></th></tr></thead><tbody>${postRows}</tbody></table>
    <div class="audnote" style="margin-top:8px">Each report aggregates this client's real posture over the window and is sealed as a recomputable hash anchored to Raptor — a tamper-evident artifact the client can open in their portal.</div>
  </div>` : ``;
  el.innerHTML = `<div class="metrics">
    <div class="mhead">Operational metrics — ${esc(scope)}</div>
    <div class="mgrid">
      <div class="mcard">
        <div class="mlabel">SLA compliance</div>
        <div class="mbig ${pct === null ? "" : pct >= 90 ? "good" : pct >= 75 ? "warn" : "bad"}">${pct === null ? "—" : pct + "%"}</div>
        <div class="msub">${c.sla_met || 0} met · ${c.sla_breached || 0} breached${concluded ? "" : " · no concluded incidents yet"}</div>
        ${c.open_breaching ? `<div class="mflag">⚠ ${c.open_breaching} open incident${c.open_breaching === 1 ? "" : "s"} past SLA right now</div>` : ``}
      </div>
      <div class="mcard">
        <div class="mlabel">Time to respond <span class="mhint">alert detected → analyst-approved containment</span></div>
        <div class="mbig">${fmtDur(mt.median_s)}</div>
        <div class="msub">median · mean ${fmtDur(mt.mean_s)} · over ${mt.n || 0} contained</div>
      </div>
      <div class="mcard mcard-wide">
        <div class="mlabel">Caseload</div>
        <div class="mstats">
          <span><b>${c.total || 0}</b> total</span>
          <span class="s-held"><b>${c.awaiting || 0}</b> awaiting approval</span>
          <span><b>${c.in_progress || 0}</b> in progress</span>
          <span class="s-ok"><b>${c.contained || 0}</b> contained</span>
          <span><b>${c.declined || 0}</b> declined</span>
          <span><b>${c.blocked || 0}</b> blocked</span>
          ${c.failed ? `<span class="s-bad"><b>${c.failed}</b> failed</span>` : ``}
        </div>
      </div>
    </div>
    <div class="detcov">
      <div class="mlabel">Detection coverage <span class="mhint">correlation rules the SOC runs on its own events</span></div>
      <div class="detgrid">${detRules.map((r) => `<div class="detrule"><div class="detname">${esc(r.name)} <span class="sev-${esc(r.severity)}">${esc(r.severity)}</span></div><div class="detdesc">${esc(r.description)}</div><div class="detmeta">${esc(r.eventType)} · threshold ${esc(r.threshold)} / ${esc(r.windowMin)} min</div></div>`).join("")}</div>
      <div class="audnote" style="margin-top:8px">These are deterministic threshold rules — not ML/AI detection. When a rule fires it raises a governed incident (labeled “Veriark detection rule”) that flows through the same enrichment, approval, and evidence pipeline as any alert.</div>
    </div>
    <div class="mnote"><b>${esc(slaLabel)}:</b> critical ${esc(win.critical ?? 15)}m · high ${esc(win.high ?? 60)}m · medium ${esc(win.medium ?? 240)}m · low ${esc(win.low ?? 1440)}m. ${esc(slaTail)} Time to respond is measured from alert detection, not breach start — we don't report a fabricated "mean time to detect."</div>
    ${editor}
    ${alertEditor}
    ${postureCard}
  </div>`;

  const postGen = $("#postGen");
  if (postGen) postGen.onclick = async () => {
    const msg = $("#postMsg"); msg.textContent = "Generating…"; msg.className = "wizmsg"; postGen.disabled = true;
    const r = await api("POST", `/api/institutions/${encodeURIComponent(currentSlug)}/posture-reports`, { periodDays: Number($("#postDays").value) });
    if (r.status >= 400) { postGen.disabled = false; msg.textContent = (r.body && r.body.error) || `error ${r.status}`; msg.className = "wizmsg bad"; return; }
    await renderMetrics();
    if (r.body && r.body.report) window.open(`/api/institutions/${encodeURIComponent(currentSlug)}/posture-reports/${r.body.report.id}.html`, "_blank", "noopener");
  };
  const postCad = $("#postCadence");
  if (postCad) postCad.onchange = async () => {
    const r = await api("POST", `/api/institutions/${encodeURIComponent(currentSlug)}/engagement`, { reportCadence: postCad.value });
    if (r.status >= 400) showError((r.body && r.body.error) || "could not set cadence");
  };

  const aform = $("#alertForm");
  if (aform) {
    const amsg = $("#alertMsg");
    const asave = async (alertWebhookUrl) => {
      amsg.textContent = "Saving…"; amsg.className = "slamsg";
      const r = await api("POST", `/api/institutions/${encodeURIComponent(currentSlug)}/engagement`, { alertWebhookUrl });
      if (r.status >= 400) { amsg.textContent = (r.body && r.body.error) || `error ${r.status}`; amsg.className = "slamsg bad"; return; }
      await renderMetrics();
    };
    aform.onsubmit = (e) => { e.preventDefault(); asave($("#alertUrl").value.trim()); };
    const aclr = $("#alertClear");
    if (aclr) aclr.onclick = () => asave(null); // explicit clear → operator-only
  }

  const form = $("#slaForm");
  if (form) {
    const msg = $("#slaMsg");
    const save = async (slaWindows) => {
      msg.textContent = "Saving…"; msg.className = "slamsg";
      const r = await api("POST", `/api/institutions/${encodeURIComponent(currentSlug)}/engagement`, { slaWindows });
      if (r.status >= 400) { msg.textContent = (r.body && r.body.error) || `error ${r.status}`; msg.className = "slamsg bad"; return; }
      await renderMetrics(); // reflect the new contracted windows
    };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const w = {};
      for (const s of ["critical", "high", "medium", "low"]) {
        const raw = $(`#sla-${s}`).value.trim();
        if (raw === "") continue; // blank → leave that severity on default
        const n = Number(raw);
        if (!Number.isInteger(n) || n < 1 || n > 10080) { msg.textContent = `${s}: enter an integer 1–10080 minutes`; msg.className = "slamsg bad"; return; }
        w[s] = n;
      }
      if (!Object.keys(w).length) { msg.textContent = "enter at least one window (or Reset to defaults)"; msg.className = "slamsg bad"; return; }
      await save(w);
    };
    const reset = $("#slaReset");
    if (reset) reset.onclick = () => save(null); // null clears overrides → back to build-time defaults
  }
}

// ---- Client onboarding wizard (lead only) ----
const slugify = (s) => String(s).toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 60);
function wireCopy(btnId, text) {
  const b = $("#" + btnId); if (!b) return;
  b.onclick = async () => { try { await navigator.clipboard.writeText(text); const t = b.textContent; b.textContent = "Copied ✓"; setTimeout(() => { b.textContent = t; }, 1500); } catch { b.textContent = "Copy failed — select manually"; } };
}

function renderOnboard(reset) {
  metricsOpen = false; selected = null; renderQueue();
  if (reset || !onboardState) onboardState = { step: 1, slug: null, name: null, ingestToken: null, clientUser: null, testDone: false };
  const S = onboardState;
  const el = $("#detail");
  const steps = ["Client", "Credentials", "Engagement", "Login", "Go live"];
  const prog = steps.map((_, ix) => `<i class="${ix + 1 < S.step ? "done" : ix + 1 === S.step ? "now" : ""}"></i>`).join("");
  const head = (title, orient) => `
    <div class="wizhead"><h3>${esc(title)}</h3><span class="wizstep">Step ${S.step} of ${steps.length}</span></div>
    <div class="wizorient">${orient}</div>
    <div class="wizprog">${prog}</div>`;
  let card = "";

  if (S.step === 1) {
    card = head("Onboard a client", "Stand up a new client on the SOC in one pass — you'll get an ingest credential, set the engagement terms, create the client's login, and send a first test alert to confirm the pipeline is live.") + `
      <div class="wizcard">
        <div class="wizrow"><label for="obName">Client name</label><input id="obName" placeholder="Accra Trust Bank" autocomplete="off"><div class="hint">Shown to analysts and on the client's reports.</div></div>
        <div class="wizrow"><label for="obSlug">URL slug</label><input id="obSlug" placeholder="accra-trust-bank" autocomplete="off"><div class="hint">Lowercase; used in links and the ingest endpoint. Auto-filled from the name — edit if needed.</div></div>
        <div class="wizactions"><button class="btn primary" id="obCreate">Create client tenant</button><button class="btn" id="obCancel">Cancel</button><span class="wizmsg" id="obMsg"></span></div>
      </div>`;
  } else if (S.step === 2) {
    const ingestUrl = `${location.origin}/api/institutions/${S.slug}/ingest`;
    const curl = `curl -X POST ${ingestUrl} \\\n  -H "x-veriark-ingest-token: ${S.ingestToken}" \\\n  -H "content-type: application/json" \\\n  -d '{"id":"alert-1","severity":"high","description":"...","host":"..."}'`;
    card = head("Ingest credential", `<b>${esc(S.name)}</b> is created. This is how its security tools send alerts into the SOC — copy the token now, it's shown only once.`) + `
      <div class="wizcard">
        <div class="secret">
          <span class="slabel">Ingest token — shown once</span>
          <div class="sval"><code id="obTok">${esc(S.ingestToken)}</code><button class="btn copybtn" id="obCopyTok">Copy</button></div>
          <span class="warn">⚠ Copy this now. It's stored only as a hash and cannot be shown again. If lost, you'll rotate it.</span>
        </div>
        <div class="wizrow"><label>How the client's tools send alerts</label><div class="curlbox">${esc(curl)}</div><button class="btn copybtn" id="obCopyCurl">Copy command</button></div>
        <div class="wizactions"><button class="btn primary" id="obNext2">Continue</button></div>
      </div>`;
  } else if (S.step === 3) {
    card = head("Engagement terms", "Set the terms of the engagement. All optional — you can refine any of them later from the client's Metrics view.") + `
      <div class="wizcard">
        <div class="wizrow"><label for="obResidency">Data residency (optional)</label><input id="obResidency" placeholder="e.g. Ghana" autocomplete="off"></div>
        <div class="wizrow"><label for="obRetention">Incident retention (days)</label><input id="obRetention" type="number" min="7" max="3650" value="90"><div class="hint">Incidents are automatically deleted after this window. 7–3650.</div></div>
        <div class="wizrow"><label for="obDpa">DPA version (optional)</label><input id="obDpa" placeholder="e.g. 2026.1" autocomplete="off"></div>
        <label style="font-size:12px;color:var(--muted);font-weight:500">Contracted SLA — minutes to respond (optional; blank = defaults 15/60/240/1440)</label>
        <div class="wizgrid" style="margin:6px 0 16px">
          ${["critical", "high", "medium", "low"].map((s, i) => `<div class="wizrow" style="margin-bottom:0"><label for="obSla-${s}">${s}</label><input id="obSla-${s}" type="number" min="1" max="10080" placeholder="${[15, 60, 240, 1440][i]}"></div>`).join("")}
        </div>
        <div class="wizrow"><label for="obWebhook">Client alert webhook (optional)</label><input id="obWebhook" type="url" placeholder="https://…  ntfy, Slack, or any POST endpoint"><div class="hint">Where the client is notified of new incidents & SLA breaches. The operator (Veriark) channel is separate.</div></div>
        <div class="wizactions"><button class="btn primary" id="obSaveEng">Save terms & continue</button><button class="btn" id="obSkipEng">Skip for now</button><span class="wizmsg" id="obMsg"></span></div>
      </div>`;
  } else if (S.step === 4) {
    if (!S.clientUser) {
      card = head("Client login", `Create the login the client uses to see their own incidents and verifiable reports. They sign in at the client portal — separate from the analyst console.`) + `
        <div class="wizcard">
          <div class="wizrow"><label for="obCName">Client contact name</label><input id="obCName" placeholder="Ama Mensah" autocomplete="off"></div>
          <div class="wizrow"><label for="obCUser">Username (email)</label><input id="obCUser" placeholder="ciso@client.com" autocapitalize="none" autocomplete="off"></div>
          <div class="wizactions"><button class="btn primary" id="obCreateUser">Create client login</button><button class="btn" id="obSkipUser">Skip for now</button><span class="wizmsg" id="obMsg"></span></div>
        </div>`;
    } else {
      card = head("Client login", `Login created for <b>${esc(S.clientUser.displayName)}</b>. Share this one-time password with the client over a secure channel.`) + `
        <div class="wizcard">
          <div class="secret">
            <span class="slabel">One-time password — ${esc(S.clientUser.username)}</span>
            <div class="sval"><code id="obPw">${esc(S.clientUser.tempPassword)}</code><button class="btn copybtn" id="obCopyPw">Copy</button></div>
            <span class="warn">⚠ Shown once. Share it securely; the client signs in at the portal below. (Self-service password reset is a planned capability.)</span>
          </div>
          <div class="wizrow"><label>Client portal</label><div class="curlbox">${location.origin}/portal.html</div></div>
          <div class="wizactions"><button class="btn primary" id="obNext4">Continue</button></div>
        </div>`;
    }
  } else if (S.step === 5) {
    if (!S.testDone) {
      card = head("Go live", "Send a first test alert to confirm the pipeline works end-to-end. It creates a real governed incident for this client — assessed by the engine, held for a human to approve, and queued. You can decline it afterward.") + `
        <div class="wizcard"><div class="wizdone">
          <div style="font-size:15px;color:var(--ink);margin-bottom:10px">Everything's set up for <b>${esc(S.name)}</b>.</div>
          <div class="wizactions" style="justify-content:center"><button class="btn primary" id="obTest">⚡ Send a test alert</button><span class="wizmsg" id="obMsg"></span></div>
        </div></div>`;
    } else {
      card = head("Go live", "The pipeline is live.") + `
        <div class="wizcard"><div class="wizdone">
          <div class="big">✓ Pipeline live</div>
          <div class="wizorient" style="text-align:center;margin:0 auto 4px">A test incident was ingested, governed, and queued for <b>${esc(S.name)}</b>. The SOC is now receiving this client's alerts.</div>
          <div class="wizactions" style="justify-content:center;margin-top:16px"><button class="btn primary" id="obGoQueue">Open ${esc(S.name)}'s queue</button><button class="btn" id="obFinish">Finish</button></div>
        </div></div>`;
    }
  }
  el.innerHTML = `<div class="wiz">${card}</div>`;
  wireOnboard();
}

function wireOnboard() {
  const S = onboardState;
  const msg = $("#obMsg");
  const fail = (t) => { if (msg) { msg.textContent = t; msg.className = "wizmsg bad"; } };
  const busy = (t) => { if (msg) { msg.textContent = t; msg.className = "wizmsg"; } };
  const cancel = $("#obCancel"); if (cancel) cancel.onclick = () => { onboardState = null; refresh(); };

  if (S.step === 1) {
    const name = $("#obName"), slug = $("#obSlug");
    if (name) { name.focus(); name.oninput = () => { if (!slug.dataset.touched) slug.value = slugify(name.value); }; }
    if (slug) slug.oninput = () => { slug.dataset.touched = "1"; };
    const c = $("#obCreate");
    if (c) c.onclick = async () => {
      const nm = name.value.trim(), sl = slugify(slug.value || name.value);
      if (!nm) return fail("enter a client name");
      if (!sl) return fail("enter a valid slug (letters/numbers)");
      busy("Creating…"); c.disabled = true;
      const r = await api("POST", "/api/institutions", { name: nm, slug: sl });
      if (r.status >= 400) { c.disabled = false; return fail((r.body && r.body.error) || `error ${r.status}`); }
      const inst = r.body.institution;
      if (!inst.ingestToken) { // slug already existed → no new token issued; don't advance into a broken step 2
        c.disabled = false;
        return fail(`"${inst.slug}" already exists — pick a different slug (an existing client's ingest token can't be re-shown).`);
      }
      S.slug = inst.slug; S.name = inst.name; S.ingestToken = inst.ingestToken; S.step = 2;
      renderOnboard(false);
    };
  } else if (S.step === 2) {
    wireCopy("obCopyTok", S.ingestToken || "");
    const url = `${location.origin}/api/institutions/${S.slug}/ingest`;
    wireCopy("obCopyCurl", `curl -X POST ${url} \\\n  -H "x-veriark-ingest-token: ${S.ingestToken}" \\\n  -H "content-type: application/json" \\\n  -d '{"id":"alert-1","severity":"high","description":"...","host":"..."}'`);
    const n = $("#obNext2"); if (n) n.onclick = () => { S.step = 3; renderOnboard(false); };
  } else if (S.step === 3) {
    const skip = $("#obSkipEng"); if (skip) skip.onclick = () => { S.step = 4; renderOnboard(false); };
    const save = $("#obSaveEng");
    if (save) save.onclick = async () => {
      const bodyReq = {};
      const res = $("#obResidency").value.trim(); if (res) bodyReq.dataResidency = res;
      const dpa = $("#obDpa").value.trim(); if (dpa) bodyReq.dpaVersion = dpa;
      const ret = $("#obRetention").value.trim();
      if (ret) { const n = Number(ret); if (!Number.isInteger(n) || n < 7 || n > 3650) return fail("retention must be an integer 7–3650 days"); bodyReq.retentionDays = n; }
      const w = {};
      for (const s of ["critical", "high", "medium", "low"]) { const raw = $(`#obSla-${s}`).value.trim(); if (raw === "") continue; const n = Number(raw); if (!Number.isInteger(n) || n < 1 || n > 10080) return fail(`${s} SLA must be an integer 1–10080 minutes`); w[s] = n; }
      if (Object.keys(w).length) bodyReq.slaWindows = w;
      const hook = $("#obWebhook").value.trim(); if (hook) bodyReq.alertWebhookUrl = hook;
      busy("Saving…"); save.disabled = true;
      const r = await api("POST", `/api/institutions/${encodeURIComponent(S.slug)}/engagement`, bodyReq);
      if (r.status >= 400) { save.disabled = false; return fail((r.body && r.body.error) || `error ${r.status}`); }
      S.step = 4; renderOnboard(false);
    };
  } else if (S.step === 4) {
    if (!S.clientUser) {
      const skip = $("#obSkipUser"); if (skip) skip.onclick = () => { S.step = 5; renderOnboard(false); };
      const cu = $("#obCreateUser");
      if (cu) cu.onclick = async () => {
        const dn = $("#obCName").value.trim(), un = $("#obCUser").value.trim();
        if (!dn || !un) return fail("enter the contact name and a username");
        busy("Creating login…"); cu.disabled = true;
        const r = await api("POST", `/api/institutions/${encodeURIComponent(S.slug)}/clients`, { username: un, displayName: dn });
        if (r.status >= 400) { cu.disabled = false; return fail((r.body && r.body.error) || `error ${r.status}`); }
        S.clientUser = { username: r.body.client.username, displayName: r.body.client.displayName, tempPassword: r.body.tempPassword };
        renderOnboard(false);
      };
    } else {
      wireCopy("obCopyPw", S.clientUser.tempPassword);
      const n = $("#obNext4"); if (n) n.onclick = () => { S.step = 5; renderOnboard(false); };
    }
  } else if (S.step === 5) {
    if (!S.testDone) {
      const t = $("#obTest");
      if (t) t.onclick = async () => {
        busy("Sending…"); t.disabled = true;
        try {
          const sample = { id: `onboard-test-${Date.now()}`, severity: "high", description: "Onboarding test alert — safe to decline after review", host: "TEST-HOST-01", rule_name: "Veriark onboarding self-test", sources: ["onboarding wizard"] };
          const res = await fetch(`/api/institutions/${encodeURIComponent(S.slug)}/ingest`, { method: "POST", headers: { "content-type": "application/json", "x-veriark-ingest-token": S.ingestToken }, body: JSON.stringify(sample) });
          if (!res.ok) { const b = await res.json().catch(() => ({})); t.disabled = false; return fail(b.error || `ingest failed (HTTP ${res.status})`); }
          S.testDone = true; renderOnboard(false);
        } catch (e) { t.disabled = false; fail("could not reach the ingest endpoint"); }
      };
    } else {
      const go = $("#obGoQueue");
      if (go) go.onclick = async () => { const slug = S.slug; onboardState = null; await loadInstitutions(slug); selected = null; metricsOpen = false; await refresh(); };
      const fin = $("#obFinish");
      if (fin) fin.onclick = async () => { onboardState = null; await loadInstitutions("__all__"); await refresh(); };
    }
  }
}

// ---- Operator audit log (lead only): complete coverage, tamper-evident, with a watchable integrity check ----
const AUDIT_LABEL = {
  operator_login: "Signed in", operator_logout: "Signed out", role_change: "Changed role",
  approve: "Approved containment", reject: "Declined containment", qa_signoff: "QA sign-off",
  assign: "Assigned case", note_added: "Added note",
  institution_created: "Onboarded client", institution_offboarded: "Offboarded client",
  client_user_created: "Created client login", engagement_set: "Updated engagement",
  alert: "Alert sent", purge: "Retention purge", listed: "Viewed incidents", viewed_report: "Viewed report",
  scope_change: "Changed client scope", on_call_set: "Set on-call", incident_routed: "Routed to on-call",
  incident_escalated: "Escalated (SLA)", ai_investigation: "AI investigation", ai_investigation_denied: "AI investigation blocked",
};
const auditLabel = (a) => AUDIT_LABEL[a] || a;
const GLOBAL_ACTIONS = ["operator_login", "operator_logout", "role_change"];
const auditPillClass = (a) => a === "approve" ? "approve"
  : ["reject", "institution_offboarded", "purge"].includes(a) ? "danger"
  : GLOBAL_ACTIONS.includes(a) ? "global" : "";
const fmtTime = (t) => new Date(t).toLocaleString(undefined, { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const auditClientCell = (r) => r.institution_name ? esc(r.institution_name)
  : `<span style="color:var(--faint)">${GLOBAL_ACTIONS.includes(r.action) ? "Platform" : "(removed client)"}</span>`;

async function renderAudit() {
  const el = $("#detail");
  el.innerHTML = `<div class="audit"><div class="audhead"><h3>Operator audit log</h3></div>
    <div class="verifybar checking"><span class="vicon">⏳</span><span class="vmain">Verifying integrity…</span></div></div>`;
  const [feed, verify] = await Promise.all([api("GET", "/api/audit?limit=200"), api("GET", "/api/audit/verify")]);
  renderAuditView((feed.body && feed.body.audit) || [], verify.body && verify.body.result);
}

function renderAuditView(rows, v) {
  const el = $("#detail");
  v = v || {};
  const bar = v.ok
    ? `<div class="verifybar ok"><span class="vicon">✓</span><div><div class="vmain">Audit integrity verified — chain intact</div><div class="vsub">${v.verified} entr${v.verified === 1 ? "y" : "ies"} recomputed — no recorded entry altered, reordered, or deleted since it was written. The chain head is sealed to the Raptor ledger (an independent append-only witness)${v.preChain ? ` · ${v.preChain} earlier entr${v.preChain === 1 ? "y" : "ies"} predate the chain` : ""}</div></div><div class="spacer"></div><button class="btn" id="reverify">Re-verify</button></div>`
    : `<div class="verifybar bad"><span class="vicon">✗</span><div><div class="vmain">Audit chain BROKEN — tampering detected</div><div class="vsub">${v.verified || 0} verified, then entry ${v.brokenAt ? v.brokenAt.position : "?"} (“${esc(auditLabel(v.brokenAt && v.brokenAt.action || ""))}”) doesn’t match — a recorded entry was altered or removed</div></div><div class="spacer"></div><button class="btn" id="reverify">Re-verify</button></div>`;
  const tbody = rows.length ? rows.map((r) => `
    <tr>
      <td class="t-time">${esc(fmtTime(r.at))}</td>
      <td class="t-actor">${esc(r.actor)}</td>
      <td class="t-act"><span class="actpill ${auditPillClass(r.action)}">${esc(auditLabel(r.action))}</span></td>
      <td>${auditClientCell(r)}</td>
      <td>${r.detail ? esc(r.detail) : ""}</td>
    </tr>`).join("") : `<tr><td colspan="5" style="color:var(--faint);padding:20px">No operator actions recorded yet.</td></tr>`;
  el.innerHTML = `<div class="audit">
    <div class="audhead"><h3>Operator audit log</h3><span style="font-size:12px;color:var(--faint)">${rows.length} most recent action${rows.length === 1 ? "" : "s"}, across all clients</span></div>
    ${bar}
    <div class="audnote">Every consequential operator action is recorded here and hash-chained — each entry commits to the one before it, so any edit, reordering, or deletion of a recorded entry breaks this check. Because someone with direct database access could in principle recompute the whole chain, the head is also periodically sealed to Raptor's independent append-only ledger — an external witness that makes a wholesale rewrite detectable (confirmed out-of-band against the ledger). Entries from before integrity was enabled sit outside the chain. The chain proves recorded entries are untampered; it cannot invent an entry a failed write never made.</div>
    <table class="audtable"><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Client</th><th>Detail</th></tr></thead><tbody>${tbody}</tbody></table>
  </div>`;
  const rv = $("#reverify");
  if (rv) rv.onclick = async () => {
    const vb = document.querySelector(".verifybar");
    if (vb) vb.outerHTML = `<div class="verifybar checking"><span class="vicon">⏳</span><span class="vmain">Re-verifying the chain…</span></div>`;
    const res = await api("GET", "/api/audit/verify");
    renderAuditView(rows, res.body && res.body.result);
  };
}

// ---- C8/C9: team admin (roles + per-client scope) + on-call responder (lead only) ----
const ROLE_OPTS = ["viewer", "junior", "senior", "lead"];
const ROLE_BLURB = {
  viewer: "read-only — can review everything, cannot approve, decline, assign, or note",
  junior: "can approve low/medium containment; high/critical escalate up",
  senior: "can approve up to high; critical escalates to a lead",
  lead: "full authority + QA sign-off, team admin, on-call",
};
async function renderTeam() {
  const el = $("#detail");
  el.innerHTML = `<div class="teamwrap"><div class="teamhead"><h3>Team &amp; on-call</h3></div><div class="note muted">Loading team…</div></div>`;
  const d = (await api("GET", "/api/team")).body;
  if (d.error) { el.innerHTML = `<div class="teamwrap"><div class="teamhead"><h3>Team &amp; on-call</h3></div><div class="gatenote">${esc(d.error)}</div></div>`; return; }
  const analysts = d.analysts || [];
  const insts = d.institutions || [];
  const onCallId = d.onCall ? d.onCall.id : null;
  const invites = d.invites || [];
  const IV_STATUS = { pending: "⏳ pending", accepted: "✓ accepted", revoked: "✕ revoked", expired: "⌛ expired" };
  const inviteRow = (v) => `<div class="inviterow">
    <div><b>${esc(v.displayName || v.username)}</b> <span class="truser">@${esc(v.username)}</span></div>
    <div><span class="rolechip2">${esc(v.role)}</span></div>
    <div class="ivstatus is-${esc(v.status)}">${IV_STATUS[v.status] || esc(v.status)}</div>
    <div class="ivact">${v.status === "pending"
      ? `<button class="btn revokeInv" data-id="${esc(v.id)}">Revoke</button>`
      : v.status === "accepted" ? `<span class="muted">joined ${v.acceptedAt ? esc(new Date(v.acceptedAt).toLocaleDateString()) : ""}</span>` : ""}</div>
  </div>`;

  const onCallBanner = `<div class="oncallbar">
    <span class="ocicon">📟</span>
    <div><div class="ocmain">On-call responder: <b>${d.onCall ? esc(d.onCall.displayName || d.onCall.username) : "— none set —"}</b></div>
    <div class="ocsub">New held incidents auto-route here, and an incident held past its SLA auto-escalates to this responder. ${d.onCall ? "" : "With no on-call set, held incidents wait in the shared queue."}</div></div></div>`;

  const rows = analysts.map((a) => {
    const you = a.id === me.id ? ` <span class="ymark">(you)</span>` : "";
    const roleSel = `<select class="roleSel" data-id="${esc(a.id)}" aria-label="Role for ${esc(a.username)}">${ROLE_OPTS.map((r) => `<option value="${r}"${r === a.role ? " selected" : ""}>${r}</option>`).join("")}</select>`;
    const scopeBoxes = insts.length
      ? insts.map((i) => `<label class="scopechk"><input type="checkbox" class="scopeBox" data-id="${esc(a.id)}" value="${esc(i.slug)}"${(a.scopes || []).includes(i.slug) ? " checked" : ""}> ${esc(i.name)}</label>`).join("")
      : `<span class="muted">no clients yet</span>`;
    const scopeState = (a.scopes || []).length ? `${a.scopes.length} client${a.scopes.length === 1 ? "" : "s"}` : `<span class="scopeall">all clients</span>`;
    const ocRadio = `<label class="ocpick"><input type="radio" name="oncall" class="ocBox" value="${esc(a.id)}"${a.id === onCallId ? " checked" : ""}> on-call</label>`;
    return `<div class="teamrow">
      <div class="trname">${esc(a.displayName || a.username)}${you}<div class="truser">@${esc(a.username)}</div></div>
      <div class="trrole">${roleSel}<div class="trblurb" data-id="${esc(a.id)}">${esc(ROLE_BLURB[a.role] || "")}</div></div>
      <div class="trscope"><div class="scopestate" data-id="${esc(a.id)}">Scope: ${scopeState}</div><div class="scopeboxes">${scopeBoxes}</div><div class="scopehint">none checked = unscoped (sees all clients)</div></div>
      <div class="troncall">${ocRadio}</div>
    </div>`;
  }).join("");

  el.innerHTML = `<div class="teamwrap">
    <div class="teamhead"><h3>Team &amp; on-call</h3><span style="font-size:12px;color:var(--faint)">${analysts.length} operator${analysts.length === 1 ? "" : "s"}</span></div>
    ${onCallBanner}
    <div class="teamnote">Roles are the earned-autonomy ladder — a higher role can approve more consequential containment. <b>Client scope</b> restricts an analyst to the clients they're assigned (reads and actions both); unscoped analysts see every client. Changes are recorded in the audit log. Every control here is lead-only and enforced server-side.</div>
    <div class="teamtable">
      <div class="teamrow teamhdr"><div>Operator</div><div>Role</div><div>Client scope</div><div>On-call</div></div>
      ${rows}
    </div>
    <div class="ocpick ocnone"><label><input type="radio" name="oncall" class="ocBox" value=""${onCallId ? "" : " checked"}> no on-call set</label></div>

    <div class="teamhead" style="margin-top:26px"><h3>Invite a new analyst</h3></div>
    <div class="teamnote">Send a <b>single-use, 7-day link</b>. The new hire opens it and sets their own password — you never handle their secret. The account is created at the role and client scope you choose here, and every step (invite, accept, revoke) is written to the audit log. Use this to bring on a new college-grad hire, then point them at <b>Training → New-hire onboarding</b>.</div>
    <div class="inviteform">
      <input id="ivName" class="ivin" placeholder="Full name (e.g. Alex Kim)" autocomplete="off">
      <input id="ivUser" class="ivin" placeholder="username (lowercase)" autocomplete="off">
      <select id="ivRole" class="roleSel">${ROLE_OPTS.map((r) => `<option value="${r}"${r === "junior" ? " selected" : ""}>${r}</option>`).join("")}</select>
      <button class="btn primary" id="ivCreate">Create invite link</button>
    </div>
    <div class="ivscopes"><span class="ivscopelabel">Client scope (optional — none checked = all clients):</span> ${insts.length ? insts.map((i) => `<label class="scopechk"><input type="checkbox" class="ivScope" value="${esc(i.slug)}"> ${esc(i.name)}</label>`).join("") : '<span class="muted">no clients yet</span>'}</div>
    <div id="ivResult"></div>
    ${invites.length ? `<div class="teamhead" style="margin-top:22px"><h3>Invitations</h3></div>
      <div class="invitelist"><div class="inviterow invitehdr"><div>Invitee</div><div>Role</div><div>Status</div><div></div></div>${invites.map(inviteRow).join("")}</div>` : ""}
  </div>`;

  // role change
  for (const s of el.querySelectorAll(".roleSel")) s.onchange = async () => {
    s.disabled = true;
    const r = await api("POST", `/api/analysts/${s.dataset.id}/role`, { role: s.value });
    s.disabled = false;
    if (r.body.error) { showError(r.body.error); return renderTeam(); }
    const blurb = el.querySelector(`.trblurb[data-id="${s.dataset.id}"]`); if (blurb) blurb.textContent = ROLE_BLURB[s.value] || "";
  };
  // scope change — collect all checked boxes for this analyst and replace the set
  for (const c of el.querySelectorAll(".scopeBox")) c.onchange = async () => {
    const id = c.dataset.id;
    const slugs = [...el.querySelectorAll(`.scopeBox[data-id="${id}"]`)].filter((x) => x.checked).map((x) => x.value);
    const r = await api("POST", `/api/analysts/${id}/scopes`, { slugs });
    if (r.body.error) { showError(r.body.error); return renderTeam(); }
    const st = el.querySelector(`.scopestate[data-id="${id}"]`);
    if (st) st.innerHTML = `Scope: ${slugs.length ? `${slugs.length} client${slugs.length === 1 ? "" : "s"}` : `<span class="scopeall">all clients</span>`}`;
  };
  // on-call change
  for (const o of el.querySelectorAll(".ocBox")) o.onchange = async () => {
    const r = await api("POST", "/api/on-call", { analystId: o.value || null });
    if (r.body.error) { showError(r.body.error); return renderTeam(); }
    renderTeam();
  };
  // invite: create a single-use link (shown once), revoke a pending invite
  const ivBtn = el.querySelector("#ivCreate");
  if (ivBtn) ivBtn.onclick = async () => {
    const displayName = el.querySelector("#ivName").value.trim();
    const username = el.querySelector("#ivUser").value.trim().toLowerCase();
    const role = el.querySelector("#ivRole").value;
    const slugs = [...el.querySelectorAll(".ivScope")].filter((x) => x.checked).map((x) => x.value);
    if (!displayName || !username) { showError("Enter a full name and a username for the invite."); return; }
    ivBtn.disabled = true; ivBtn.textContent = "Creating…";
    const r = await api("POST", "/api/invites", { username, displayName, role, slugs });
    ivBtn.disabled = false; ivBtn.textContent = "Create invite link";
    if (r.status >= 400) { showError((r.body && r.body.error) || `error ${r.status}`); return; }
    el.querySelector("#ivResult").innerHTML = `<div class="secret">
      <span class="slabel">Invite link — copy it now, it is shown only once</span>
      <div class="sval"><code id="ivLink">${esc(r.body.link)}</code><button class="btn copybtn" id="ivCopy">Copy</button></div>
      <span class="warn">Single-use · expires ${esc(new Date(r.body.invite.expiresAt).toLocaleString())}. Send it to ${esc(username)}; they set their own password to join as ${esc(role)}. It will appear under Invitations next time you open Team.</span>
    </div>`;
    wireCopy("ivCopy", r.body.link);
    el.querySelector("#ivName").value = ""; el.querySelector("#ivUser").value = "";
  };
  for (const rb of el.querySelectorAll(".revokeInv")) rb.onclick = async () => {
    rb.disabled = true;
    const r = await api("POST", `/api/invites/${rb.dataset.id}/revoke`, {});
    if (r.status >= 400) { showError((r.body && r.body.error) || "could not revoke"); rb.disabled = false; return; }
    renderTeam();
  };
}

// ---- E4: ITDR identity lens — identity-plane threats grouped by subject, with governed response ----
const SUBJECT_META = {
  account: { icon: "🪪", label: "Account", hint: "a user identity under threat" },
  source: { icon: "🌐", label: "Credential-attack source", hint: "an IP mounting a credential attack" },
};
const sevPill = (s) => `<span class="dispo d-${s === "critical" || s === "high" ? "contain" : s === "medium" ? "monitor" : "inconclusive"}" style="font-size:11px;padding:3px 9px">${esc(String(s).toUpperCase())}</span>`;

async function renderIdentity() {
  const el = $("#detail");
  el.innerHTML = `<div class="idwrap"><div class="idhead"><h3>Identity threats · ITDR</h3></div><div class="note muted">Loading the identity plane…</div></div>`;
  const d = (await api("GET", "/api/identities")).body;
  const ids = d.identities || [];
  const intro = `<div class="idintro">Threats on the <b>identity plane</b> — accounts and credential sources at risk — grouped by identity. Detection is deterministic correlation (not behavioural ML). The governed response locks a compromised account down (disable → revoke sessions → reset → re-MFA), each step human-gated, anchored, and post-quantum-signed.</div>`;

  if (!ids.length) {
    el.innerHTML = `<div class="idwrap"><div class="idhead"><h3>Identity threats · ITDR</h3></div>${intro}
      <div class="investempty"><div class="ie-ic">🪪</div><div>No identity threats right now. Identity-plane detections — impossible travel, MFA push-bombing, password spray, privilege escalation, credential attack — will surface at-risk identities here, ranked by risk.</div></div></div>`;
    return;
  }

  const cards = ids.map((it, n) => {
    const meta = SUBJECT_META[it.subjectKind] || { icon: "•", label: it.subjectKind };
    const threats = it.threats.map((t) => `
      <div class="idthreat ${t.open ? "" : "closed"}">
        <span class="idt-sev ${t.severity}"></span>
        <div class="idt-main"><button class="linkish" data-open-inc="${esc(t.incidentId)}" data-slug="${esc(t.slug)}">${esc(t.name)}</button>
          <span class="mitre" title="MITRE ATT&CK technique">${esc(t.mitre || "")}</span>
          <div class="idt-sub">${esc(t.client || "")} · ${esc(t.ref)} · ${esc(t.open ? "open" : t.status)}</div></div>
        <span class="idt-sev-lbl">${esc(t.severity)}</span>
      </div>`).join("");
    const respond = it.subjectKind === "account" && it.openCount > 0
      ? `<button class="btn primary sm" data-respond="${esc(it.threats.find((t) => t.open).incidentId)}" data-slug="${esc(it.threats.find((t) => t.open).slug)}">🛡 Govern response →</button>`
      : "";
    return `<div class="idcard ${it.openCount > 0 ? "atrisk" : ""}">
      <div class="idcard-head">
        <div class="idsubj"><span class="idicon">${meta.icon}</span><div><div class="idsubject mono">${esc(it.subject)}</div><div class="idkind">${esc(meta.label)}${it.clients.length ? " · " + esc(it.clients.join(", ")) : ""}</div></div></div>
        <div class="idmeta">${sevPill(it.maxSeverity)}<span class="idcount">${it.openCount} open · ${it.threatCount} total</span></div>
      </div>
      <div class="idthreats">${threats}</div>
      ${respond ? `<div class="idactions">${respond}<span class="idhint">The account-compromise playbook runs on the incident — each step gated + signed.</span></div>` : ""}
    </div>`;
  }).join("");

  el.innerHTML = `<div class="idwrap">
    <div class="idhead"><h3>Identity threats · ITDR</h3><span style="font-size:12px;color:var(--faint)">${ids.length} identit${ids.length === 1 ? "y" : "ies"} with identity-plane signal</span></div>
    ${intro}
    <div class="idlist">${cards}</div>
  </div>`;

  for (const b of el.querySelectorAll("[data-open-inc], [data-respond]")) {
    b.onclick = () => openIdentityIncident(b.dataset.slug, b.dataset.openInc || b.dataset.respond);
  }
}

// Navigate from an identity threat to its incident (where the governed account_compromise playbook runs).
async function openIdentityIncident(slug, incidentId) {
  if (!slug || !incidentId) return;
  currentSlug = slug; const sel = $("#inst"); if (sel) sel.value = slug;
  identityOpen = false; metricsOpen = false; auditOpen = false; eventsOpen = false; onboardState = null; teamOpen = false; eventsCtx = null;
  selected = incidentId;
  await refresh();
}

// ---- E5: CTEM/ASM exposure surface — the attack surface ranked by risk (live-incident correlated) ----
const RISK_CLS = { critical: "d-contain", high: "d-monitor", medium: "d-playbook", low: "d-inconclusive" };
const EXP_STATUS_LABEL = { open: "Open", remediating: "Remediating", remediated: "Remediated", accepted: "Risk accepted" };

async function renderExposure() {
  const el = $("#detail");
  el.innerHTML = `<div class="idwrap"><div class="idhead"><h3>Attack surface · CTEM / ASM</h3></div><div class="note muted">Loading the exposure surface…</div></div>`;
  const d = (await api("GET", "/api/exposures")).body;
  const exps = d.exposures || [];
  const po = d.posture || {};
  const intro = `<div class="idintro">Your clients' <b>attack surface</b> — ingested exposures ranked by risk. Prioritization combines <b>exploitability</b> (CISA KEV · EPSS · CVSS) × asset <b>criticality</b> × correlation with <b>live incidents</b> — an exposure on an asset under active attack rises to the top. Veriark <b>consumes</b> your scanner/ASM output (we don't run a scanner); remediation is governed, gated, and post-quantum-signed.</div>`;

  const posture = `<div class="poststrip">
    <div class="pst"><div class="pst-n">${po.open ?? 0}</div><div class="pst-l">open exposures</div></div>
    <div class="pst ${po.kev ? "bad" : ""}"><div class="pst-n">${po.kev ?? 0}</div><div class="pst-l">known-exploited (KEV)</div></div>
    <div class="pst ${po.underActiveAttack ? "bad" : ""}"><div class="pst-n">${po.underActiveAttack ?? 0}</div><div class="pst-l">under active attack</div></div>
    <div class="pst"><div class="pst-n">${po.remediated ?? 0}</div><div class="pst-l">remediated</div></div>
    <div class="pst"><div class="pst-n sev-mini">${(po.bySeverity?.critical ?? 0)}·${(po.bySeverity?.high ?? 0)}·${(po.bySeverity?.medium ?? 0)}·${(po.bySeverity?.low ?? 0)}</div><div class="pst-l">crit·high·med·low open</div></div>
  </div>`;

  if (!exps.length) {
    el.innerHTML = `<div class="idwrap"><div class="idhead"><h3>Attack surface · CTEM / ASM</h3></div>${intro}
      <div class="investempty"><div class="ie-ic">🎯</div><div>No exposures ingested yet. Point a client's scanner / ASM tool at <span class="mono">POST /api/institutions/&lt;client&gt;/exposures</span> (vendor-neutral) and the attack surface — ranked by risk and correlated with live incidents — appears here.</div></div></div>`;
    return;
  }

  const cards = exps.map((e) => {
    const simulated = /^sim[-_]/i.test(String(e.source || ""));
    const chips = [
      e.kev ? `<span class="expchip kev">🔥 KEV · actively exploited</span>` : "",
      (e.epss != null) ? `<span class="expchip">EPSS ${Math.round(Number(e.epss) * 100)}%</span>` : "",
      (e.cvss != null) ? `<span class="expchip">CVSS ${esc(String(e.cvss))}${e.cvss_version ? " v" + esc(e.cvss_version) : ""}</span>` : "",
      `<span class="expchip crit-${esc(e.criticality)}">${esc(e.criticality)} asset</span>`,
      e.source ? `<span class="expchip">source: ${esc(e.source)}</span>` : "",
      simulated ? `<span class="expchip sim">simulated — not a live scan</span>` : "",
    ].filter(Boolean).join("");
    const active = e.activeThreat
      ? `<button class="exp-active" data-open-inc="" data-active-ref="${esc(e.activeIncidentRef || "")}" data-slug="${esc(e.slug || "")}" data-asset="${esc(e.asset)}">⚠ UNDER ACTIVE ATTACK — ${esc(e.activeIncidentRef || "live incident")} on this asset · open the incident to remediate →</button>`
      : "";
    const statusSel = `<select class="expStatus" data-id="${esc(e.id)}" data-slug="${esc(e.slug || "")}" aria-label="Exposure status">${["open", "remediating", "remediated", "accepted"].map((s) => `<option value="${s}"${e.status === s ? " selected" : ""}>${EXP_STATUS_LABEL[s]}</option>`).join("")}</select>`;
    return `<div class="idcard ${e.activeThreat ? "atrisk" : ""}">
      <div class="idcard-head">
        <div class="idsubj"><span class="riskscore ${RISK_CLS[e.riskBand] || ""}">${e.risk}</span><div>
          <div class="idsubject">${esc(e.title)}${e.cve ? ` <span class="mono" style="color:var(--faint);font-size:12px">${esc(e.cve)}</span>` : ""}</div>
          <div class="idkind"><span class="mono">${esc(e.asset)}</span> · ${esc(e.asset_kind)}${e.client ? " · " + esc(e.client) : ""}</div></div></div>
        <div class="idmeta"><span class="dispo ${RISK_CLS[e.riskBand]}" style="font-size:11px;padding:3px 9px">${esc(String(e.riskBand).toUpperCase())}</span></div>
      </div>
      ${active}
      <div class="expchips">${chips}</div>
      <div class="expwhy">Why this rank: ${e.why.map((w) => esc(w)).join(" · ")}</div>
      <div class="idactions"><label class="idhint">Status</label>${statusSel}<span class="idhint">Status is audited; the asset-touching fix runs through the gated <b>exposure-remediation</b> playbook.</span></div>
    </div>`;
  }).join("");

  el.innerHTML = `<div class="idwrap">
    <div class="idhead"><h3>Attack surface · CTEM / ASM</h3><span style="font-size:12px;color:var(--faint)">${exps.length} exposure${exps.length === 1 ? "" : "s"} · ranked by risk</span></div>
    ${intro}${posture}
    <div class="idlist">${cards}</div>
  </div>`;

  for (const b of el.querySelectorAll(".exp-active")) b.onclick = () => openExposureIncident(b.dataset.slug, b.dataset.asset, b.dataset.activeRef);
  for (const s of el.querySelectorAll(".expStatus")) s.onchange = async () => {
    const r = await api("POST", `/api/institutions/${s.dataset.slug}/exposures/${s.dataset.id}/status`, { status: s.value });
    if (r.body.error) { showError(r.body.error); renderExposure(); }
  };
}

// Open the live incident on an exposed asset under active attack (where the governed remediation runs).
async function openExposureIncident(slug, asset, ref) {
  if (!slug) return;
  currentSlug = slug; const sel = $("#inst"); if (sel) sel.value = slug;
  exposureOpen = identityOpen = metricsOpen = auditOpen = eventsOpen = teamOpen = false; onboardState = null; eventsCtx = null;
  await refresh();
  const match = incidents.find((i) => i.incident && i.incident.target === asset) || incidents.find((i) => i.ref === ref);
  if (match) { selected = match.id; renderQueue(); renderDetail(match); }
}

// ---- A6: event search + detection→events pivot ----
const EVENT_KEYS = ["source_ip", "dest_ip", "dest_port", "actor", "country", "source_host", "host", "bytes"];
function eventDataSummary(data) {
  if (!data || typeof data !== "object") return "";
  const parts = [];
  for (const k of EVENT_KEYS) if (data[k] != null) parts.push(`${k}=${data[k]}`);
  for (const k of Object.keys(data)) if (!EVENT_KEYS.includes(k) && data[k] != null && parts.length < 8) parts.push(`${k}=${data[k]}`);
  return parts.join("  ·  ");
}
const fmtEvT = (t) => new Date(t).toLocaleString(undefined, { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" });
function eventRows(rows) {
  if (!rows.length) return `<tr><td colspan="4" style="color:var(--faint);padding:20px">No events match.</td></tr>`;
  return rows.map((e) => `<tr>
    <td class="t-time">${esc(fmtEvT(e.created_at))}</td>
    <td>${e.institution_name ? esc(e.institution_name) : `<span style="color:var(--faint)">(removed)</span>`}</td>
    <td><span class="evtype">${esc(e.event_type)}</span></td>
    <td class="evdata">${esc(eventDataSummary(e.data))}</td>
  </tr>`).join("");
}

async function renderEvents() {
  if (eventsCtx) return renderPivotEvents();
  const el = $("#detail");
  const instOpts = `<option value="__all__">All clients</option>` + institutions.map((i) => `<option value="${esc(i.slug)}">${esc(i.name)}</option>`).join("");
  el.innerHTML = `<div class="evwrap">
    <div class="evhead"><h3>Event search</h3><span class="es" style="font-size:12px">Query the raw telemetry the SOC ingests and correlates — the signal beneath the incidents.</span></div>
    <div class="evfilters">
      <select id="evInst" aria-label="Client">${instOpts}</select>
      <input id="evType" placeholder="event type (e.g. auth_failure)" aria-label="event type">
      <input id="evField" placeholder="field (e.g. source_ip)" aria-label="field" style="width:150px">
      <input id="evValue" placeholder="value" aria-label="value" style="width:150px">
      <input id="evQ" placeholder="free text…" aria-label="free text" style="width:150px">
      <button class="btn primary" id="evSearch">Search</button>
    </div>
    <table class="audtable evtable"><thead><tr><th>Ingested</th><th>Client</th><th>Type</th><th>Fields</th></tr></thead><tbody id="evBody"><tr><td colspan="4" style="color:var(--faint);padding:20px">Loading latest events…</td></tr></tbody></table>
    <div class="evmore" id="evMore"></div>
  </div>`;
  if (currentSlug && currentSlug !== "__all__") $("#evInst").value = currentSlug;
  const run = async (append) => {
    const qs = new URLSearchParams();
    const inst = $("#evInst").value, type = $("#evType").value.trim(), field = $("#evField").value.trim(), value = $("#evValue").value.trim(), q = $("#evQ").value.trim();
    if (inst && inst !== "__all__") qs.set("institution", inst);
    if (type) qs.set("eventType", type);
    if (field) qs.set("field", field);
    if (value) qs.set("value", value);
    if (q) qs.set("q", q);
    if (append && eventsState.nextCursor) qs.set("before", eventsState.nextCursor);
    const r = (await api("GET", `/api/events?${qs.toString()}`)).body || {};
    eventsState.rows = append ? eventsState.rows.concat(r.events || []) : (r.events || []);
    eventsState.nextCursor = r.nextCursor || null;
    const body = $("#evBody"); if (body) body.innerHTML = eventRows(eventsState.rows);
    const more = $("#evMore");
    if (more) {
      more.innerHTML = eventsState.nextCursor ? `<button class="btn" id="evMoreBtn">Load more</button>`
        : (eventsState.rows.length ? `<span class="es" style="font-size:11.5px;color:var(--faint)">End of results · ${eventsState.rows.length} shown</span>` : "");
      const mb = $("#evMoreBtn"); if (mb) mb.onclick = () => run(true);
    }
  };
  $("#evSearch").onclick = () => run(false);
  await run(false);
}

function renderPivotEvents() {
  const el = $("#detail");
  const { incidentRef, rule, entity, events } = eventsCtx;
  el.innerHTML = `<div class="evwrap">
    <div class="evhead"><h3>Triggering events</h3><button class="btn sm" id="evBack">← Event search</button></div>
    <div class="pivotnote">The <b>${esc(events.length)}</b> raw event${events.length === 1 ? "" : "s"} the SOC correlated to raise <b>${esc(incidentRef)}</b> — rule <b>${esc(rule.name)}</b> on <code>${esc(entity)}</code> within ${esc(rule.windowMin)} min. This is the signal behind the finding.</div>
    <table class="audtable evtable"><thead><tr><th>Ingested</th><th>Client</th><th>Type</th><th>Fields</th></tr></thead><tbody>${eventRows(events)}</tbody></table>
  </div>`;
  const back = $("#evBack");
  if (back) back.onclick = () => { eventsCtx = null; renderEvents(); };
}

async function openTriggeringEvents(i) {
  const r = (await api("GET", `/api/institutions/${i.institution.slug}/incidents/${i.id}/triggering-events`)).body || {};
  if (r.error) { showError(r.error); return; }
  metricsOpen = false; onboardState = null; auditOpen = false; selected = null;
  eventsOpen = true; eventsCtx = { incidentRef: i.ref, rule: r.rule, entity: r.entity, events: r.events || [] };
  renderQueue(); renderEvents();
}

boot();
