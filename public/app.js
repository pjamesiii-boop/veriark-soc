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

async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: "same-origin", headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

// Earned-autonomy ladder — mirrors src/auth.js (the SERVER enforces; this only reflects it in the UI).
const RANK = { junior: 1, senior: 2, lead: 3 };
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

  const d = (await api("GET", "/api/institutions")).body;
  institutions = d.institutions || [];
  const sel = $("#inst");
  sel.innerHTML = `<option value="__all__">All clients</option>` + institutions.map((i) => `<option value="${esc(i.slug)}">${esc(i.name)}</option>`).join("");
  sel.value = "__all__"; currentSlug = "__all__";
  sel.onchange = () => { currentSlug = sel.value; selected = null; refresh(); };

  const ro = (await api("GET", "/api/analysts")).body;
  roster = ro.analysts || [];
  rosterById = Object.fromEntries(roster.map((a) => [a.id, a.displayName || a.display_name || a.username]));

  $("#simulate").onclick = simulate;
  $("#metricsBtn").onclick = () => { metricsOpen = true; selected = null; renderQueue(); renderMetrics(); };
  await refresh();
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
  if (metricsOpen) renderMetrics();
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
function sourceLabel(s) { return ({ crowdstrike: "CrowdStrike Falcon", generic: "Direct / webhook" })[s] || s || "—"; }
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

function renderQueue() {
  const list = $("#list");
  if (!incidents.length) { list.innerHTML = ""; return; }
  list.innerHTML = incidents.map((i) => `
    <div class="inc ${i.id === selected ? "sel" : ""}" data-id="${i.id}" tabindex="0" role="button" aria-label="Incident ${esc(i.ref)} for ${esc(i.institution ? i.institution.name : "")}">
      <span class="sev ${esc(i.incident.severity)}" aria-hidden="true"></span>
      <div><div class="t">${esc(i.incident.summary)}</div>
        <div class="m"><b class="client">${esc(i.institution ? i.institution.name : "")}</b> · ${esc(i.ref)} · ${esc(i.incident.target)} · ${esc(i.incident.severity)}${i.assignedAnalystId ? ` · <span class="assignee">${esc(rosterById[i.assignedAnalystId] || "assigned")}</span>` : ""}</div></div>
      <div class="r">${badge(i.status)}${slaChip(i.sla)}</div>
    </div>`).join("");
  for (const el of list.querySelectorAll(".inc")) {
    const open = () => { metricsOpen = false; selected = el.dataset.id; renderQueue(); renderDetail(incidents.find((i) => i.id === selected)); };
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
    const controls = allowed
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
    <div class="card"><h3>Incident ${esc(i.ref)} ${badge(i.status)} ${slaChip(i.sla)}</h3>
      <div class="kv"><span class="l">Detection</span><span class="v">${esc(i.incident.rule)}</span></div>
      <div class="kv"><span class="l">Affected asset</span><span class="v">${esc(i.incident.target)} (${esc(i.incident.severity)})</span></div>
      <div class="kv"><span class="l">Summary</span><span class="v">${esc(i.incident.summary)}</span></div>
      <div class="kv"><span class="l">Sources</span><span class="v">${(i.incident.sources || []).map(esc).join(" · ")}</span></div>
      <div class="kv"><span class="l">Intake source</span><span class="v">${esc(sourceLabel(i.incident.source))}${i.incident.externalId ? ` · <span class="mono">${esc(i.incident.externalId)}</span>` : ""}</span></div>
      <div class="alertline" id="alertLine"></div>
    </div>
    ${govCard(i)}
    ${action}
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
  loadNotes(i);
  loadAlerts(i);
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
  const c = (body.metrics && body.metrics.counts) || {};
  const mt = (body.metrics && body.metrics.mttr) || {};
  const win = body.slaWindows || {};
  const contracted = Boolean(body.slaContracted);
  const single = currentSlug !== "__all__";
  const isLead = (me && me.role === "lead");
  // Alerting config is lead-only + per-client, so only fetch it when we'll render the editor.
  const eng = (single && isLead) ? (await api("GET", `/api/institutions/${encodeURIComponent(currentSlug)}/engagement`)).body.engagement : null;
  const cfg = (single && isLead) ? (await api("GET", "/api/config")).body : {};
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
    <div class="mnote"><b>${esc(slaLabel)}:</b> critical ${esc(win.critical ?? 15)}m · high ${esc(win.high ?? 60)}m · medium ${esc(win.medium ?? 240)}m · low ${esc(win.low ?? 1440)}m. ${esc(slaTail)} Time to respond is measured from alert detection, not breach start — we don't report a fabricated "mean time to detect."</div>
    ${editor}
    ${alertEditor}
  </div>`;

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

boot();
