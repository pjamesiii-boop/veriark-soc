const $ = (s, r = document) => r.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let me = null;

async function api(method, path, body) {
  const r = await fetch(path, { method, credentials: "same-origin", headers: { "content-type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => ({})) };
}

async function boot() {
  me = (await api("GET", "/api/portal/me")).body.client;
  if (!me) return showLogin();
  $("#loginOverlay").hidden = true;
  $("#whoName").textContent = me.displayName;
  $("#whoInst").textContent = me.institution.name;
  $("#who").hidden = false;
  $("#logout").onclick = async () => { await api("POST", "/api/portal/logout"); location.reload(); };
  await loadProgram();
  await load();
  await loadReports();
  await loadCommitments();
}

// Unified security program — the three Veriark lanes (Detect/Fix/Comply) + one cross-product proof
// ledger. Detect is live SOC data; Fix/Comply are honest, labeled seams (no fabricated data).
async function loadProgram() {
  const el = $("#program");
  if (!el) return;
  const d = (await api("GET", "/api/portal/program")).body || {};
  const lanes = d.lanes || [];
  const proof = d.proof || [];
  const degraded = d.degraded || 0;
  if (!lanes.length) { el.hidden = true; return; }
  el.hidden = false;
  const laneCard = (l) => `
    <div class="lane ${l.live ? "" : "off"}">
      <div class="lh"><span class="lt">${esc(l.title)}</span><span class="pill ${l.live ? "on" : "soon"}">${l.live ? "Active" : "Connecting"}</span></div>
      <div class="lp">${esc(l.product)}</div>
      ${l.live && l.stats ? l.stats.map((s) => `<div class="lstat"><span>${esc(s.label)}</span><b>${esc(s.v)}</b></div>`).join("") : `<p class="lb">${esc(l.blurb || "")}</p>`}
    </div>`;
  const seal = (r) => {
    if (r.anchored) return `<span class="pseal s">✓ sealed to ledger</span>`;
    if (r.anchored === false) return `<span class="pseal u">integrity recorded</span>`;
    return `<span class="pseal u">verifiable report</span>`;
  };
  const precRow = (r) => `
    <a class="prec" href="${esc(r.verifyUrl)}" target="_blank" rel="noopener">
      <span class="pk">${esc(r.kind)}</span>
      <span class="pt"><span class="ptt">${esc(r.title)}</span>${r.hash ? `<div class="ph">${esc(String(r.hash).slice(0, 24))}…</div>` : ""}</span>
      ${seal(r)}
      <span class="po">Verify ↗</span>
    </a>`;
  el.innerHTML = `
    <div class="lanes">${lanes.map(laneCard).join("")}</div>
    <div class="ledger">
      <h2>Proof ledger</h2>
      <p class="lsub">One verifiable record for every action across your program. Open any record to recompute its hash and confirm it independently — you don't have to take our word for it.</p>
      ${degraded > 0 ? `<div class="degraded">${esc(degraded)} record${degraded === 1 ? "" : "s"} could not be read and ${degraded === 1 ? "is" : "are"} excluded from the totals above — flagged for Veriark review.</div>` : ""}
      ${proof.length
        ? proof.map(precRow).join("")
        : `<div class="empty-l">No proof records yet. When Veriark acts on your behalf, each action lands here as an independently verifiable artifact.</div>`}
    </div>`;
}

// D5 — the client's periodic, verifiable security-posture reports.
async function loadReports() {
  const el = $("#reports");
  if (!el) return;
  const reports = ((await api("GET", "/api/portal/posture-reports")).body || {}).reports || [];
  if (!reports.length) { el.hidden = true; return; }
  el.hidden = false;
  const fmtD = (t) => new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "2-digit" });
  el.innerHTML = `<h2>Security posture reports</h2>
    <div class="reps">${reports.map((r) => `
      <a class="rep" href="/api/portal/posture-reports/${esc(r.id)}.html" target="_blank" rel="noopener">
        <div class="rt">${esc(fmtD(r.periodStart))} – ${esc(fmtD(r.periodEnd))}</div>
        <div class="rm">${esc(r.cadence === "on_demand" ? "on demand" : r.cadence)} · ${r.anchored ? "✓ sealed to ledger" : "integrity local-only"}</div>
        <span class="ro">Open ↗</span>
      </a>`).join("")}</div>`;
}

async function loadCommitments() {
  const d = (await api("GET", "/api/portal/engagement")).body;
  const e = d.engagement, tf = d.trustFloor;
  if (!e) return;
  const el = $("#commit");
  el.hidden = false;
  const dpa = e.dpa_version ? `${esc(e.dpa_version)} · accepted ${e.dpa_accepted_at ? new Date(e.dpa_accepted_at).toLocaleDateString() : "—"}` : "not on file";
  el.innerHTML = `
    <h2>Your data handling</h2>
    <div class="terms">
      <div><span>Data residency</span><b>${esc(e.data_residency)}</b></div>
      <div><span>Access scope</span><b>${esc(e.access_scope)}</b></div>
      <div><span>Retention</span><b>${esc(e.retention_days)} days, then purged</b></div>
      <div><span>Data-processing agreement</span><b>${dpa}</b></div>
    </div>
    <h2 style="margin-top:22px">What Veriark will not do</h2>
    <ul>${(tf.willNotDo || []).map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    <p class="muted"><a href="/trust" target="_blank" rel="noopener">Read the full published trust floor ↗</a> — ${esc(tf.note)}</p>`;
}

function showLogin() {
  $("#who").hidden = true;
  $("#loginOverlay").hidden = false;
  $("#loginForm").onsubmit = async (e) => {
    e.preventDefault();
    const btn = $("#loginBtn"); btn.disabled = true; btn.textContent = "Signing in…";
    const r = await api("POST", "/api/portal/login", { username: $("#u").value, password: $("#pw").value });
    if (r.status === 200) { location.reload(); return; }
    const err = $("#loginErr"); err.hidden = false; err.textContent = r.body.error || "Sign-in failed";
    btn.disabled = false; btn.textContent = "Sign in";
  };
  $("#u").focus();
}

const STATUS = {
  resolved: ["b-resolved", "Resolved — contained"], held: ["b-held", "In progress"],
  approving: ["b-held", "In progress"], ingesting: ["b-held", "Received"],
  denied: ["b-other", "Blocked by policy"], rejected: ["b-other", "No action taken"], failed: ["b-other", "Needs review"],
};
function badge(st) { const [c, t] = STATUS[st] || ["b-other", st]; return `<span class="badge ${c}">${esc(t)}</span>`; }
const fmtDate = (d) => { try { return new Date(d).toLocaleString(); } catch { return String(d); } };

async function load() {
  const d = (await api("GET", "/api/portal/incidents")).body;
  $("#head").textContent = `Your security program${d.institution ? ` — ${d.institution.name}` : ""}`;
  const list = $("#list");
  const incidents = d.incidents || [];
  const incHead = $("#incHead");
  if (!incidents.length) {
    if (incHead) incHead.hidden = true;
    list.innerHTML = `<div class="empty"><div class="eh">No incidents on record</div><div>Your environment is quiet. When Veriark handles a security event for you, it will appear here with a verifiable report.</div></div>`;
    return;
  }
  if (incHead) incHead.hidden = false;
  list.innerHTML = incidents.map((i) => `
    <div class="inc">
      <span class="sev ${esc(i.incident.severity)}" aria-hidden="true"></span>
      <div>
        <div class="t">${esc(i.incident.summary)}</div>
        <div class="m">${esc(i.ref)} · ${esc(i.incident.target)} · ${esc(i.incident.severity)} · ${esc(fmtDate(i.incident.detectedAt))}</div>
      </div>
      <div class="r">
        ${badge(i.status)}
        ${i.qa && i.qa.signed ? `<span class="qa">✓ QA-signed</span>` : ""}
        ${i.resolved ? `<a class="btn primary" style="padding:6px 12px" href="/api/portal/incidents/${esc(i.id)}/report.html" target="_blank" rel="noopener">View evidence report ↗</a>` : ""}
      </div>
    </div>`).join("");
}

boot();
