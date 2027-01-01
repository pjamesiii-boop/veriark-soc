// Alert delivery. Vendor-neutral: an alert is an HTTP POST of a small JSON body to a webhook the
// customer (or Veriark) configures — ntfy, Slack-incoming-webhook, a custom endpoint, anything that
// accepts a POST. We never bet on a specific vendor. Delivery is best-effort-with-one-retry and the
// OUTCOME is reported honestly (sent / failed / skipped) so the alerts ledger can never show a false
// "sent". The payload is DELIBERATELY small — enough to act (ref, severity, what, where, link), never
// the evidence package or raw tool output.

import dns from "node:dns/promises";
import net from "node:net";

const TRIGGER_TITLE = Object.freeze({
  new_incident: "New incident — awaiting approval",
  sla_due_soon: "SLA due soon",
  sla_breached: "SLA breached",
  escalation: "ESCALATED — held past SLA, routed to on-call",
});

// --- SSRF guard. A webhook URL is set by a lead, but "trusted actor" is not a control: the server
// makes an OUTBOUND POST to whatever host it names, so a private/loopback/link-local target could probe
// internal services or a cloud metadata endpoint (169.254.169.254). We refuse those by default, resolving
// the hostname so a public name that points at a private IP can't slip through. On-prem clients with a
// private self-hosted receiver set SOC_ALLOW_PRIVATE_WEBHOOKS=1 to opt out (and local loopback testing).
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;              // link-local incl. 169.254.169.254 metadata
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;    // CGNAT
    return false;
  }
  const l = ip.toLowerCase();
  if (l === "::1" || l === "::") return true;
  if (l.startsWith("fe80")) return true;                  // link-local
  if (l.startsWith("fc") || l.startsWith("fd")) return true; // unique-local
  if (l.startsWith("::ffff:")) return isPrivateIp(l.slice(7)); // v4-mapped v6
  return false;
}

// Returns a reason string if posting to `urlStr` is refused, else null. Fail-closed: an unresolvable
// host is refused (we won't POST where we can't verify the destination).
export async function webhookBlockedReason(urlStr) {
  if (process.env.SOC_ALLOW_PRIVATE_WEBHOOKS === "1") return null;
  let host;
  try { host = new URL(urlStr).hostname; } catch { return "is not a valid URL"; }
  if (host === "localhost") return "resolves to a private/loopback address";
  if (net.isIP(host)) return isPrivateIp(host) ? "resolves to a private/loopback address" : null;
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); } catch { return "could not be resolved"; }
  if (addrs.some((a) => isPrivateIp(a.address))) return "resolves to a private/loopback address";
  return null;
}

// Build the alert body for one incident row. `channel` ('operator'|'client') only changes the link
// target; the facts are the same. Nothing here is secret beyond what the recipient already owns
// (the operator channel is Veriark's; the client channel is the client's own data).
export function alertPayload({ trigger, channel, row, institutionName, link }) {
  const title = TRIGGER_TITLE[trigger] || trigger;
  const sev = String(row.severity || "").toUpperCase();
  return {
    event: trigger,
    channel,
    title: `[Veriark SOC] ${title} — ${row.ref}`,
    // ntfy reads `message`/`title`/`tags`/`priority`; generic consumers read the structured fields.
    message: `${sev} · ${institutionName}\n${row.summary || "Security incident"}${row.target ? ` (${row.target})` : ""}`,
    priority: sev === "CRITICAL" ? 5 : sev === "HIGH" ? 4 : 3,
    tags: ["rotating_light", trigger],
    incident: {
      ref: row.ref,
      severity: row.severity,
      summary: row.summary,
      target: row.target,
      institution: institutionName,
      status: row.status,
      slaDueAt: row.sla_due_at ?? row.slaDueAt ?? null,
    },
    link,
  };
}

// Build the notification body for a freshly-generated periodic posture report. `channel`
// ('operator'|'client') only changes the link target. Small by design: the value headline + a link to
// the full, verifiable report — never the report content itself.
// Honest, client-facing note about the integrity seal — distinguishes "failed" (a live ledger that
// errored) from "local" (no ledger configured, so it is NOT "pending" — it is simply not enabled).
function sealNote(report) {
  if (report.anchored) return "";
  const s = report.sealState;
  if (s === "failed") return "\nNote: the external ledger seal did not complete — the report's integrity hash is still recorded locally.";
  if (s === "local") return "\nNote: this report's integrity hash is recorded locally; external ledger sealing is not enabled in this environment.";
  return "\nNote: this report's integrity hash is recorded locally.";
}

export function reportPayload({ channel, report, cadence, institutionName, link }) {
  const c = report.content || {};
  const p = c.period || {};
  const period = `${String(p.start || "").slice(0, 10)} → ${String(p.end || "").slice(0, 10)}`;
  const vs = c.valueSummary || {};
  const cad = cadence && cadence !== "on_demand" ? cadence : "security";
  return {
    event: "posture_report",
    channel,
    title: `[Veriark SOC] Your ${cad} security report is ready — ${institutionName}`,
    message: `${vs.headline || "Your security posture report is ready."}${(vs.points || []).length ? "\n• " + vs.points.join("\n• ") : ""}${sealNote(report)}`,
    priority: 3,
    tags: ["bar_chart", "posture_report"],
    report: { institution: institutionName, period, days: p.days ?? null, hash: report.hash, anchored: !!report.anchored },
    link,
  };
}

export class Notifier {
  #fetch;
  #timeoutMs;
  constructor({ fetchImpl = globalThis.fetch, timeoutMs = Number(process.env.SOC_ALERT_TIMEOUT_MS || 6000) } = {}) {
    this.#fetch = fetchImpl;
    this.#timeoutMs = timeoutMs;
  }

  // POST the payload to `url`. Returns { ok, status, detail }. One retry on a network error or 5xx;
  // a 4xx is not retried (it won't get better). Never throws — the caller records the outcome.
  async post(url, payload) {
    const blocked = await webhookBlockedReason(url);
    if (blocked) return { ok: false, status: 0, detail: `blocked: webhook ${blocked}` };
    let last = { ok: false, status: 0, detail: "no attempt" };
    for (let attempt = 1; attempt <= 2; attempt++) {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), this.#timeoutMs);
      try {
        const res = await this.#fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
          redirect: "error", // a 3xx must not bounce the POST to an unvetted internal host
          signal: ctl.signal,
        });
        clearTimeout(t);
        if (res.ok) return { ok: true, status: res.status, detail: `delivered (HTTP ${res.status})` };
        last = { ok: false, status: res.status, detail: `HTTP ${res.status}` };
        if (res.status < 500) return last; // 4xx: don't retry
      } catch (e) {
        clearTimeout(t);
        last = { ok: false, status: 0, detail: e.name === "AbortError" ? `timeout after ${this.#timeoutMs}ms` : (e.message || "network error") };
      }
    }
    return last;
  }
}
