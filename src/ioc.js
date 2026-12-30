// IOC extraction — pull indicators of compromise (IPs, domains, file hashes) out of an alert's free
// text so they can be enriched with reputation. Pure + deterministic, vendor-neutral. Conservative by
// design: it would rather miss a borderline token than mint a false indicator (a false IOC that enriches
// to "malicious" would mislead an analyst and the governance decision).

const RE = {
  sha256: /\b[a-f0-9]{64}\b/gi,
  md5: /\b[a-f0-9]{32}\b/gi,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  // domain: labels + a 2–24 letter TLD. Won't match IPs (numeric TLD) or redacted "x.x" (1-char TLD).
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi,
};
const FILE_EXT = /\.(exe|dll|js|mjs|ts|dat|bin|sys|bat|cmd|ps1|sh|py|zip|rar|7z|docx?|xlsx?|pptx?|pdf|png|jpe?g|gif|csv|txt|log|json|ya?ml|html?)$/i;
const PRIVATE_IP = /^(?:10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;

// Classify a single explicit indicator string → a type (or null if it doesn't look like an IOC).
export function classifyIoc(value) {
  // Fresh, anchored, NON-global patterns — never reuse the /g regexes above with .test() (stateful lastIndex).
  const v = String(value || "").trim().toLowerCase();
  if (!v) return null;
  if (/^[a-f0-9]{64}$/.test(v)) return "sha256";
  if (/^[a-f0-9]{32}$/.test(v)) return "md5";
  if (/^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/.test(v)) return "ipv4";
  if (!FILE_EXT.test(v) && /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/.test(v)) return "domain";
  return null;
}

// Extract deduped indicators from any number of text fields and/or explicit indicator lists.
// `explicit` entries may be strings or { type, value }. Returns [{ type, value, private? }].
export function extractIocs({ texts = [], explicit = [] } = {}) {
  const found = new Map(); // "type:value" → entry (dedupe)
  const add = (type, raw) => {
    const value = String(raw).toLowerCase();
    const key = `${type}:${value}`;
    if (found.has(key)) return;
    const entry = { type, value };
    if (type === "ipv4" && PRIVATE_IP.test(value)) entry.private = true; // internal IP — low intel value, flagged not dropped
    found.set(key, entry);
  };

  const blob = [].concat(texts).filter(Boolean).join(" \n ");
  for (const m of blob.matchAll(RE.sha256)) add("sha256", m[0]);
  for (const m of blob.matchAll(RE.md5)) add("md5", m[0]);        // \b ensures a 64-hex sha256 is never matched as md5
  for (const m of blob.matchAll(RE.ipv4)) {
    const val = m[0];
    // A dotted-quad is ambiguous with version strings/netmasks. Skip the obvious non-IOCs: a quad right
    // after "v"/"version" (e.g. "nginx version 1.2.3.4"), and netmask / reserved-class-E shapes (255.*,
    // 0.0.0.0) that are never a legitimate routable source indicator. (True IP-vs-version is inherent.)
    const before = blob.slice(Math.max(0, m.index - 12), m.index);
    if (/\bv(?:er(?:sion)?)?\.?\s*$/i.test(before)) continue;
    if (/^255\./.test(val) || val === "0.0.0.0") continue;
    add("ipv4", val);
  }
  for (const m of blob.matchAll(RE.domain)) {
    const d = m[0].toLowerCase();
    if (FILE_EXT.test(d)) continue; // "payload.exe" is a filename, not a domain
    add("domain", d);
  }

  for (const e of [].concat(explicit).filter(Boolean)) {
    if (typeof e === "string") { const t = classifyIoc(e); if (t) add(t, e.trim()); }
    else if (e && e.value) { const t = e.type && ["ipv4", "domain", "sha256", "md5"].includes(e.type) ? e.type : classifyIoc(e.value); if (t) add(t, String(e.value).trim()); }
  }

  return [...found.values()];
}

export const IOC_TYPE_LABEL = Object.freeze({ ipv4: "IP address", domain: "Domain", sha256: "File hash (SHA-256)", md5: "File hash (MD5)" });
