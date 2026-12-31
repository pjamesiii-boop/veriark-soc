// The evidence package IS the Veriark product ("we make the evidence the product"). It is a
// reproducible, source-cited, chain-of-custody record of a governed incident response — defensible
// to a regulator, a board, or a court. Its SHA-256 is an INTEGRITY digest; its tamper-EVIDENCE
// comes from that digest being chained into Raptor's append-only ledger (the `anchored` flag
// reports whether that happened — verify anchoring against Raptor, not the local flag).

import { createHash } from "node:crypto";

// canonicalize sorts object keys recursively so the digest is deterministic regardless of field
// insertion order.
export function canonicalize(v) {
  if (v === undefined) return null; // JSON.stringify drops `undefined`; normalize so it still binds in the digest
  if (Array.isArray(v)) return v.map(canonicalize);
  if (v && typeof v === "object") {
    return Object.keys(v).sort().reduce((o, k) => { o[k] = canonicalize(v[k]); return o; }, {});
  }
  return v;
}

export function sha256(obj) {
  return createHash("sha256").update(JSON.stringify(canonicalize(obj))).digest("hex");
}

export class EvidencePackage {
  // content holds only governance-grade fields; hash/anchored are metadata kept OUTSIDE content
  // so the digest is stable and anchoring status never alters it.
  constructor(content) {
    this.content = content;
    this.hash = sha256(content);
    this.anchored = false;
    this.anchorNote = "";
    // E3 — algorithm-tagged hybrid signatures over `hash` (set by the signer after construction). Kept
    // OUTSIDE `content` so signing never changes the digest; null = unsigned (older evidence stays valid).
    this.signatures = null;
  }

  // verify recomputes the integrity digest over the content. It is an UNKEYED checksum, not a
  // signature: it proves this content is internally consistent and uncorrupted, but anyone who can
  // edit the content can also recompute the hash — so `verify()===true` is NOT proof of authenticity.
  // Authenticity/tamper-evidence comes from the digest being anchored in Raptor's append-only ledger
  // (check `anchored`, and compare against the hash recorded in Raptor at emit time).
  verify() { return this.hash === sha256(this.content); }

  // renderReport produces the human-readable, defensible work product.
  renderReport() {
    const c = this.content;
    const L = [];
    L.push("VERIARK — GOVERNED INCIDENT RESPONSE · EVIDENCE PACKAGE");
    L.push("=".repeat(60));
    L.push(`Incident      : ${c.incident.id} — ${c.incident.summary}`);
    L.push(`Asset / target: ${c.incident.target}  (severity ${c.incident.severity})`);
    L.push(`Detected      : ${c.incident.detectedAt}`);
    L.push("");
    L.push("GOVERNANCE (Raptor)");
    L.push(`  Operation       : ${c.decision.operation}`);
    L.push(`  Verdict         : ${c.decision.allowed ? "ALLOWED" : "DENIED"} — ${c.decision.reason}`);
    L.push(`  Correlation id  : ${c.decision.correlationId}`);
    L.push("");
    L.push("HUMAN AUTHORIZATION");
    L.push(`  Approved by     : ${c.approval ? c.approval.approver : "(not approved)"}`);
    if (c.approval) L.push(`  Approved at     : ${c.approval.at}`);
    L.push("");
    L.push("RESPONSE ACTION");
    if (c.action) {
      L.push(`  ${c.action.vendor} → ${c.action.action} on ${c.action.target}  (ref ${c.action.vendorRef})`);
    } else {
      L.push("  (none performed)");
    }
    L.push("");
    L.push("CHAIN OF CUSTODY (anchored to Raptor's append-only ledger)");
    L.push(`  Raptor execution id: ${c.chainOfCustody.executionId}`);
    for (const e of c.chainOfCustody.events) L.push(`   • ${e}`);
    L.push("");
    L.push("SOURCES");
    for (const s of c.sources) L.push(`   • ${s}`);
    L.push("");
    L.push(`Generated   : ${c.generatedAt}`);
    L.push(`Integrity   : sha256 ${this.hash}`);
    L.push(`Recompute   : ${this.verify() ? "VALID ✓" : "INVALID ✗"}`);
    L.push(`Anchored    : ${this.anchored ? "YES ✓ (chained into Raptor's ledger)" : `NO — ${this.anchorNote}`}`);
    return L.join("\n");
  }
}
