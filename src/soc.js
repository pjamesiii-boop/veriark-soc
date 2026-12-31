// The Veriark SOC engine: governed managed-security incident response. An incident's proposed
// containment is governed by Raptor; consequential actions are HELD for a human; the approval is
// recorded in Raptor BEFORE the (irreversible) action runs; and the deliverable is an
// evidence-grade, reproducible, chain-of-custody package.
//
//   incident → Raptor authorize → deny? blocked · consequential? HELD for human
//            → approve → anchor approval in Raptor (HARD gate) → sensor contains
//            → evidence package, anchored to Raptor's ledger

import { randomUUID } from "node:crypto";
import { EvidencePackage } from "./evidence.js";

// Autonomy is DENY-BY-DEFAULT: every action is HELD for a human unless it is explicitly listed as
// auto-safe (read-only, non-consequential). AUTO_SAFE is intentionally empty — adding to it is a
// deliberate, reviewed act. This means a new/unknown action can NEVER silently auto-execute; the
// safe default is always a hold. (The sensor never gets a vote — the engine owns this.)
const AUTO_SAFE = new Set();

export const Status = Object.freeze({
  DENIED: "denied",
  HELD: "held",
  APPROVING: "approving", // claimed by an approver, in-flight — closes the double-approve race
  RESOLVED: "resolved",
  FAILED: "failed",
});

export class SOCEngine {
  // gov: object with authorize(operation, attrs) and ingestEvents(product, execId, events)
  //      (a RaptorClient; or a clearly-labeled stub for offline demo).
  // sensor: a response Sensor (vendor-neutral). product: Raptor product_name.
  // ledgerEnabled: whether gov.ingestEvents should be used as a hard provenance anchor.
  // operation overrides the governed operation string sent to Raptor (default "soc.contain").
  // Used only to demonstrate the flow against a tenant whose policy permits a different op.
  constructor({ gov, sensor, product = "veriark-soc", ledgerEnabled = true, operation = null, signer = null }) {
    if (!gov) throw new Error("SOCEngine: a governor (governance client) is required");
    this.gov = gov;
    this.sensor = sensor;
    this.product = product;
    this.ledgerEnabled = ledgerEnabled;
    this.operation = operation;
    this.signer = signer; // E3: hybrid-signs the evidence hash (crypto-agility). Optional — null = unsigned.
  }

  #autoSafe(action) { return AUTO_SAFE.has(action); }

  async #record(execId, eventType, payload) {
    if (!this.ledgerEnabled) return;
    try {
      await this.gov.ingestEvents(this.product, execId, [
        { event_type: eventType, event_payload: payload, idempotency_key: `${execId}:${eventType}` },
      ]);
    } catch { /* informational events are best-effort; the load-bearing anchors are explicit */ }
  }

  // handle governs an incident's proposed containment and returns its post-governance state.
  async handle(incident, { execId = randomUUID() } = {}) {
    const action = "contain";
    const operation = this.operation || `soc.${action}`;
    // execId may be caller-supplied: Phase 2 intake persists the incident row FIRST, then passes the
    // same execId here so ledger events can never be orphaned ahead of the row. Else we mint one.
    const state = { execId, incident, operation, status: null, decision: null, approval: null, action: null };

    let decision;
    try {
      decision = await this.gov.authorize(operation, {
        provider: "veriark-soc",
        target: incident.target,
        severity: incident.severity,
        rule: incident.rule,
        // Threat-intel context so governance can gate on enrichment (e.g. escalate/deny on a known-malicious
        // indicator). Only sent when the alert carried indicators — scalars, so a policy can match on them.
        ...(incident.intelWorst ? { intel_worst: incident.intelWorst, intel_malicious: incident.intelMalicious ?? 0 } : {}),
      });
    } catch (err) {
      // Fail CLOSED: a governance error never results in an action.
      throw new Error(`governance authorize failed (no action taken): ${err.message}`);
    }
    state.decision = decision;

    await this.#record(execId, "alert_received", { target: incident.target, severity: incident.severity, rule: incident.rule });
    await this.#record(execId, "governance_decision", {
      operation, allowed: decision.allowed, reason: decision.reason, correlation_id: decision.correlationId,
    });

    if (!decision.allowed) {
      state.status = Status.DENIED;
      return state;
    }
    if (!this.#autoSafe(action)) {
      state.status = Status.HELD; // deny-by-default: a human must approve
      await this.#record(execId, "action_held", { operation, awaiting: "human_approval" });
      return state;
    }
    return this.#resolve(state, "auto"); // only an explicitly auto-safe (read-only) action reaches here
  }

  // approve records a human approval and performs the action. The approval is anchored in Raptor
  // BEFORE the irreversible containment — if it cannot be anchored, the action is REFUSED.
  async approve(state, approver) {
    if (state.status !== Status.HELD) throw new Error(`incident ${state.incident.id} is "${state.status}", not held`);
    if (!approver) throw new Error("approver required");
    // Claim the incident SYNCHRONOUSLY, before any await — so two concurrent approve() calls
    // cannot both pass the held-guard and double-execute (TOCTOU). The second caller sees APPROVING.
    state.status = Status.APPROVING;

    if (this.ledgerEnabled) {
      try {
        await this.gov.ingestEvents(this.product, state.execId, [
          { event_type: "action_approved", event_payload: { approver, operation: state.operation }, idempotency_key: `${state.execId}:action_approved` },
        ]);
      } catch (err) {
        state.status = Status.HELD; // anchor failed → release the claim so it can be retried
        throw new Error(`refusing to act: approval could not be sealed to the ledger: ${err.message}`);
      }
    }
    state.approval = { approver, at: new Date().toISOString() };
    return this.#resolve(state, approver);
  }

  async #resolve(state, approver) {
    let res;
    try {
      res = await this.sensor.contain({ incident: state.incident }, state.incident.target);
    } catch (err) {
      state.status = Status.FAILED;
      await this.#record(state.execId, "action_failed", { error: err.message });
      throw new Error(`containment failed: ${err.message}`);
    }
    state.action = res;
    state.status = Status.RESOLVED;
    state.evidence = this.#buildEvidence(state);
    // E3 — hybrid-sign the evidence hash (Ed25519 + ML-DSA-65) so authenticity survives a quantum
    // adversary. Additive: signing never alters the hash or the anchor; unsigned if no signer.
    if (this.signer) state.evidence.signatures = this.signer.sign(state.evidence.hash);

    // Anchor the evidence to Raptor's append-only ledger — the source of tamper-evidence. A
    // failure here is surfaced (not swallowed): the action happened, but the package is marked
    // not-anchored and the error is raised.
    if (!this.ledgerEnabled) {
      state.evidence.anchored = false;
      state.evidence.anchorNote = "no live ledger connected — integrity is local-only";
      return state;
    }
    try {
      await this.gov.ingestEvents(this.product, state.execId, [
        { event_type: "action_executed", event_payload: { vendor: res.vendor, vendor_ref: res.vendorRef }, idempotency_key: `${state.execId}:action_executed` },
        { event_type: "evidence_emitted", event_payload: { hash: state.evidence.hash, correlation_id: state.decision.correlationId }, idempotency_key: `${state.execId}:evidence_emitted` },
      ]);
      state.evidence.anchored = true;
    } catch (err) {
      state.evidence.anchored = false;
      state.evidence.anchorNote = `ANCHOR FAILED: ${err.message}`;
      throw Object.assign(new Error(`action performed but evidence NOT anchored: ${err.message}`), { state });
    }
    return state;
  }

  #buildEvidence(state) {
    const i = state.incident;
    const custody = ["alert_received", "governance_decision", "action_held", "action_approved", "action_executed", "evidence_emitted"];
    return new EvidencePackage({
      incident: { id: i.id, summary: i.summary, target: i.target, severity: i.severity, detectedAt: i.detectedAt, rule: i.rule },
      decision: {
        operation: state.operation,
        allowed: state.decision.allowed,
        reason: state.decision.reason,
        correlationId: state.decision.correlationId,
      },
      approval: state.approval,
      action: state.action,
      chainOfCustody: { executionId: state.execId, events: custody },
      sources: i.sources ?? [`detection:${i.rule}`, `asset:${i.target}`],
      generatedAt: new Date().toISOString(),
    });
  }
}
