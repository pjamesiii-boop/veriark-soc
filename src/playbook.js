// PlaybookEngine — the governed-SOAR core. It runs ONE step of a playbook through the exact same spine
// as a single containment (src/soc.js): Raptor authorize → deny-by-default human gate → anchor approval
// BEFORE the (possibly irreversible) action → vendor-neutral execute → recomputable evidence anchored to
// Raptor. Pure w.r.t. persistence: it operates on a step + incident and RETURNS state; the caller
// (server.js) persists via the store and advances the run. This reuses the governance primitives rather
// than creating a second, ungoverned response path.

import { randomUUID } from "node:crypto";
import { EvidencePackage } from "./evidence.js";

export class PlaybookEngine {
  constructor({ gov, sensor, product = "veriark-soc", ledgerEnabled = true, signer = null }) {
    if (!gov) throw new Error("PlaybookEngine: a governor (governance client) is required");
    this.gov = gov;
    this.sensor = sensor;
    this.product = product;
    this.ledgerEnabled = ledgerEnabled;
    this.signer = signer; // E3: hybrid-signs each playbook step's evidence hash.
  }

  async #record(execId, eventType, payload) {
    if (!this.ledgerEnabled) return;
    try {
      await this.gov.ingestEvents(this.product, execId, [
        { event_type: eventType, event_payload: payload, idempotency_key: `${execId}:${eventType}` },
      ]);
    } catch { /* informational events are best-effort; the load-bearing anchors are explicit below */ }
  }

  // Authorize a step. Returns { execId, decision, status } where status ∈ 'held' | 'denied' | 'auto'.
  // Fail CLOSED: a governance error throws (the run halts) — it never results in an action.
  async authorizeStep(step, incident) {
    const execId = randomUUID();
    let decision;
    try {
      decision = await this.gov.authorize(step.operation, {
        provider: "veriark-soc",
        target: incident.target,
        severity: incident.severity,
        rule: incident.rule,
        playbook_action: step.action,
        ...(incident.intelWorst ? { intel_worst: incident.intelWorst, intel_malicious: incident.intelMalicious ?? 0 } : {}),
      });
    } catch (err) {
      throw new Error(`governance authorize failed (no action taken): ${err.message}`);
    }
    await this.#record(execId, "governance_decision", {
      operation: step.operation, allowed: decision.allowed, reason: decision.reason,
      correlation_id: decision.correlationId, step: step.action,
    });
    if (!decision.allowed) return { execId, decision, status: "denied" };
    if (step.autoSafe) return { execId, decision, status: "auto" };
    await this.#record(execId, "action_held", { operation: step.operation, step: step.action, awaiting: "human_approval" });
    return { execId, decision, status: "held" };
  }

  // Execute a step after an authorize-allow. `approver` = the human username for a held step, or "auto"
  // for an auto-safe step. Anchors the approval BEFORE the action (hard gate: anchor fail ⇒ refuse), then
  // executes via the sensor, builds recomputable evidence, and anchors it. Returns the step's terminal state.
  async executeStep({ step, incident, decision, execId, approver }) {
    if (approver !== "auto" && this.ledgerEnabled) {
      try {
        await this.gov.ingestEvents(this.product, execId, [
          { event_type: "action_approved", event_payload: { approver, operation: step.operation, step: step.action }, idempotency_key: `${execId}:action_approved` },
        ]);
      } catch (err) {
        throw new Error(`refusing to act: approval could not be sealed to the ledger: ${err.message}`);
      }
    }
    const approval = { approver, at: new Date().toISOString() };

    let action;
    try {
      action = await this.sensor.act({ incident }, { action: step.action, target: incident.target });
    } catch (err) {
      await this.#record(execId, "action_failed", { step: step.action, error: err.message });
      return { status: "failed", approval, detail: `action failed: ${err.message}` };
    }

    const evidence = this.#buildStepEvidence({ step, incident, decision, approval, action, execId });
    if (this.signer) evidence.signatures = this.signer.sign(evidence.hash); // E3: hybrid-sign the step evidence
    if (!this.ledgerEnabled) {
      evidence.anchored = false;
      evidence.anchorNote = "no live ledger connected — integrity is local-only";
      return { status: "done", approval, action, evidence };
    }
    try {
      await this.gov.ingestEvents(this.product, execId, [
        { event_type: "action_executed", event_payload: { step: step.action, vendor: action.vendor, vendor_ref: action.vendorRef }, idempotency_key: `${execId}:action_executed` },
        { event_type: "evidence_emitted", event_payload: { hash: evidence.hash, correlation_id: decision.correlationId }, idempotency_key: `${execId}:evidence_emitted` },
      ]);
      evidence.anchored = true;
    } catch (err) {
      // The action happened but evidence could not be sealed — surface it honestly (not swallowed): the
      // step is done, but its evidence is marked NOT anchored with the reason, for review.
      evidence.anchored = false;
      evidence.anchorNote = `ANCHOR FAILED: ${err.message}`;
    }
    return { status: "done", approval, action, evidence };
  }

  #buildStepEvidence({ step, incident, decision, approval, action, execId }) {
    const i = incident;
    const custody = ["governance_decision", approval.approver === "auto" ? "action_auto" : "action_approved", "action_executed", "evidence_emitted"];
    return new EvidencePackage({
      incident: { id: i.id, summary: i.summary, target: i.target, severity: i.severity, detectedAt: i.detectedAt, rule: i.rule },
      step: { action: step.action, title: step.title, operation: step.operation, autoSafe: !!step.autoSafe },
      decision: { operation: step.operation, allowed: decision.allowed, reason: decision.reason, correlationId: decision.correlationId },
      approval,
      action,
      chainOfCustody: { executionId: execId, events: custody },
      sources: i.sources ?? [`detection:${i.rule}`, `asset:${i.target}`],
      generatedAt: new Date().toISOString(),
    });
  }
}
