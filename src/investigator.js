// Investigator — the governed agentic SOC core (B7). It runs an AI triage INVESTIGATION on an incident
// under the SAME governance spine as every other Veriark action, with one hard structural invariant:
// it has NO sensor and NO containment path, so it CANNOT execute a response. It can only read, reason,
// and RECOMMEND — the recommendation pre-fills the existing human gate (src/soc.js approve), which a
// human still owns. "The AI proposes; governance disposes."
//
//   incident → Raptor authorize("soc.investigate")  (deny-by-default — AI reasoning is itself governed)
//            → bounded loop over READ-ONLY tools, every call recorded (transparent: what the AI saw)
//            → reasoner produces a structured triage assessment (disposition + confidence + rationale)
//            → the whole investigation sealed as a recomputable SHA-256 evidence package, anchored to
//              Raptor's ledger (tamper-evident AI analysis — provable, not asserted)
//
// Pure w.r.t. persistence (like PlaybookEngine): it returns the investigation record; the caller persists.

import { randomUUID } from "node:crypto";
import { EvidencePackage } from "./evidence.js";

export class Investigator {
  // gov: a governor (RaptorClient or labeled stub) exposing authorize() + ingestEvents().
  // reasoner: a Reasoner (StubReasoner | AnthropicReasoner) — the only non-deterministic part.
  // product: Raptor product_name. ledgerEnabled: anchor the investigation to the ledger.
  // toolBudget: max read-tool calls the agent may make (bounds cost + latency + blast radius of reads).
  constructor({ gov, reasoner, product = "veriark-soc", ledgerEnabled = true, toolBudget = Number(process.env.SOC_AGENT_TOOL_BUDGET || 6), signer = null }) {
    if (!gov) throw new Error("Investigator: a governor is required");
    if (!reasoner) throw new Error("Investigator: a reasoner is required");
    this.gov = gov;
    this.reasoner = reasoner;
    this.product = product;
    this.ledgerEnabled = ledgerEnabled;
    this.toolBudget = toolBudget;
    this.signer = signer; // E3: hybrid-signs the investigation evidence hash (crypto-agility).
    // NOTE: there is deliberately NO `sensor` here. The Investigator cannot contain, isolate, or act.
  }

  async #record(execId, eventType, payload) {
    if (!this.ledgerEnabled) return;
    try {
      await this.gov.ingestEvents(this.product, execId, [
        { event_type: eventType, event_payload: payload, idempotency_key: `${execId}:${eventType}` },
      ]);
    } catch { /* informational events are best-effort; the load-bearing anchor is explicit below */ }
  }

  // Wrap the caller's raw (tenant-bound) read tools so EVERY call is budget-counted and recorded. The
  // recording is what makes the investigation auditable — you can see exactly what the AI looked at. The
  // budget is the hard ceiling (the reasoner's own guards are advisory; this throws past the limit).
  #wrapTools(rawTools, toolCalls, execId) {
    const wrapped = {};
    for (const [name, fn] of Object.entries(rawTools)) {
      wrapped[name] = async (args = {}) => {
        if (toolCalls.length >= this.toolBudget) throw new Error(`read-tool budget (${this.toolBudget}) exhausted`);
        const entry = { tool: name, args, at: new Date().toISOString() };
        toolCalls.push(entry);
        let result;
        try { result = await fn(args); }
        catch (e) { entry.resultSummary = `error: ${e.message}`; throw e; }
        entry.resultSummary = summarizeResult(name, result);
        // best-effort anchor of the read step (transparency trail; never gates the investigation)
        this.#record(execId, "investigation_tool_call", { tool: name, summary: entry.resultSummary });
        return result;
      };
    }
    return wrapped;
  }

  // investigate runs the governed AI investigation and returns a record ready to persist. It NEVER acts.
  async investigate(incident, { rawTools = {}, execId = randomUUID(), actor = "system" } = {}) {
    // 1) Governance FIRST — a tenant policy may forbid AI investigation. Deny-by-default; fail CLOSED.
    let decision;
    try {
      decision = await this.gov.authorize("soc.investigate", {
        provider: "veriark-soc", target: incident.target, severity: incident.severity, rule: incident.rule,
        ...(incident.intelWorst ? { intel_worst: incident.intelWorst, intel_malicious: incident.intelMalicious ?? 0 } : {}),
      });
    } catch (err) {
      throw new Error(`governance authorize failed (no investigation run): ${err.message}`);
    }
    await this.#record(execId, "investigation_authorized", { allowed: decision.allowed, reason: decision.reason, correlation_id: decision.correlationId });

    if (!decision.allowed) {
      return {
        execId, status: "denied", decision, reasoner: this.reasoner.label, toolCalls: [],
        assessment: null, evidence: null,
        denyReason: decision.reason || "AI investigation is not permitted under this tenant's policy",
      };
    }

    // 2) Bounded, recorded, read-only investigation.
    const toolCalls = [];
    const tools = this.#wrapTools(rawTools, toolCalls, execId);
    let assessment, status = "complete";
    try {
      assessment = await this.reasoner.investigate({ incident, tools, budget: this.toolBudget });
    } catch (err) {
      status = "failed";
      assessment = { disposition: "inconclusive", confidence: 0, summary: "Investigation failed.", rationale: `The reasoner errored: ${err.message}`, timeline: [], scope: { entities: [], assets: [] }, recommendedAction: null, playbookSlug: null, severityAssessment: "unassessed" };
    }

    // 3) Seal the investigation as a recomputable evidence package — the AI's analysis is now PROVABLE.
    const content = {
      kind: "veriark-investigation",
      incident: { id: incident.id, ref: incident.ref, summary: incident.summary, target: incident.target, severity: incident.severity, rule: incident.rule, detectedAt: incident.detectedAt },
      governance: { operation: "soc.investigate", allowed: decision.allowed, reason: decision.reason, correlationId: decision.correlationId },
      reasoner: this.reasoner.label,
      assessment,
      sourcesConsulted: toolCalls.map((t) => ({ tool: t.tool, summary: t.resultSummary })), // exactly what the AI read
      executionId: execId,
      actor,
      generatedAt: new Date().toISOString(),
    };
    const evidence = new EvidencePackage(content);
    // E3 — hybrid-sign the AI investigation's reasoning hash (Ed25519 + ML-DSA-65). Additive; unsigned if no signer.
    if (this.signer) evidence.signatures = this.signer.sign(evidence.hash);

    // 4) Anchor to the ledger. Unlike containment, an investigation is read-only analysis, so a failed
    // anchor does NOT refuse it — we record it honestly as not-sealed (never a false "anchored").
    if (!this.ledgerEnabled) {
      evidence.anchored = false; evidence.anchorNote = "no live ledger connected — integrity is local-only";
    } else {
      try {
        await this.gov.ingestEvents(this.product, execId, [
          { event_type: "investigation_emitted", event_payload: { hash: evidence.hash, disposition: assessment.disposition, confidence: assessment.confidence, correlation_id: decision.correlationId }, idempotency_key: `${execId}:investigation_emitted` },
        ]);
        evidence.anchored = true;
      } catch (err) {
        evidence.anchored = false; evidence.anchorNote = `ANCHOR FAILED: ${err.message}`;
      }
    }

    return { execId, status, decision, reasoner: this.reasoner.label, toolCalls, assessment, evidence };
  }
}

// Compact, human-readable one-liners for the recorded tool log (what the AI saw, without dumping payloads).
function summarizeResult(name, r) {
  if (!r || typeof r !== "object") return String(r);
  if (r.error) return `error: ${r.error}`;
  switch (name) {
    case "get_enrichment": return r.worst ? `worst=${r.worst}, malicious=${r.maliciousCount ?? 0}, indicators=${r.indicatorCount ?? (r.indicators?.length ?? 0)}` : "no indicators";
    case "get_triggering_events":
    case "search_events": return `${r.events?.length ?? 0} event(s)`;
    case "find_related_incidents": return `${r.incidents?.length ?? 0} related incident(s)`;
    case "get_case_notes": return `${r.notes?.length ?? 0} note(s)`;
    default: return JSON.stringify(r).slice(0, 120);
  }
}
