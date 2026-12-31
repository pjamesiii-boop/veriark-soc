// The REASONER is the "brain" of the governed agentic SOC (B7) — the only non-deterministic part, kept
// behind a narrow seam so the governance, tool-access, recording, and anchoring around it stay
// deterministic and testable. Two implementations, same pattern as the rest of the stack (MockSensor ↔
// ProcuredSensor, stub ↔ live Raptor):
//   • StubReasoner      — deterministic, works with NO model connected. Honestly labeled "simulated
//                         analyst"; it still exercises real read-tools so the investigation is genuine,
//                         just rule-derived rather than model-reasoned.
//   • AnthropicReasoner — a real Claude agent (activates when ANTHROPIC_API_KEY is set), running a
//                         BOUNDED tool-use loop over the SAME read-only tools.
//
// Contract: investigate({ incident, tools, budget }) -> assessment. `tools` is a map of
// name -> async fn(args) that are ALREADY wrapped by the Investigator (each call is authorized-once,
// budget-counted, and recorded). The reasoner only decides WHICH to call and reasons over the results.
// The reasoner NEVER acts — `recommendedAction` is a proposal the human gate still owns.

export const DISPOSITIONS = Object.freeze(["contain", "monitor", "dismiss_false_positive", "run_playbook", "inconclusive"]);

// Shape every reasoner must return. Kept small + serializable (it becomes the anchored evidence).
function normalizeAssessment(a, { fallbackTarget } = {}) {
  const disposition = DISPOSITIONS.includes(a?.disposition) ? a.disposition : "inconclusive";
  let confidence = Number(a?.confidence);
  if (!Number.isFinite(confidence)) confidence = 0;
  confidence = Math.max(0, Math.min(1, confidence));
  const rec = a?.recommendedAction && typeof a.recommendedAction === "object" ? a.recommendedAction : null;
  return {
    disposition,
    confidence,
    severityAssessment: String(a?.severityAssessment || "").slice(0, 40) || "unassessed",
    summary: String(a?.summary || "").slice(0, 2000),
    timeline: Array.isArray(a?.timeline) ? a.timeline.map((t) => String(t).slice(0, 300)).slice(0, 20) : [],
    scope: {
      entities: Array.isArray(a?.scope?.entities) ? a.scope.entities.map((e) => String(e).slice(0, 120)).slice(0, 20) : [],
      assets: Array.isArray(a?.scope?.assets) ? a.scope.assets.map((e) => String(e).slice(0, 120)).slice(0, 20) : [],
    },
    rationale: String(a?.rationale || "").slice(0, 4000),
    // A proposal only — the Investigator enforces that this never auto-executes.
    recommendedAction: disposition === "contain"
      ? { operation: "soc.contain", target: rec?.target || fallbackTarget || null }
      : null,
    playbookSlug: disposition === "run_playbook" ? (a?.playbookSlug ? String(a.playbookSlug).slice(0, 120) : null) : null,
  };
}

// ---- Deterministic stub: a genuine investigation without a live model ----
// It calls real read-tools (so the watchable steps + anchored inputs are real), then derives a defensible
// disposition from the hard signals (threat-intel verdict, severity, related history). Rule-based, honest.
export class StubReasoner {
  get label() { return "stub"; }

  async investigate({ incident, tools, budget = 6 }) {
    const used = [];
    const call = async (name, args = {}) => { used.push(name); try { return await tools[name](args); } catch (e) { return { error: e.message }; } };

    const timeline = [];
    const entities = [];
    const assets = incident.target ? [incident.target] : [];

    // 1) threat-intel on any indicators the alert carried
    let intel = null;
    if (used.length < budget) { intel = await call("get_enrichment"); }
    const worst = incident.intelWorst || intel?.worst || null;
    const malicious = Number(incident.intelMalicious ?? intel?.maliciousCount ?? 0);
    if (worst) timeline.push(`Threat-intel: worst indicator reputation = ${worst}${malicious ? ` (${malicious} known-malicious)` : ""}.`);

    // 2) the raw events behind the detection (or a targeted search)
    if (used.length < budget) {
      const evs = incident.source === "veriark-detection" ? await call("get_triggering_events") : await call("search_events", { q: incident.target, sinceMins: 1440 });
      const n = evs?.events?.length ?? 0;
      if (n) {
        timeline.push(`Correlated ${n} raw event${n === 1 ? "" : "s"} tied to this detection.`);
        for (const e of evs.events.slice(0, 5)) {
          const ip = e.data?.source_ip || e.data?.dest_ip; if (ip && !entities.includes(ip)) entities.push(ip);
          const act = e.data?.actor; if (act && !entities.includes(act)) entities.push(act);
        }
      }
    }

    // 3) prior incidents on the same asset/rule — is this a pattern?
    let related = null;
    if (used.length < budget) { related = await call("find_related_incidents"); }
    const relN = related?.incidents?.length ?? 0;
    if (relN) timeline.push(`Found ${relN} prior incident${relN === 1 ? "" : "s"} on this asset/rule — recurring pattern.`);

    // Disposition from hard signals (deny-by-default toward human review for anything consequential).
    const sev = String(incident.severity || "").toLowerCase();
    let disposition, confidence, rationale;
    if (malicious > 0 || worst === "malicious") {
      disposition = "contain"; confidence = 0.86;
      rationale = `A known-malicious indicator is present${relN ? " and this asset has prior related incidents" : ""}. The detection (${incident.rule}) on ${incident.target} warrants containment. Recommending containment for human approval — not executed.`;
    } else if (sev === "critical" || sev === "high") {
      disposition = "contain"; confidence = relN ? 0.72 : 0.64;
      rationale = `High-severity detection (${incident.rule}) on ${incident.target}${relN ? "; recurring on this asset" : ""}. No confirmed-malicious indicator, but severity + correlation justify containment pending human approval.`;
    } else if (sev === "low" && !relN && malicious === 0) {
      disposition = "monitor"; confidence = 0.55;
      rationale = `Low-severity, no malicious indicators and no prior pattern on ${incident.target}. Recommend monitoring rather than containment; revisit if signal recurs.`;
    } else {
      disposition = "monitor"; confidence = 0.5;
      rationale = `Signals are mixed for ${incident.rule} on ${incident.target}. Insufficient evidence to justify containment; recommend monitoring and analyst review.`;
    }

    return normalizeAssessment({
      disposition, confidence,
      severityAssessment: (sev === "critical" || sev === "high") ? `agrees: ${sev}` : `holds: ${sev || "unknown"}`,
      summary: `Simulated-analyst investigation of ${incident.rule} on ${incident.target}: ${timeline.length} line(s) of evidence reviewed across ${used.length} read-tool call(s).`,
      timeline, scope: { entities, assets }, rationale,
      recommendedAction: { target: incident.target },
    }, { fallbackTarget: incident.target });
  }
}

// ---- Live Claude agent: bounded tool-use loop over the same read-only tools ----
const TOOL_SCHEMAS = [
  { name: "get_enrichment", description: "Threat-intelligence reputation for any indicators (IPs/domains/hashes) in the alert.", input_schema: { type: "object", properties: {} } },
  { name: "get_triggering_events", description: "The raw correlated events that triggered this detection (if it is a Veriark detection).", input_schema: { type: "object", properties: {} } },
  { name: "search_events", description: "Search the tenant's raw event store.", input_schema: { type: "object", properties: { eventType: { type: "string" }, field: { type: "string" }, value: { type: "string" }, q: { type: "string", description: "free-text match" }, sinceMins: { type: "number" } } } },
  { name: "find_related_incidents", description: "Prior incidents on the same asset/rule — detect recurring patterns.", input_schema: { type: "object", properties: {} } },
  { name: "get_case_notes", description: "Analyst notes already recorded on this incident.", input_schema: { type: "object", properties: {} } },
  {
    name: "submit_assessment", description: "Finish the investigation with your triage verdict. You MUST call this exactly once to conclude.",
    input_schema: {
      type: "object",
      properties: {
        disposition: { type: "string", enum: DISPOSITIONS },
        confidence: { type: "number", description: "0..1" },
        severityAssessment: { type: "string", description: "e.g. 'agrees: high' or 'downgrades: medium'" },
        summary: { type: "string" },
        timeline: { type: "array", items: { type: "string" } },
        scope: { type: "object", properties: { entities: { type: "array", items: { type: "string" } }, assets: { type: "array", items: { type: "string" } } } },
        rationale: { type: "string" },
        recommendedAction: { type: "object", properties: { target: { type: "string" } }, description: "only when disposition=contain" },
        playbookSlug: { type: "string", description: "only when disposition=run_playbook" },
      },
      required: ["disposition", "confidence", "summary", "rationale"],
    },
  },
];

const SYSTEM = `You are a senior SOC analyst performing a triage INVESTIGATION on a security incident for a managed-security client. You work under a governance system: you may ONLY read — you cannot take any containment or response action. Your job is to investigate using the read-only tools, then submit a triage verdict with a RECOMMENDATION that a human analyst will review and approve or decline.

Be decisive but calibrated. Use the tools to gather evidence before concluding — prefer get_enrichment and get_triggering_events (or search_events) early. Keep tool use focused. When you have enough to judge, call submit_assessment exactly once. Recommend "contain" only when evidence (malicious indicator, strong correlation, or high severity + pattern) justifies it; otherwise "monitor" or "dismiss_false_positive". Your recommendation is a proposal — never assume it executes.`;

// Prompt-caching (COST-SAFETY gate Rule A): the system prompt + tool schemas are byte-identical on every
// loop turn AND across every investigation. Marking the end of the stable prefix caches it (≈90% cheaper
// on a cache hit, 5-min TTL) instead of re-billing the fixed system+tools tokens on each of the up-to-8
// turns per run. cache_control on the LAST tool caches the whole tools block up to it; on the system block
// caches the system prompt.
const SYSTEM_BLOCKS = [{ type: "text", text: SYSTEM, cache_control: { type: "ephemeral" } }];
const CACHED_TOOLS = TOOL_SCHEMAS.map((t, i) => (i === TOOL_SCHEMAS.length - 1 ? { ...t, cache_control: { type: "ephemeral" } } : t));

export class AnthropicReasoner {
  #apiKey; #model; #fetch; #timeoutMs; #maxTokens;
  constructor({ apiKey, model = process.env.SOC_AGENT_MODEL || "claude-sonnet-4-6", fetchImpl = globalThis.fetch, timeoutMs = Number(process.env.SOC_AGENT_TIMEOUT_MS || 60000), maxTokens = 2048 } = {}) {
    if (!apiKey) throw new Error("AnthropicReasoner: apiKey required");
    this.#apiKey = apiKey; this.#model = model; this.#fetch = fetchImpl; this.#timeoutMs = timeoutMs; this.#maxTokens = maxTokens;
  }
  get label() { return `anthropic:${this.#model}`; }

  async #message(messages) {
    const res = await this.#fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": this.#apiKey, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model: this.#model, max_tokens: this.#maxTokens, system: SYSTEM_BLOCKS, tools: CACHED_TOOLS, messages }),
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`Anthropic ${res.status}: ${text.slice(0, 300)}`);
    return JSON.parse(text);
  }

  async investigate({ incident, tools, budget = 6 }) {
    const messages = [{
      role: "user",
      content: `Investigate this incident and submit your verdict.\n\n${JSON.stringify({
        ref: incident.ref, summary: incident.summary, target: incident.target, severity: incident.severity,
        rule: incident.rule, source: incident.source, detectedAt: incident.detectedAt,
        indicators: incident.indicators || null, intelWorst: incident.intelWorst || null,
      }, null, 2)}`,
    }];
    let calls = 0;
    // Hard stop at budget+2 model turns so a model that never submits can't loop forever.
    for (let turn = 0; turn < budget + 2; turn++) {
      const reply = await this.#message(messages);
      messages.push({ role: "assistant", content: reply.content });
      const toolUses = (reply.content || []).filter((b) => b.type === "tool_use");
      if (!toolUses.length) {
        // Model stopped without a tool call — ask it once to conclude, else inconclusive.
        messages.push({ role: "user", content: "Call submit_assessment now to conclude." });
        continue;
      }
      const results = [];
      for (const tu of toolUses) {
        if (tu.name === "submit_assessment") {
          return normalizeAssessment(tu.input, { fallbackTarget: incident.target });
        }
        // Enforce the read-tool budget; past it, tell the model to conclude.
        let out;
        if (calls >= budget) out = { error: "tool budget exhausted — call submit_assessment now" };
        else { calls++; try { out = (await tools[tu.name]?.(tu.input || {})) ?? { error: "unknown tool" }; } catch (e) { out = { error: e.message }; } }
        results.push({ type: "tool_result", tool_use_id: tu.id, content: JSON.stringify(out).slice(0, 8000) });
      }
      messages.push({ role: "user", content: results });
    }
    // Never concluded within budget — honest inconclusive (the Investigator records reasoner + tools used).
    return normalizeAssessment({ disposition: "inconclusive", confidence: 0, summary: "The agent did not reach a verdict within its tool budget.", rationale: "Investigation exceeded the bounded tool-use budget without a submitted assessment." }, { fallbackTarget: incident.target });
  }
}

// Factory: live model when a key is present, else the honest deterministic stub.
export function makeReasoner({ apiKey = process.env.ANTHROPIC_API_KEY || "", fetchImpl } = {}) {
  if (apiKey) return new AnthropicReasoner({ apiKey, fetchImpl });
  return new StubReasoner();
}
