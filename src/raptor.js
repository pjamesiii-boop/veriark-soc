// Thin client for the Raptor governed-AI platform's public API. The Veriark SOC consumes Raptor
// to GOVERN consequential response actions and to record an incident's chain of custody. Raptor
// is never embedded — it is a dependency reached over HTTP, like every Veriark/HITS vertical.
//
// Contracts (verified against the live platform handlers):
//   POST /api/authorize      {operation, attributes} -> {allowed, reason, correlation_id, recourse}
//   POST /api/events/ingest  {product_name, execution_id(UUID), events:[{event_type, event_payload, idempotency_key}]}
// Auth: Authorization: Bearer <rpt_… API key>.

export class RaptorError extends Error {}

export class RaptorClient {
  #baseUrl;
  #apiKey;
  #fetch;
  #timeoutMs;

  constructor({ baseUrl, apiKey = "", fetchImpl = globalThis.fetch, timeoutMs = Number(process.env.RAPTOR_TIMEOUT_MS || 10000) } = {}) {
    if (!baseUrl) throw new RaptorError("RaptorClient: baseUrl required");
    this.#baseUrl = baseUrl.replace(/\/+$/, "");
    this.#apiKey = apiKey;
    this.#fetch = fetchImpl;
    this.#timeoutMs = timeoutMs; // bound every call so a hung Raptor can't stall boot OR incident handling
  }

  async #post(path, body) {
    const res = await this.#fetch(this.#baseUrl + path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(this.#apiKey ? { authorization: `Bearer ${this.#apiKey}` } : {}),
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.#timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      let detail = text;
      try { detail = JSON.parse(text).error ?? text; } catch {}
      throw new RaptorError(`${path}: Raptor returned ${res.status}: ${detail}`);
    }
    return text ? JSON.parse(text) : {};
  }

  // authorize asks Raptor whether an operation is permitted under the tenant's active policy.
  // The verdict is authoritative (same path as live enforcement), not a preview.
  async authorize(operation, attributes = {}) {
    const r = await this.#post("/api/authorize", { operation, attributes });
    return {
      operation: r.operation ?? operation,
      allowed: Boolean(r.allowed),
      reason: r.reason ?? "",
      correlationId: r.correlation_id ?? "",
      recourse: r.recourse ?? [],
    };
  }

  // ingestEvents appends chain-of-custody records to Raptor's append-only, hash-chained ledger.
  // Durability guard: #post already throws on any non-2xx, but a 2xx ALONE is not proof of
  // persistence. Raptor's contract acknowledges a real write with {ok:true}; we require that ack so
  // a caller's `anchored` flag can never be a false positive if the contract ever returns a soft or
  // queued 2xx. (We do NOT assert the event count — an idempotent retry legitimately dedups.)
  async ingestEvents(productName, executionId, events) {
    const r = await this.#post("/api/events/ingest", {
      product_name: productName,
      execution_id: executionId,
      events,
    });
    if (!r || r.ok !== true) {
      throw new RaptorError(`/api/events/ingest: Raptor did not acknowledge persistence (ok!=true): ${JSON.stringify(r)}`);
    }
    return r;
  }
}
