// IncidentStore is the ONLY path to incident data, and every method is scoped by institution_id.
// There is no unscoped read — tenant isolation is a property of this repository (the Phase-1
// mechanism; see migrations/001_core.sql on why DB-level RLS is deferred to Phase 3). It also owns
// the at-most-once approval claim, which persistence reintroduces at the row level (two concurrent
// HTTP approvals would otherwise each load a 'held' row and double-execute).

import { EvidencePackage, canonicalize } from "./evidence.js";
import { slaDueAt } from "./sla.js";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";

const sha256hex = (s) => createHash("sha256").update(s).digest("hex");

// Canonical serialization of an audit entry for hashing — FIXED key order + explicit null normalization,
// so the hash is stable and reproducible on read-back (the same function runs at write and at verify).
const auditCanonical = (e) => JSON.stringify({
  institution_id: e.institutionId ?? null,
  actor_kind: e.actorKind,
  actor: e.actor,
  incident_id: e.incidentId ?? null,
  action: e.action,
  detail: e.detail ?? null,
  at: e.at,
});

export class IncidentStore {
  constructor(db) { this.db = db; }

  // ---- institutions (tenants) ----

  async createInstitution({ name, slug, raptorTenant = null }) {
    const token = "vgi_" + randomBytes(24).toString("hex");
    const r = await this.db.query(
      `INSERT INTO institutions (name, slug, raptor_tenant, ingest_token_hash) VALUES ($1, $2, $3, $4)
       ON CONFLICT (slug) DO UPDATE SET name = EXCLUDED.name, raptor_tenant = EXCLUDED.raptor_tenant
       RETURNING *, (xmax = 0) AS inserted`,
      [name, slug, raptorTenant, sha256hex(token)]);
    const row = r.rows[0];
    // We store only the token's HASH. The plaintext is knowable only at creation; on a conflict
    // (re-provisioning an existing institution) the stored token is unchanged and we return null.
    const ingestToken = row.inserted ? token : null;
    delete row.inserted;
    return { ...row, ingestToken };
  }

  // authenticateIngest returns the institution iff the presented ingest token matches its stored
  // hash (constant-time). This is the intake surface's own machine-auth — distinct from operator/
  // console auth (Phase 3) — so a source can only post alerts into the institution it was issued for.
  async authenticateIngest(slug, token) {
    const inst = await this.getInstitutionBySlug(slug);
    if (!inst || !inst.ingest_token_hash || !token) return null;
    const a = Buffer.from(sha256hex(token)), b = Buffer.from(inst.ingest_token_hash);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
    return inst;
  }

  async listInstitutions() {
    // public shape — never expose ingest_token_hash (a credential-adjacent secret) on an API response
    return (await this.db.query("SELECT id, name, slug, raptor_tenant, incident_seq, created_at FROM institutions ORDER BY name")).rows;
  }

  async getInstitutionBySlug(slug) {
    return (await this.db.query("SELECT * FROM institutions WHERE slug = $1", [slug])).rows[0] ?? null;
  }

  // Offboard an institution: permanently delete it and ALL its data. The FK constraints cascade
  // (incidents, client_users, client_sessions, access_log all REFERENCE institutions ON DELETE CASCADE;
  // client_sessions cascades transitively via client_users). Count and delete run in ONE transaction
  // so the reported rowcounts exactly match what was removed (no count/delete race).
  // (Raptor's append-only ledger is immutable and unaffected by this.)
  async deleteInstitution(institutionId) {
    return this.db.withTx(async (c) => {
      const count = async (tbl) => (await c.query(`SELECT count(*)::int AS n FROM ${tbl} WHERE institution_id = $1`, [institutionId])).rows[0].n;
      // incidents + client_users CASCADE (erased); access_log DETACHES (institution_id → NULL) so the
      // tamper-evident audit — including the record of this offboard — is RETAINED, not destroyed.
      const removed = { incidents: await count("incidents"), clients: await count("client_users"), auditRetained: await count("access_log") };
      await c.query("DELETE FROM institutions WHERE id = $1", [institutionId]);
      return removed;
    });
  }

  // ---- incidents (always tenant-scoped) ----

  // saveNew persists a just-governed incident (a SOCEngine state object) under an institution,
  // assigning a gapless per-institution ref and the severity-derived SLA deadline, atomically.
  async saveNew(institutionId, state) {
    const i = state.incident;
    const due = slaDueAt(i.detectedAt, i.severity);
    return this.db.withTx(async (c) => {
      const seqRow = (await c.query(
        `UPDATE institutions SET incident_seq = incident_seq + 1 WHERE id = $1 RETURNING incident_seq`,
        [institutionId])).rows[0];
      if (!seqRow) throw new Error(`unknown institution ${institutionId}`);
      const ref = `INC-${new Date(i.detectedAt).getUTCFullYear()}-${String(seqRow.incident_seq).padStart(4, "0")}`;
      const r = await c.query(
        `INSERT INTO incidents
           (institution_id, ref, exec_id, operation, status, severity, summary, target, rule,
            sources, detected_at, sla_due_at, decision, approval, action, evidence)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
         RETURNING *`,
        [institutionId, ref, state.execId, state.operation, state.status, i.severity, i.summary,
         i.target, i.rule ?? null, JSON.stringify(i.sources ?? []), i.detectedAt, due,
         jsonOrNull(state.decision), jsonOrNull(state.approval), jsonOrNull(state.action),
         jsonOrNull(state.evidence ? evidenceJson(state.evidence) : null)]);
      return r.rows[0];
    });
  }

  async get(institutionId, id) {
    return (await this.db.query(
      "SELECT * FROM incidents WHERE institution_id = $1 AND id = $2", [institutionId, id])).rows[0] ?? null;
  }

  // --- case management: assignment (mutable metadata) + append-only analyst notes (operational) ---
  async assignIncident(institutionId, id, analystId) {
    const r = await this.db.query(
      "UPDATE incidents SET assigned_analyst_id = $3, updated_at = now() WHERE institution_id = $1 AND id = $2 RETURNING *",
      [institutionId, id, analystId || null]);
    return r.rows[0] ?? null;
  }
  async addNote(institutionId, incidentId, { authorAnalystId, authorName, body }) {
    const r = await this.db.query(
      `INSERT INTO case_notes (incident_id, institution_id, author_analyst_id, author_name, body)
       VALUES ($1,$2,$3,$4,$5) RETURNING id, author_name, body, created_at`,
      [incidentId, institutionId, authorAnalystId || null, authorName, body]);
    return r.rows[0];
  }
  async listNotes(institutionId, incidentId) {
    return (await this.db.query(
      "SELECT id, author_name, body, created_at FROM case_notes WHERE institution_id = $1 AND incident_id = $2 ORDER BY created_at ASC",
      [institutionId, incidentId])).rows;
  }

  async list(institutionId, { status } = {}) {
    const params = [institutionId];
    let sql = "SELECT * FROM incidents WHERE institution_id = $1";
    if (status) { params.push(status); sql += ` AND status = $${params.length}`; }
    sql += " ORDER BY created_at DESC";
    return (await this.db.query(sql, params)).rows;
  }

  // Cross-institution triage view (operators see every tenant — this is the unified SOC queue).
  // Prioritizes what needs action: awaiting-approval first, then by severity, then SLA urgency. Capped.
  async listAll({ limit = 300, scopeIds = null } = {}) {
    const n = Math.min(Math.max(Number(limit) || 300, 1), 1000);
    const scoped = scopeIds && scopeIds.length;
    const params = scoped ? [n, scopeIds] : [n];
    const sql = `
      SELECT i.*, inst.name AS institution_name, inst.slug AS institution_slug
      FROM incidents i JOIN institutions inst ON inst.id = i.institution_id
      ${scoped ? "WHERE i.institution_id = ANY($2)" : ""}
      ORDER BY
        (i.status = 'held') DESC,
        CASE lower(i.severity) WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC,
        i.sla_due_at ASC NULLS LAST,
        i.created_at DESC
      LIMIT $1`;
    return (await this.db.query(sql, params)).rows;
  }

  // Total incidents visible to the operator (for the triage view's truncation signal — so a capped
  // queue is never mistaken for "all clear"). Runs under the same RLS scope as listAll.
  async countIncidents(scopeIds = null) {
    if (scopeIds && scopeIds.length) return (await this.db.query("SELECT count(*)::int AS n FROM incidents WHERE institution_id = ANY($1)", [scopeIds])).rows[0].n;
    return (await this.db.query("SELECT count(*)::int AS n FROM incidents")).rows[0].n;
  }

  // Operational metrics for the SLA/metrics dashboard — accurate aggregation over ALL incidents (not the
  // capped triage queue). institutionId scopes to one client. SLA outcome + time-to-contain use the STABLE
  // containment time (approval timestamp, falling back to updated_at). No MTTD: we have alert-arrival time,
  // not breach-start, so "mean time to detect" would be fabricated — we don't report it.
  async metrics({ institutionId = null, scopeIds = null } = {}) {
    let where = "", params = [];
    if (institutionId) { where = "WHERE institution_id = $1"; params = [institutionId]; }
    else if (scopeIds && scopeIds.length) { where = "WHERE institution_id = ANY($1)"; params = [scopeIds]; }
    const counts = (await this.db.query(`
      SELECT count(*)::int AS total,
        count(*) FILTER (WHERE status='held')::int      AS awaiting,
        count(*) FILTER (WHERE status='approving')::int AS in_progress,
        count(*) FILTER (WHERE status='resolved')::int  AS contained,
        count(*) FILTER (WHERE status='rejected')::int  AS declined,
        count(*) FILTER (WHERE status='denied')::int    AS blocked,
        count(*) FILTER (WHERE status='failed')::int    AS failed,
        count(*) FILTER (WHERE status='resolved' AND coalesce((approval->>'at')::timestamptz, updated_at) <= sla_due_at)::int AS sla_met,
        -- HONEST denominator: a breach is anything that failed to contain within SLA — contained-late,
        -- failed-to-contain, OR still open past due (presumptive breach). The compliance % must not rise
        -- when containment fails or while a critical burns past due. (declined/blocked = deliberate no-action
        -- decisions, not containment-SLA events, so they're excluded from both met and breached.)
        count(*) FILTER (WHERE
          (status='resolved' AND coalesce((approval->>'at')::timestamptz, updated_at) > sla_due_at)
          OR status='failed'
          OR (status IN ('held','approving') AND now() > sla_due_at))::int AS sla_breached,
        count(*) FILTER (WHERE status IN ('held','approving') AND now() > sla_due_at)::int AS open_breaching
      FROM incidents ${where}`, params)).rows[0];
    const mttr = (await this.db.query(`
      SELECT count(*)::int AS n,
        EXTRACT(EPOCH FROM percentile_cont(0.5) WITHIN GROUP (ORDER BY (coalesce((approval->>'at')::timestamptz, updated_at) - detected_at)))::bigint AS median_s,
        EXTRACT(EPOCH FROM avg(coalesce((approval->>'at')::timestamptz, updated_at) - detected_at))::bigint AS mean_s
      FROM incidents WHERE status='resolved'${institutionId ? " AND institution_id = $1" : (params.length ? " AND institution_id = ANY($1)" : "")}`, params)).rows[0];
    return { counts, mttr };
  }

  // claim atomically moves a held incident to 'approving' — the at-most-once gate. Exactly one of N
  // concurrent callers gets the row back; the losers get null (already in progress / closed / wrong
  // tenant). Mirrors Raptor SOAR's conditional-UPDATE claim.
  async claim(institutionId, id) {
    const r = await this.db.query(
      `UPDATE incidents SET status = 'approving', updated_at = now()
       WHERE institution_id = $1 AND id = $2 AND status = 'held'
       RETURNING *`,
      [institutionId, id]);
    return r.rows[0] ?? null;
  }

  // update persists a state transition (approve result / failure) onto an incident this tenant owns.
  async update(institutionId, id, state, approverAnalystId = null) {
    const r = await this.db.query(
      `UPDATE incidents SET status = $3, approval = $4, action = $5, evidence = $6,
         approver_analyst_id = COALESCE($7, approver_analyst_id), updated_at = now()
       WHERE institution_id = $1 AND id = $2 RETURNING *`,
      [institutionId, id, state.status, jsonOrNull(state.approval), jsonOrNull(state.action),
       jsonOrNull(state.evidence ? evidenceJson(state.evidence) : null), approverAnalystId]);
    return r.rows[0] ?? null;
  }

  async setStatus(institutionId, id, status) {
    const r = await this.db.query(
      `UPDATE incidents SET status = $3, updated_at = now()
       WHERE institution_id = $1 AND id = $2 RETURNING *`,
      [institutionId, id, status]);
    return r.rows[0] ?? null;
  }

  // reapStaleApproving recovers incidents stranded in 'approving' by a crash/timeout between the
  // claim and the terminal update. The (possibly irreversible) containment may or may not have run,
  // so we do NOT auto-retry — we move them to 'failed' with a note for human review, rather than risk
  // a second containment. This is cross-tenant by design (a maintenance sweep), keyed only on status
  // + age. Returns the ids reaped.
  async reapStaleApproving(olderThanMs) {
    const r = await this.db.query(
      `UPDATE incidents
         SET status = 'failed',
             evidence = jsonb_build_object('anchored', false, 'content', null, 'hash', null,
               'anchorNote', 'approval interrupted (crash/timeout) — manual review required; containment status unverified'),
             updated_at = now()
       WHERE status = 'approving' AND updated_at < now() - make_interval(secs => $1)
       RETURNING id`,
      [Math.round(olderThanMs / 1000)]);
    return r.rows.map((x) => x.id);
  }

  // reapStaleIngesting recovers incidents stranded in the transient 'ingesting' state by a crash
  // between the intake-persist and the governance decision. We cannot know whether governance ran, so
  // they move to 'failed' for human review (not retried). Twin of reapStaleApproving.
  async reapStaleIngesting(olderThanMs) {
    const r = await this.db.query(
      `UPDATE incidents SET status = 'failed',
         evidence = jsonb_build_object('anchored', false, 'content', null, 'hash', null,
           'anchorNote', 'intake interrupted (crash/timeout) before governance completed — manual review required'),
         updated_at = now()
       WHERE status = 'ingesting' AND updated_at < now() - make_interval(secs => $1)
       RETURNING id`,
      [Math.round(olderThanMs / 1000)]);
    return r.rows.map((x) => x.id);
  }

  // rotateIngestToken issues a fresh ingest token for an institution (revoking the old one) and
  // returns the new plaintext once; only the hash is stored. Closes the "leaked token is permanent"
  // gap. (No HTTP route yet — operator/console auth is Phase 3; rotation runs via bin/rotate-token.js.)
  async rotateIngestToken(slug) {
    const token = "vgi_" + randomBytes(24).toString("hex");
    const r = await this.db.query(
      `UPDATE institutions SET ingest_token_hash = $2 WHERE slug = $1 RETURNING id`,
      [slug, sha256hex(token)]);
    return r.rows[0] ? token : null;
  }

  // createIngested persists a normalized alert as an incident in the transient 'ingesting' status —
  // BEFORE governance runs — so the row always exists ahead of any Raptor ledger event (no orphans).
  // Idempotent: a repeated (institution, dedup_key) returns the existing incident with created=false,
  // so webhook retries never create duplicates. Returns { row, created }.
  async createIngested(institutionId, canonical, execId, operation, enrichment = null) {
    return this.db.withTx(async (c) => {
      // Serialize creates for THIS institution (per-tenant advisory lock, auto-released at tx end) so
      // the dedup check + seq bump + insert are race-free — a concurrent duplicate never consumes a
      // ref number (preserves the gapless-ref invariant from 001_core.sql). ON CONFLICT stays as a backstop.
      await c.query("SELECT pg_advisory_xact_lock(hashtextextended($1::text, 0))", [institutionId]); // full 2^64 key space (per-institution)
      const existing = (await c.query(
        `SELECT * FROM incidents WHERE institution_id = $1 AND dedup_key = $2`,
        [institutionId, canonical.dedupKey])).rows[0];
      if (existing) return { row: existing, created: false };

      const seqRow = (await c.query(
        `UPDATE institutions SET incident_seq = incident_seq + 1 WHERE id = $1 RETURNING incident_seq, sla_windows`,
        [institutionId])).rows[0];
      if (!seqRow) throw new Error(`unknown institution ${institutionId}`);
      const ref = `INC-${new Date(canonical.detectedAt).getUTCFullYear()}-${String(seqRow.incident_seq).padStart(4, "0")}`;
      // Per-engagement SLA: resolve the response window from this institution's configured sla_windows
      // (fallback to defaults) and bake it into sla_due_at at ingest.
      const due = slaDueAt(canonical.detectedAt, canonical.severity, seqRow.sla_windows);

      // ON CONFLICT guards the rare concurrent-duplicate race against the unique dedup index.
      const ins = await c.query(
        `INSERT INTO incidents
           (institution_id, ref, exec_id, operation, status, severity, summary, target, rule, sources,
            detected_at, sla_due_at, source, external_id, dedup_key, enrichment)
         VALUES ($1,$2,$3,$4,'ingesting',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
         ON CONFLICT (institution_id, dedup_key) WHERE dedup_key IS NOT NULL DO NOTHING
         RETURNING *`,
        [institutionId, ref, execId, operation, canonical.severity, canonical.summary, canonical.target,
         canonical.rule || null, JSON.stringify(canonical.sources ?? []), canonical.detectedAt, due,
         canonical.source, canonical.externalId, canonical.dedupKey, enrichment ? JSON.stringify(enrichment) : null]);
      if (ins.rows[0]) return { row: ins.rows[0], created: true };

      const winner = (await c.query(
        `SELECT * FROM incidents WHERE institution_id = $1 AND dedup_key = $2`,
        [institutionId, canonical.dedupKey])).rows[0];
      return { row: winner, created: false };
    });
  }

  // applyDecision moves an 'ingesting' incident to its post-governance status (held/denied) and records
  // the Raptor verdict + operation. Scoped to the tenant and guarded on status='ingesting'.
  async applyDecision(institutionId, id, state) {
    const r = await this.db.query(
      `UPDATE incidents SET status = $3, operation = $4, decision = $5, updated_at = now()
       WHERE institution_id = $1 AND id = $2 AND status = 'ingesting' RETURNING *`,
      [institutionId, id, state.status, state.operation, jsonOrNull(state.decision)]);
    return r.rows[0] ?? null;
  }

  // ---- analysts (Veriark SOC operators) + sessions ----

  async createAnalyst({ username, displayName, passwordHash, passwordSalt, role }) {
    const r = await this.db.query(
      `INSERT INTO analysts (username, display_name, password_hash, password_salt, role)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (username) DO UPDATE SET display_name = EXCLUDED.display_name, role = EXCLUDED.role
       RETURNING id, username, display_name, role`,
      [username, displayName, passwordHash, passwordSalt, role]);
    return r.rows[0];
  }
  async getAnalystByUsername(username) {
    return (await this.db.query("SELECT * FROM analysts WHERE username = $1", [username])).rows[0] ?? null;
  }
  async getAnalystById(id) {
    return (await this.db.query("SELECT id, username, display_name, role FROM analysts WHERE id = $1", [id])).rows[0] ?? null;
  }
  async listAnalysts() {
    return (await this.db.query("SELECT id, username, display_name, role FROM analysts ORDER BY role DESC, display_name")).rows;
  }
  async setAnalystRole(id, role) {
    // Guard against removing the LAST lead — that would permanently lock out critical-approval, QA,
    // and role management with no in-app recovery. Serialized in a tx with a row lock.
    return this.db.withTx(async (c) => {
      if (role !== "lead") {
        const cur = (await c.query("SELECT role FROM analysts WHERE id = $1 FOR UPDATE", [id])).rows[0];
        if (!cur) return null;
        if (cur.role === "lead") {
          const n = (await c.query("SELECT count(*)::int AS n FROM analysts WHERE role = 'lead'")).rows[0].n;
          if (n <= 1) { const e = new Error("cannot demote the last lead"); e.code = "LAST_LEAD"; throw e; }
        }
      }
      const r = await c.query(
        "UPDATE analysts SET role = $2 WHERE id = $1 RETURNING id, username, display_name, role", [id, role]);
      return r.rows[0] ?? null;
    });
  }

  async createSession(tokenHash, analystId, expiresAt) {
    await this.db.query(
      "INSERT INTO analyst_sessions (token_hash, analyst_id, expires_at) VALUES ($1,$2,$3)",
      [tokenHash, analystId, expiresAt]);
  }
  async getSessionAnalyst(tokenHash) {
    const r = await this.db.query(
      `SELECT a.id, a.username, a.display_name, a.role
         FROM analyst_sessions s JOIN analysts a ON a.id = s.analyst_id
        WHERE s.token_hash = $1 AND s.expires_at > now()`, [tokenHash]);
    return r.rows[0] ?? null;
  }
  async deleteSession(tokenHash) { await this.db.query("DELETE FROM analyst_sessions WHERE token_hash = $1", [tokenHash]); }
  async reapExpiredSessions() { await this.db.query("DELETE FROM analyst_sessions WHERE expires_at <= now()"); }

  // qaSignoff records a QA attestation on a resolved incident. Separation of duties is enforced IN SQL:
  // the row must be 'resolved', not already QA'd, and the signer must differ from the approver.
  async qaSignoff(institutionId, id, analyst) {
    const qa = JSON.stringify({ reviewer: analyst.username, reviewerName: analyst.display_name, reviewerId: analyst.id, at: new Date().toISOString() });
    const r = await this.db.query(
      `UPDATE incidents SET qa = $3, updated_at = now()
       WHERE institution_id = $1 AND id = $2 AND status = 'resolved' AND qa IS NULL
         AND approver_analyst_id IS NOT NULL AND approver_analyst_id <> $4
       RETURNING *`,
      [institutionId, id, qa, analyst.id]);
    return r.rows[0] ?? null;
  }

  // ---- client-portal users + sessions (each client user scoped to ONE institution) ----

  async createClientUser({ institutionId, username, displayName, passwordHash, passwordSalt }) {
    const r = await this.db.query(
      `INSERT INTO client_users (institution_id, username, display_name, password_hash, password_salt)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (username) DO UPDATE SET display_name = EXCLUDED.display_name
       RETURNING id, institution_id, username, display_name`,
      [institutionId, username, displayName, passwordHash, passwordSalt]);
    return r.rows[0];
  }

  // Atomic "create only if the username is free" — returns the new row, or null if the username already
  // exists. The UNIQUE(username) constraint is the arbiter, so there is NO check-then-insert race: a
  // concurrent duplicate gets null (not someone else's row with a password we never actually set).
  async createClientUserIfAbsent({ institutionId, username, displayName, passwordHash, passwordSalt }) {
    const r = await this.db.query(
      `INSERT INTO client_users (institution_id, username, display_name, password_hash, password_salt)
       VALUES ($1,$2,$3,$4,$5)
       ON CONFLICT (username) DO NOTHING
       RETURNING id, institution_id, username, display_name`,
      [institutionId, username, displayName, passwordHash, passwordSalt]);
    return r.rows[0] ?? null;
  }
  async getClientUserByUsername(username) {
    return (await this.db.query("SELECT * FROM client_users WHERE username = $1", [username])).rows[0] ?? null;
  }
  async createClientSession(tokenHash, clientUserId, expiresAt) {
    await this.db.query("INSERT INTO client_sessions (token_hash, client_user_id, expires_at) VALUES ($1,$2,$3)", [tokenHash, clientUserId, expiresAt]);
  }
  async getClientSessionUser(tokenHash) {
    const r = await this.db.query(
      `SELECT cu.id, cu.username, cu.display_name, cu.institution_id,
              i.name AS institution_name, i.slug AS institution_slug
         FROM client_sessions s
         JOIN client_users cu ON cu.id = s.client_user_id
         JOIN institutions i ON i.id = cu.institution_id
        WHERE s.token_hash = $1 AND s.expires_at > now()`, [tokenHash]);
    return r.rows[0] ?? null;
  }
  async deleteClientSession(tokenHash) { await this.db.query("DELETE FROM client_sessions WHERE token_hash = $1", [tokenHash]); }
  async reapExpiredClientSessions() { await this.db.query("DELETE FROM client_sessions WHERE expires_at <= now()"); }

  // Client incident access — scoped by BOTH the RLS GUC (withInstitution) AND an explicit
  // institution_id predicate. The institution comes from the client's session, never user input.
  async clientListIncidents(institutionId) {
    return this.db.withInstitution(institutionId, async (c) =>
      (await c.query("SELECT * FROM incidents WHERE institution_id = $1 ORDER BY created_at DESC", [institutionId])).rows);
  }
  async clientGetIncident(institutionId, id) {
    return this.db.withInstitution(institutionId, async (c) =>
      (await c.query("SELECT * FROM incidents WHERE institution_id = $1 AND id = $2", [institutionId, id])).rows[0] ?? null);
  }

  // ---- Phase 6: engagement / DPA terms, access logging, retention ----

  async setEngagement(slug, { dataResidency, accessScope, retentionDays, dpaVersion, slaWindows, alertWebhookUrl, reportCadence } = {}) {
    const setSla = slaWindows !== undefined;                    // explicitly provided (an object to set, or null to clear→defaults)
    const slaJson = setSla && slaWindows ? JSON.stringify(slaWindows) : null;
    const setAlert = alertWebhookUrl !== undefined;            // provided (a URL to set, or null/"" to clear→operator-only)
    const alertUrl = setAlert && alertWebhookUrl ? String(alertWebhookUrl) : null;
    const r = await this.db.query(
      `UPDATE institutions SET
         data_residency = COALESCE($2, data_residency),
         access_scope   = COALESCE($3, access_scope),
         retention_days = COALESCE($4, retention_days),
         dpa_version    = COALESCE($5, dpa_version),
         dpa_accepted_at = CASE WHEN $5 IS NOT NULL AND $5 IS DISTINCT FROM dpa_version THEN now() ELSE dpa_accepted_at END,
         sla_windows    = CASE WHEN $6 THEN $7::jsonb ELSE sla_windows END,
         alert_webhook_url = CASE WHEN $8 THEN $9 ELSE alert_webhook_url END,
         report_cadence = COALESCE($10, report_cadence)
       WHERE slug = $1
       RETURNING id, name, slug, data_residency, access_scope, retention_days, dpa_version, dpa_accepted_at, sla_windows, alert_webhook_url, report_cadence`,
      [slug, dataResidency ?? null, accessScope ?? null, retentionDays ?? null, dpaVersion ?? null, setSla, slaJson, setAlert, alertUrl, reportCadence ?? null]);
    return r.rows[0] ?? null;
  }

  async getEngagement(institutionId) {
    return (await this.db.query(
      `SELECT name, slug, data_residency, access_scope, retention_days, dpa_version, dpa_accepted_at, sla_windows, alert_webhook_url, report_cadence
         FROM institutions WHERE id = $1`, [institutionId])).rows[0] ?? null;
  }

  // ---- alerting ----

  // recordAlert writes one delivery outcome, deduped on (incident, trigger, channel). Returns the new
  // row, or null if an alert for that incident/trigger/channel already exists (so a sweep that runs
  // every minute fires a breach alert exactly once). Use the null return to decide whether to SEND.
  async recordAlert({ institutionId, incidentId, trigger, channel, status, detail = null }) {
    // First record wins; a prior 'failed' is CORRECTED on a successful retry (the ledger must not keep
    // saying 'failed' after we got through). A 'sent'/'skipped' row is final — the WHERE blocks re-write,
    // so this returns null (caller reads null as "already finalized, nothing to log").
    const r = await this.db.query(
      `INSERT INTO alerts (institution_id, incident_id, trigger, channel, status, detail)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (incident_id, trigger, channel) DO UPDATE
         SET status = EXCLUDED.status, detail = EXCLUDED.detail, created_at = now()
         WHERE alerts.status = 'failed'
       RETURNING *`,
      [institutionId, incidentId, trigger, channel, status, detail]);
    return r.rows[0] ?? null;
  }

  // Which (incident, trigger, channel) alerts have already fired? Used to pre-filter the SLA sweep so a
  // failed send can be RETRIED next sweep (we only skip a trigger once it is recorded 'sent'/'skipped').
  async firedAlertKeys(incidentId) {
    const rows = (await this.db.query(
      `SELECT trigger, channel, status FROM alerts WHERE incident_id = $1`, [incidentId])).rows;
    return new Set(rows.filter((r) => r.status !== "failed").map((r) => `${r.trigger}:${r.channel}`));
  }

  async alertsForIncident(institutionId, incidentId) {
    return (await this.db.query(
      `SELECT a.trigger, a.channel, a.status, a.detail, a.created_at
         FROM alerts a JOIN incidents i ON i.id = a.incident_id
        WHERE a.institution_id = $1 AND a.incident_id = $2
        ORDER BY a.created_at ASC`, [institutionId, incidentId])).rows;
  }

  // Open incidents (clock still running) that have an SLA deadline — the SLA sweep's working set. Carries
  // the institution's alert webhook so the sweep can notify the client channel without a second query.
  // Cross-tenant maintenance read (operator scope); sweeps run with the GUC unset (fail-open).
  async openIncidentsForSweep() {
    return (await this.db.query(
      `SELECT i.id, i.institution_id, i.ref, i.severity, i.summary, i.target, i.status,
              i.detected_at, i.sla_due_at, i.approval, i.updated_at, i.escalated_at, i.assigned_analyst_id,
              inst.name AS institution_name, inst.alert_webhook_url
         FROM incidents i JOIN institutions inst ON inst.id = i.institution_id
        WHERE i.status IN ('ingesting','held','approving') AND i.sla_due_at IS NOT NULL`)).rows;
  }

  // logAccess appends a TAMPER-EVIDENT audit entry: one global hash chain over every recorded action
  // (hash = sha256(prev_hash || canonical(entry))). A blocking per-chain advisory lock serializes writers
  // so the chain can't fork under concurrency. Best-effort by design — an audit write must never roll back
  // the action it records — so a write failure is logged, not thrown. (The chain detects TAMPERING of
  // written rows; it cannot detect an entry that was never written — see verifyAuditChain's contract.)
  async logAccess({ institutionId = null, actorKind, actor, incidentId = null, action, detail = null }) {
    try {
      const at = new Date().toISOString();
      await this.db.withTx(async (c) => {
        await c.query("SELECT pg_advisory_xact_lock(hashtextextended('veriark:audit_chain', 0))"); // blocking — serialize the chain
        const tail = (await c.query("SELECT hash FROM access_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1")).rows[0];
        const prev = tail ? tail.hash : "GENESIS";
        const hash = sha256hex(prev + auditCanonical({ institutionId, actorKind, actor, incidentId, action, detail, at }));
        await c.query(
          `INSERT INTO access_log (institution_id, actor_kind, actor, incident_id, action, detail, at, prev_hash, hash)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
          [institutionId, actorKind, actor, incidentId, action, detail, at, prev, hash]);
      });
    } catch (e) {
      console.warn("[audit-log] write failed:", e.message);
    }
  }

  // Cross-client operator audit feed (newest first). LEFT JOIN so offboarded (detached) rows still show,
  // carrying the client name where it still exists. Operator-scope read (lead-gated at the route).
  async listAuditLog({ limit = 200 } = {}) {
    const n = Math.min(Math.max(Number(limit) || 200, 1), 1000);
    return (await this.db.query(
      `SELECT a.id, a.institution_id, i.name AS institution_name, i.slug AS institution_slug,
              a.actor_kind, a.actor, a.incident_id, a.action, a.detail, a.at, (a.hash IS NOT NULL) AS chained
         FROM access_log a LEFT JOIN institutions i ON i.id = a.institution_id
        ORDER BY a.id DESC LIMIT $1`, [n])).rows;
  }

  // Current chain head (hash of the newest chained entry) + how many entries are chained. Used to
  // CHECKPOINT the head into Raptor's independent append-only ledger — the external witness that makes a
  // wholesale local re-chain detectable (a self-contained chain alone can be rewritten end-to-end by
  // anyone with DB write access; anchoring the head out-of-band is what closes that).
  async auditHead() {
    const row = (await this.db.query("SELECT hash FROM access_log WHERE hash IS NOT NULL ORDER BY id DESC LIMIT 1")).rows[0];
    const n = (await this.db.query("SELECT count(*)::int AS n FROM access_log WHERE hash IS NOT NULL")).rows[0].n;
    return { head: row ? row.hash : null, count: n };
  }

  // ---- Training completion records (audit-backed; see migration 020) ----
  // Record a completion once per (analyst, module, version). Returns the new row, or null if it already
  // existed (ON CONFLICT DO NOTHING) — the caller audits only a genuinely new completion.
  async recordTrainingCompletion({ analystId, username, moduleId, moduleVersion }) {
    return (await this.db.query(
      `INSERT INTO training_completions (analyst_id, actor_username, module_id, module_version)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (analyst_id, module_id, module_version) DO NOTHING
       RETURNING id, completed_at`,
      [analystId, username, moduleId, moduleVersion])).rows[0] || null;
  }

  // This analyst's own completions (latest first) — drives the "recorded" state on the training page.
  async analystTrainingCompletions(analystId) {
    return (await this.db.query(
      `SELECT module_id, module_version, completed_at
         FROM training_completions WHERE analyst_id = $1 ORDER BY completed_at DESC`,
      [analystId])).rows;
  }

  // Team compliance overview for the CURRENT version of a module: every analyst + whether they've
  // completed it (completed_at null = outstanding). Outstanding first, then by username. Lead-gated read.
  async trainingComplianceOverview(moduleId, moduleVersion) {
    return (await this.db.query(
      `SELECT a.id, a.username, a.display_name, a.role, tc.completed_at
         FROM analysts a
         LEFT JOIN training_completions tc
           ON tc.analyst_id = a.id AND tc.module_id = $1 AND tc.module_version = $2
        ORDER BY (tc.completed_at IS NULL) DESC, a.username ASC`,
      [moduleId, moduleVersion])).rows;
  }

  // Recompute the whole hash chain and report whether it is intact. Contract: proves no CHAINED row was
  // altered, reordered, or deleted; it does NOT prove completeness (a best-effort write that never landed
  // leaves no gap). Rows predating the chain (hash IS NULL) are excluded and reported separately.
  async verifyAuditChain() {
    const rows = (await this.db.query(
      `SELECT id, institution_id, actor_kind, actor, incident_id, action, detail, at, prev_hash, hash
         FROM access_log WHERE hash IS NOT NULL ORDER BY id ASC`)).rows;
    const preChain = (await this.db.query("SELECT count(*)::int AS n FROM access_log WHERE hash IS NULL")).rows[0].n;
    let prev = "GENESIS";
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const expect = sha256hex(prev + auditCanonical({
        institutionId: r.institution_id, actorKind: r.actor_kind, actor: r.actor,
        incidentId: r.incident_id, action: r.action, detail: r.detail, at: new Date(r.at).toISOString(),
      }));
      if (r.prev_hash !== prev || r.hash !== expect) {
        return { ok: false, verified: i, total: rows.length, preChain, brokenAt: { id: r.id, position: i + 1, action: r.action, at: r.at } };
      }
      prev = r.hash;
    }
    return { ok: true, verified: rows.length, total: rows.length, preChain };
  }

  async listAccessLog(institutionId, limit = 100) {
    const n = Math.min(Math.max(Number(limit) || 100, 1), 500); // clamp [1,500] — never negative/huge
    return (await this.db.query(
      `SELECT actor_kind, actor, incident_id, action, detail, at FROM access_log
        WHERE institution_id = $1 ORDER BY at DESC LIMIT $2`, [institutionId, n])).rows;
  }

  // purgeExpiredIncidents deletes incidents past each institution's retention window — a CONTRACTED
  // data-lifecycle deletion (privacy law requires it), itself logged. The tamper-evident hash chain in
  // Raptor's ledger is a separate system/retention. Cross-tenant maintenance sweep. Returns what purged.
  async purgeExpiredIncidents() {
    const insts = (await this.db.query("SELECT id, retention_days FROM institutions WHERE retention_days > 0")).rows;
    const out = [];
    for (const inst of insts) {
      const del = await this.db.query(
        `DELETE FROM incidents WHERE institution_id = $1 AND created_at < now() - make_interval(days => $2) RETURNING id`,
        [inst.id, inst.retention_days]);
      if (del.rowCount > 0) {
        await this.logAccess({ institutionId: inst.id, actorKind: "system", actor: "retention-sweep", action: "purge", detail: `${del.rowCount} incident(s) past the ${inst.retention_days}-day retention window` });
        out.push({ institutionId: inst.id, purged: del.rowCount });
      }
    }
    return out;
  }

  // ---- detection / correlation (A4) ----

  // Bulk-insert raw events for a tenant. `events` = [{ eventType, data, observedAt? }]. Returns the
  // inserted rows (event_type + data) so the detector can derive which entities to evaluate.
  async insertEvents(institutionId, events) {
    if (!events.length) return [];
    const rows = [];
    for (const e of events) {
      const r = await this.db.query(
        `INSERT INTO events (institution_id, event_type, data, observed_at)
         VALUES ($1,$2,$3, COALESCE($4::timestamptz, now())) RETURNING id, event_type, data, observed_at`,
        [institutionId, e.eventType, JSON.stringify(e.data ?? {}), e.observedAt ?? null]);
      rows.push(r.rows[0]);
    }
    return rows;
  }

  // Evaluate a rule's metric over the window for one (eventType, groupField=groupValue) entity.
  // metric.type ∈ 'count' | 'distinct'(field) | 'sum'(field). Returns the numeric metric value.
  async evaluateMetric(institutionId, { eventType, windowMin, groupField, groupValue, metric }) {
    // Window on created_at (INGESTION time), NOT the client-supplied observed_at: a compromised log source
    // must not be able to backdate attack events out of the detection window to evade it. observed_at is
    // kept only as a forensic/display field. (Trade-off: a bulk backfill/replay counts as a current burst,
    // which an analyst sees — acceptable for an evasion-resistant detection window.)
    let base = `FROM events WHERE institution_id = $1 AND event_type = $2 AND data->>$3 = $4
                AND created_at >= now() - make_interval(mins => $5)`;
    const params = [institutionId, eventType, groupField, groupValue, windowMin];
    let sel;
    if (metric.type === "count") sel = "count(*)::numeric AS v";
    else if (metric.type === "distinct") { sel = "count(DISTINCT data->>$6)::numeric AS v"; params.push(metric.field); }
    else if (metric.type === "sum") {
      // Guard the cast: a single non-numeric value would otherwise crash the whole query and silently
      // disable the rule. Only sum rows whose field is a valid number; junk values are ignored.
      sel = "COALESCE(sum((data->>$6)::numeric), 0) AS v"; params.push(metric.field);
      base += ` AND data->>$6 ~ '^-?[0-9]+(\\.[0-9]+)?$'`;
    } else throw new Error(`unknown metric type: ${metric.type}`);
    const r = await this.db.query(`SELECT ${sel} ${base}`, params);
    return Number(r.rows[0].v);
  }

  // Search raw events (A6). All filters optional; operator-scope (institutionId null = across clients).
  // Keyset pagination by id DESC (beforeId = last id seen). field+value does an exact data->>field match;
  // q is a free-text ILIKE over the event's data. Returns { events, nextCursor }.
  async searchEvents({ institutionId = null, scopeIds = null, eventType = null, field = null, value = null, q = null, since = null, until = null, limit = 50, beforeId = null } = {}) {
    const params = [];
    const p = (v) => { params.push(v); return `$${params.length}`; };
    const conds = [];
    if (institutionId) conds.push(`e.institution_id = ${p(institutionId)}`);
    else if (scopeIds && scopeIds.length) conds.push(`e.institution_id = ANY(${p(scopeIds)})`);
    if (eventType) conds.push(`e.event_type = ${p(eventType)}`);
    if (field && value != null && value !== "") conds.push(`e.data->>${p(String(field))} = ${p(String(value))}`);
    if (q) conds.push(`e.data::text ILIKE ${p("%" + String(q) + "%")}`);
    if (since) conds.push(`e.created_at >= ${p(since)}`);
    if (until) conds.push(`e.created_at <= ${p(until)}`);
    if (beforeId) conds.push(`e.id < ${p(beforeId)}`);
    const n = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const sql = `SELECT e.id, e.institution_id, inst.name AS institution_name, inst.slug AS institution_slug,
                        e.event_type, e.data, e.observed_at, e.created_at
                   FROM events e LEFT JOIN institutions inst ON inst.id = e.institution_id
                   ${conds.length ? "WHERE " + conds.join(" AND ") : ""}
                   ORDER BY e.id DESC LIMIT ${n + 1}`;
    const rows = (await this.db.query(sql, params)).rows;
    const more = rows.length > n;
    return { events: more ? rows.slice(0, n) : rows, nextCursor: more ? rows[n - 1].id : null };
  }

  // Retention sweep for events (higher volume than incidents). Cross-tenant maintenance. Returns count.
  async purgeExpiredEvents(days) {
    const del = await this.db.query(
      "DELETE FROM events WHERE observed_at < now() - make_interval(days => $1)", [Math.max(1, Number(days) || 30)]);
    return del.rowCount;
  }

  // ---- governed response playbooks (SOAR) ----

  // Create a run + all its steps (pending), atomically, for an incident this tenant owns. `playbook` is a
  // library template { key, name, version, steps:[{action,title,autoSafe}] }. operation = soc.<action>.
  async createPlaybookRun(institutionId, { incidentId, playbook, createdBy }) {
    return this.db.withTx(async (c) => {
      const run = (await c.query(
        `INSERT INTO playbook_runs (institution_id, incident_id, playbook_key, playbook_name, playbook_version, created_by)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
        [institutionId, incidentId, playbook.key, playbook.name, playbook.version, createdBy || null])).rows[0];
      for (let i = 0; i < playbook.steps.length; i++) {
        const s = playbook.steps[i];
        await c.query(
          `INSERT INTO playbook_steps (run_id, institution_id, seq, action, title, operation, auto_safe)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [run.id, institutionId, i + 1, s.action, s.title, `soc.${s.action}`, !!s.autoSafe]);
      }
      return run;
    });
  }

  async getRun(institutionId, runId) {
    return (await this.db.query(
      "SELECT * FROM playbook_runs WHERE institution_id = $1 AND id = $2", [institutionId, runId])).rows[0] ?? null;
  }

  async getRunSteps(institutionId, runId) {
    return (await this.db.query(
      "SELECT * FROM playbook_steps WHERE institution_id = $1 AND run_id = $2 ORDER BY seq ASC", [institutionId, runId])).rows;
  }

  // Runs for an incident, each with its steps — the UI's view of an incident's governed response.
  async listRunsForIncident(institutionId, incidentId) {
    const runs = (await this.db.query(
      "SELECT * FROM playbook_runs WHERE institution_id = $1 AND incident_id = $2 ORDER BY created_at ASC", [institutionId, incidentId])).rows;
    for (const r of runs) r.steps = await this.getRunSteps(institutionId, r.id);
    return runs;
  }

  async getStep(institutionId, stepId) {
    return (await this.db.query(
      "SELECT * FROM playbook_steps WHERE institution_id = $1 AND id = $2", [institutionId, stepId])).rows[0] ?? null;
  }

  async nextPendingStep(institutionId, runId) {
    return (await this.db.query(
      "SELECT * FROM playbook_steps WHERE institution_id = $1 AND run_id = $2 AND status = 'pending' ORDER BY seq ASC LIMIT 1",
      [institutionId, runId])).rows[0] ?? null;
  }

  // Atomically claim a 'held' step for approval (at-most-once, mirrors incident claim()) — exactly one of
  // N concurrent approvers wins; losers get null.
  async claimStep(institutionId, stepId) {
    const r = await this.db.query(
      `UPDATE playbook_steps SET status = 'approving', updated_at = now()
       WHERE institution_id = $1 AND id = $2 AND status = 'held' RETURNING *`, [institutionId, stepId]);
    return r.rows[0] ?? null;
  }

  // Skip a step ONLY if it is still held (guarded, like claimStep) — so a skip racing an approve can't
  // clobber an in-flight 'approving' step. Returns the row, or null if it was no longer held.
  async skipStepIfHeld(institutionId, stepId, detail) {
    const r = await this.db.query(
      `UPDATE playbook_steps SET status = 'skipped', detail = $3, updated_at = now()
       WHERE institution_id = $1 AND id = $2 AND status = 'held' RETURNING *`, [institutionId, stepId, detail]);
    return r.rows[0] ?? null;
  }

  // Abort: atomically skip every step still PENDING or HELD (never an 'approving' step mid-execute).
  async abortRunSteps(institutionId, runId) {
    await this.db.query(
      `UPDATE playbook_steps SET status = 'skipped', detail = COALESCE(detail, 'run aborted'), updated_at = now()
       WHERE institution_id = $1 AND run_id = $2 AND status IN ('pending','held')`, [institutionId, runId]);
  }

  // Persist a step's new state. `evidence` may be a live EvidencePackage (flattened via evidenceJson).
  async updateStep(institutionId, stepId, { status, execId, decision, approval, action, evidence, approverAnalystId, detail } = {}) {
    const r = await this.db.query(
      `UPDATE playbook_steps SET
         status = COALESCE($3, status),
         exec_id = COALESCE($4, exec_id),
         decision = COALESCE($5, decision),
         approval = COALESCE($6, approval),
         action_result = COALESCE($7, action_result),
         evidence = COALESCE($8, evidence),
         approver_analyst_id = COALESCE($9, approver_analyst_id),
         detail = COALESCE($10, detail),
         updated_at = now()
       WHERE institution_id = $1 AND id = $2 RETURNING *`,
      [institutionId, stepId, status ?? null, execId ?? null, jsonOrNull(decision), jsonOrNull(approval),
       jsonOrNull(action), evidence ? JSON.stringify(evidenceJson(evidence)) : null, approverAnalystId ?? null, detail ?? null]);
    return r.rows[0] ?? null;
  }

  async setRunStatus(institutionId, runId, status) {
    const r = await this.db.query(
      "UPDATE playbook_runs SET status = $3, updated_at = now() WHERE institution_id = $1 AND id = $2 RETURNING *",
      [institutionId, runId, status]);
    return r.rows[0] ?? null;
  }

  // ---- posture reports (D5) ----

  // Aggregate a client's security posture over [since, until) (by incident/record creation time). Honest:
  // SLA uses the concluded-incident denominator (met + contained-late/failed); no fabricated MTTD.
  async postureAggregate(institutionId, since, until) {
    const P = [institutionId, since, until];
    const inc = (await this.db.query(`
      SELECT count(*)::int AS total,
        count(*) FILTER (WHERE status='resolved')::int AS contained,
        count(*) FILTER (WHERE status='rejected')::int AS declined,
        count(*) FILTER (WHERE status='denied')::int   AS blocked,
        count(*) FILTER (WHERE status='failed')::int   AS failed,
        count(*) FILTER (WHERE status IN ('held','approving','ingesting'))::int AS open,
        count(*) FILTER (WHERE source='veriark-detection')::int AS detections,
        count(*) FILTER (WHERE lower(severity)='critical')::int AS sev_critical,
        count(*) FILTER (WHERE lower(severity)='high')::int     AS sev_high,
        count(*) FILTER (WHERE lower(severity)='medium')::int   AS sev_medium,
        count(*) FILTER (WHERE lower(severity)='low')::int      AS sev_low,
        count(*) FILTER (WHERE status='resolved' AND coalesce((approval->>'at')::timestamptz, updated_at) <= sla_due_at)::int AS sla_met,
        -- HONEST denominator — MUST match store.metrics: contained-late OR failed OR still-open-past-due.
        -- A client-facing report must never read more favorably than the operator's own dashboard.
        count(*) FILTER (WHERE
          (status='resolved' AND coalesce((approval->>'at')::timestamptz, updated_at) > sla_due_at)
          OR status='failed'
          OR (status IN ('held','approving') AND now() > sla_due_at))::int AS sla_breached
      FROM incidents WHERE institution_id=$1 AND created_at >= $2 AND created_at < $3`, P)).rows[0];
    const mttr = (await this.db.query(`
      SELECT count(*)::int AS n,
        EXTRACT(EPOCH FROM avg(coalesce((approval->>'at')::timestamptz, updated_at) - detected_at))::bigint AS mean_s,
        EXTRACT(EPOCH FROM percentile_cont(0.5) WITHIN GROUP (ORDER BY (coalesce((approval->>'at')::timestamptz, updated_at) - detected_at)))::bigint AS median_s
      FROM incidents WHERE institution_id=$1 AND status='resolved' AND created_at >= $2 AND created_at < $3`, P)).rows[0];
    const pbRuns = (await this.db.query(`SELECT count(*)::int AS n FROM playbook_runs WHERE institution_id=$1 AND created_at >= $2 AND created_at < $3`, P)).rows[0].n;
    const pbSteps = (await this.db.query(`SELECT count(*)::int AS n FROM playbook_steps WHERE institution_id=$1 AND status='done' AND created_at >= $2 AND created_at < $3`, P)).rows[0].n;
    const alertsSent = (await this.db.query(`SELECT count(*)::int AS n FROM alerts WHERE institution_id=$1 AND status='sent' AND created_at >= $2 AND created_at < $3`, P)).rows[0].n;
    const approvals = (await this.db.query(`SELECT count(*)::int AS n FROM access_log WHERE institution_id=$1 AND action IN ('approve','playbook_step_approved') AND at >= $2 AND at < $3`, P)).rows[0].n;
    const topAssets = (await this.db.query(`SELECT target, count(*)::int AS n FROM incidents WHERE institution_id=$1 AND created_at >= $2 AND created_at < $3 GROUP BY target ORDER BY n DESC, target LIMIT 5`, P)).rows;
    return { incidents: inc, mttr, playbookRuns: pbRuns, playbookStepsExecuted: pbSteps, alertsSent, consequentialApprovals: approvals, topAssets };
  }

  async createPostureReport(institutionId, { periodStart, periodEnd, cadence, content, hash, anchored, anchorNote, generatedBy }) {
    const r = await this.db.query(
      `INSERT INTO posture_reports (institution_id, period_start, period_end, cadence, content, hash, anchored, anchor_note, generated_by)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [institutionId, periodStart, periodEnd, cadence || "on_demand", JSON.stringify(content), hash, !!anchored, anchorNote ?? null, generatedBy ?? null]);
    return r.rows[0];
  }

  async listPostureReports(institutionId, limit = 50) {
    const n = Math.min(Math.max(Number(limit) || 50, 1), 200);
    return (await this.db.query(
      `SELECT id, period_start, period_end, cadence, hash, anchored, anchor_note, generated_by, created_at
         FROM posture_reports WHERE institution_id = $1 ORDER BY period_end DESC LIMIT $2`, [institutionId, n])).rows;
  }

  async getPostureReport(institutionId, id) {
    return (await this.db.query(
      "SELECT * FROM posture_reports WHERE institution_id = $1 AND id = $2", [institutionId, id])).rows[0] ?? null;
  }

  // Institutions whose cadence is due: no report of that cadence with period_end within the last interval.
  async institutionsDueForReport(cadence, intervalDays) {
    return (await this.db.query(`
      SELECT i.id, i.slug, i.name, i.alert_webhook_url FROM institutions i
      WHERE i.report_cadence = $1
        AND NOT EXISTS (
          SELECT 1 FROM posture_reports r
          WHERE r.institution_id = i.id AND r.cadence = $1
            AND r.created_at > now() - make_interval(days => $2))`, [cadence, intervalDays])).rows;
  }

  // ---- RBAC scoping + on-call + escalation (C8/C9) ----

  // The institution ids an analyst is scoped to. [] = UNSCOPED (all clients) — the default.
  async analystScopes(analystId) {
    return (await this.db.query("SELECT institution_id FROM analyst_scopes WHERE analyst_id = $1", [analystId])).rows.map((r) => r.institution_id);
  }

  // Replace an analyst's scope set (lead-only, from the Team admin). [] clears → unscoped (all clients).
  async setAnalystScopes(analystId, institutionIds) {
    return this.db.withTx(async (c) => {
      await c.query("DELETE FROM analyst_scopes WHERE analyst_id = $1", [analystId]);
      for (const iid of [...new Set(institutionIds || [])]) {
        await c.query("INSERT INTO analyst_scopes (analyst_id, institution_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", [analystId, iid]);
      }
      return institutionIds || [];
    });
  }

  // ---- Analyst invitations (migration 021) ----
  async createAnalystInvite({ tokenHash, username, displayName, role, scopeSlugs, invitedBy, expiresAt }) {
    return (await this.db.query(
      `INSERT INTO analyst_invites (token_hash, username, display_name, role, scope_slugs, invited_by, expires_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7)
       RETURNING id, username, display_name, role, scope_slugs, status, expires_at, created_at`,
      [tokenHash, username, displayName, role, scopeSlugs || [], invitedBy, expiresAt])).rows[0];
  }
  // Recent invites (newest first) with a computed effective status (a pending invite past expiry → expired).
  async listAnalystInvites({ limit = 50 } = {}) {
    const n = Math.min(Math.max(Number(limit) || 50, 1), 200);
    const rows = (await this.db.query(
      `SELECT id, username, display_name, role, scope_slugs, invited_by, status, expires_at, created_at, accepted_at
         FROM analyst_invites ORDER BY created_at DESC LIMIT $1`, [n])).rows;
    const now = Date.now();
    return rows.map((r) => ({ ...r, effectiveStatus: r.status === "pending" && new Date(r.expires_at).getTime() < now ? "expired" : r.status }));
  }
  async revokeAnalystInvite(id) {
    return (await this.db.query(
      "UPDATE analyst_invites SET status='revoked' WHERE id=$1 AND status='pending' RETURNING id", [id])).rows[0] || null;
  }
  // Public redemption-page lookup — returns only a still-valid (pending + unexpired) invite; null otherwise
  // (the caller returns a generic "invalid" so it never leaks whether a token existed but expired vs never was).
  async getValidInviteByTokenHash(tokenHash) {
    return (await this.db.query(
      "SELECT username, display_name, role FROM analyst_invites WHERE token_hash=$1 AND status='pending' AND expires_at > now()",
      [tokenHash])).rows[0] || null;
  }
  // True if a still-valid (pending + unexpired) invite already exists for this username — so we don't
  // issue two live links for the same person (item-9 correctness fix; the first redeemed would win).
  async hasValidPendingInvite(username) {
    return !!(await this.db.query(
      "SELECT 1 FROM analyst_invites WHERE username=$1 AND status='pending' AND expires_at > now()", [username])).rows[0];
  }
  // Atomically redeem an invite: lock + validate (pending + unexpired), STRICT-create the analyst at the
  // invited role (never overwrite an existing username), apply scopes, mark accepted. Single-use — a
  // concurrent second accept sees status≠pending and aborts with { ok:false }.
  async acceptAnalystInvite({ tokenHash, passwordHash, passwordSalt }) {
    return this.db.withTx(async (c) => {
      const inv = (await c.query("SELECT * FROM analyst_invites WHERE token_hash=$1 FOR UPDATE", [tokenHash])).rows[0];
      if (!inv) return { ok: false, reason: "not_found" };
      if (inv.status !== "pending") return { ok: false, reason: "already_used" };
      if (new Date(inv.expires_at).getTime() < Date.now()) return { ok: false, reason: "expired" };
      if ((await c.query("SELECT 1 FROM analysts WHERE username=$1", [inv.username])).rows[0]) return { ok: false, reason: "username_taken" };
      let analyst;
      try {
        analyst = (await c.query(
          `INSERT INTO analysts (username, display_name, password_hash, password_salt, role)
           VALUES ($1,$2,$3,$4,$5) RETURNING id, username, display_name, role`,
          [inv.username, inv.display_name, passwordHash, passwordSalt, inv.role])).rows[0];
      } catch (e) {
        if (e.code === "23505") return { ok: false, reason: "username_taken" }; // lost a create race; tx rolls back
        throw e;
      }
      for (const slug of [...new Set(inv.scope_slugs || [])]) {
        const si = (await c.query("SELECT id FROM institutions WHERE slug=$1", [slug])).rows[0];
        if (si) await c.query("INSERT INTO analyst_scopes (analyst_id, institution_id) VALUES ($1,$2) ON CONFLICT DO NOTHING", [analyst.id, si.id]);
      }
      await c.query("UPDATE analyst_invites SET status='accepted', accepted_at=now(), accepted_analyst_id=$2 WHERE id=$1", [inv.id, analyst.id]);
      return { ok: true, analyst, invitedBy: inv.invited_by };
    });
  }

  // Analysts + their role + scope slugs, for the Team admin view.
  async listAnalystsWithScopes() {
    const rows = (await this.db.query("SELECT id, username, display_name, role FROM analysts ORDER BY role DESC, username")).rows;
    const scopes = (await this.db.query(`
      SELECT s.analyst_id, i.slug FROM analyst_scopes s JOIN institutions i ON i.id = s.institution_id`)).rows;
    const byAnalyst = {};
    for (const s of scopes) (byAnalyst[s.analyst_id] ??= []).push(s.slug);
    return rows.map((a) => ({ id: a.id, username: a.username, displayName: a.display_name, role: a.role, scopes: byAnalyst[a.id] || [] }));
  }

  async getSetting(key) { return (await this.db.query("SELECT value FROM soc_settings WHERE key = $1", [key])).rows[0]?.value ?? null; }
  async setSetting(key, value) {
    await this.db.query(
      `INSERT INTO soc_settings (key, value, updated_at) VALUES ($1,$2, now())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, [key, JSON.stringify(value)]);
    return value;
  }

  // Escalate a still-held incident ONCE (guarded on escalated_at IS NULL + an open status). Optionally
  // (re)assign it to a responder if currently unassigned. Returns the row, or null if not escalatable.
  async escalateIncident(institutionId, id, { note, assignTo } = {}) {
    const r = await this.db.query(
      `UPDATE incidents
         SET escalated_at = now(), escalation_note = $3,
             assigned_analyst_id = COALESCE(assigned_analyst_id, $4),
             updated_at = updated_at   -- do NOT bump updated_at: it anchors the SLA resolution time
       WHERE institution_id = $1 AND id = $2 AND escalated_at IS NULL AND status IN ('held','approving','ingesting')
       RETURNING *`,
      [institutionId, id, note ?? null, assignTo ?? null]);
    return r.rows[0] ?? null;
  }

  // ---- B7: governed agentic investigations (INSERT-only, immutable analysis artifact) ----

  // Persist a completed AI investigation. Written ONCE (the Investigator runs to completion, then we
  // record the immutable result) — mirrors the evidence package it carries. Returns the stored row.
  async insertInvestigation(institutionId, incidentId, rec) {
    const a = rec.assessment || {};
    const r = await this.db.query(
      `INSERT INTO investigations
         (institution_id, incident_id, exec_id, status, disposition, confidence, assessment, tool_calls,
          evidence_hash, anchored, anchor_note, reasoner, created_by, evidence_signatures)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       RETURNING *`,
      [institutionId, incidentId, rec.execId, rec.status, a.disposition ?? null,
       Number.isFinite(a.confidence) ? a.confidence : null,
       JSON.stringify(a), JSON.stringify(rec.toolCalls || []),
       rec.evidence?.hash ?? null, rec.evidence?.anchored ?? false, rec.evidence?.anchorNote ?? null,
       rec.reasoner, rec.createdBy ?? null, rec.evidence?.signatures ? JSON.stringify(rec.evidence.signatures) : null]);
    return r.rows[0];
  }

  // Investigations for one incident, newest first (immutable; append-only history of AI analyses).
  async listInvestigations(institutionId, incidentId) {
    return (await this.db.query(
      "SELECT * FROM investigations WHERE institution_id = $1 AND incident_id = $2 ORDER BY created_at DESC",
      [institutionId, incidentId])).rows;
  }

  // ---- E5: CTEM / ASM exposures ----

  // Idempotent exposure ingest (vendor-neutral — the client's scanner reports a finding). On a repeat of
  // the same (asset, cve|title) the DATA fields refresh but the operator-owned STATUS is left untouched.
  async upsertExposure(institutionId, e) {
    const dedup = `${e.asset}:${e.cve || e.title}`;
    const r = await this.db.query(
      `INSERT INTO exposures (institution_id, asset, asset_kind, criticality, kind, title, severity, cve, cvss, cvss_version, kev, epss, source, dedup_key)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)
       ON CONFLICT (institution_id, dedup_key) DO UPDATE SET
         asset_kind = EXCLUDED.asset_kind, criticality = EXCLUDED.criticality, kind = EXCLUDED.kind,
         title = EXCLUDED.title, severity = EXCLUDED.severity, cve = EXCLUDED.cve, cvss = EXCLUDED.cvss,
         cvss_version = EXCLUDED.cvss_version, kev = EXCLUDED.kev, epss = EXCLUDED.epss, source = EXCLUDED.source,
         updated_at = now()
       RETURNING *`,
      [institutionId, e.asset, e.assetKind || "host", e.criticality || "normal", e.kind || "cve", e.title,
       e.severity || "medium", e.cve ?? null, e.cvss ?? null, e.cvssVersion ?? null, Boolean(e.kev), e.epss ?? null, e.source ?? null, dedup]);
    return r.rows[0];
  }

  // Exposures for the operator (tenant-scoped) or one client. Newest-updated first.
  async listExposures({ institutionId = null, scopeIds = null, limit = 1000 } = {}) {
    const n = Math.min(Math.max(Number(limit) || 1000, 1), 5000);
    let where = "1=1", params = [];
    if (institutionId) { params.push(institutionId); where = `institution_id = $${params.length}`; }
    else if (scopeIds && scopeIds.length) { params.push(scopeIds); where = `institution_id = ANY($${params.length})`; }
    return (await this.db.query(`SELECT * FROM exposures WHERE ${where} ORDER BY updated_at DESC LIMIT ${n}`, params)).rows;
  }

  async getExposure(institutionId, id) {
    return (await this.db.query("SELECT * FROM exposures WHERE institution_id = $1 AND id = $2", [institutionId, id])).rows[0] ?? null;
  }

  // Governed status transition (open → remediating → remediated → accepted). Returns the updated row.
  async setExposureStatus(institutionId, id, status) {
    const r = await this.db.query(
      "UPDATE exposures SET status = $3, updated_at = now() WHERE institution_id = $1 AND id = $2 RETURNING *",
      [institutionId, id, status]);
    return r.rows[0] ?? null;
  }

  // Assets with an OPEN incident right now → Map asset -> { ref, id }. Feeds CTEM's active-threat boost
  // (an exposure on an asset under live attack is prioritized first). Tenant-scoped.
  async openIncidentTargets(scopeIds = null) {
    const params = [];
    let where = "status NOT IN ('resolved','rejected','denied','failed') AND target IS NOT NULL";
    if (scopeIds && scopeIds.length) { params.push(scopeIds); where += ` AND institution_id = ANY($${params.length})`; }
    const rows = (await this.db.query(
      `SELECT DISTINCT ON (target) target, ref, id FROM incidents WHERE ${where} ORDER BY target, created_at DESC`, params)).rows;
    const map = new Map();
    for (const r of rows) map.set(r.target, { ref: r.ref, id: r.id });
    return map;
  }

  // E4 — ITDR identity lens. Fetch veriark-detection incidents whose rule is on the IDENTITY plane
  // (ruleKey ∈ the identity set, parsed from external_id `ruleKey:entity:bucket`). Tenant-scoped. The
  // caller groups by subject (account/source) to build per-identity risk. No new column — derived.
  async identityIncidents({ scopeIds = null, ruleKeys = [], limit = 500 } = {}) {
    if (!ruleKeys.length) return [];
    const params = [ruleKeys];
    let where = "i.source = 'veriark-detection' AND split_part(i.external_id, ':', 1) = ANY($1)";
    if (scopeIds && scopeIds.length) { params.push(scopeIds); where += ` AND i.institution_id = ANY($${params.length})`; }
    const n = Math.min(Math.max(Number(limit) || 500, 1), 2000);
    const sql = `
      SELECT i.id, i.ref, i.external_id, i.target, i.severity, i.status, i.rule, i.summary,
             i.institution_id, i.created_at, inst.name AS institution_name, inst.slug AS institution_slug
      FROM incidents i JOIN institutions inst ON inst.id = i.institution_id
      WHERE ${where}
      ORDER BY i.created_at DESC
      LIMIT ${n}`;
    return (await this.db.query(sql, params)).rows;
  }

  // Prior incidents on the same asset OR the same rule (excluding this one) — the agent's "is this a
  // recurring pattern?" read-tool. Tenant-scoped; capped.
  async relatedIncidents(institutionId, { target = null, rule = null, excludeId = null, limit = 10 } = {}) {
    const n = Math.min(Math.max(Number(limit) || 10, 1), 50);
    return (await this.db.query(
      `SELECT id, ref, summary, target, severity, rule, status, created_at
         FROM incidents
        WHERE institution_id = $1
          AND ($2::text IS NULL OR target = $2 OR rule = $3)
          AND ($4::uuid IS NULL OR id <> $4)
        ORDER BY created_at DESC
        LIMIT $5`,
      [institutionId, target, rule, excludeId, n])).rows;
  }
}

function jsonOrNull(v) { return v == null ? null : JSON.stringify(v); }

// evidenceJson flattens a live EvidencePackage (or an already-plain evidence object) into the stored
// shape. It persists the CANONICALIZED content — the exact structure the hash was computed over —
// because a raw JSON round-trip drops `undefined`-valued keys that canonicalize() had hashed as
// `null`, which would make the post-restart integrity recompute report a FALSE tamper alarm.
function evidenceJson(ev) {
  if (ev instanceof EvidencePackage) {
    return { hash: ev.hash, anchored: ev.anchored, anchorNote: ev.anchorNote, signatures: ev.signatures ?? null, content: canonicalize(ev.content) };
  }
  const content = ev.content ?? ev;
  return { hash: ev.hash, anchored: ev.anchored ?? false, anchorNote: ev.anchorNote ?? "", signatures: ev.signatures ?? null, content: canonicalize(content) };
}
