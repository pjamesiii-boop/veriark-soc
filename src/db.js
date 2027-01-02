// Postgres access for the Veriark SOC app. This is the app's OWN database — the SOC's incidents and
// tenants live here. Raptor is NOT this database; Raptor is reached only over its HTTP API
// (src/raptor.js). Keeping them separate is the whole point of a vertical: the app owns its data,
// and consumes Raptor's governance/evidence as a service.

import pg from "pg";
import { readFile, readdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const __dir = dirname(fileURLToPath(import.meta.url));
const MIGRATIONS = join(__dir, "..", "migrations");

// Connection string: VERIARK_SOC_DB wins (tests point it at veriark_soc_test), then DATABASE_URL,
// then a local default. Never a hardcoded production DSN.
const DEFAULT_CONN = process.env.VERIARK_SOC_DB || process.env.DATABASE_URL || "postgres:///veriark_soc";

export class Db {
  constructor(conn = DEFAULT_CONN) {
    this.pool = new pg.Pool({ connectionString: conn });
  }

  query(text, params) { return this.pool.query(text, params); }

  // withTx runs fn inside a transaction, committing on success and rolling back on any throw.
  async withTx(fn) {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const r = await fn(client);
      await client.query("COMMIT");
      return r;
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }
  }

  // migrate applies every migrations/*.sql not yet recorded, in filename order, each in its own
  // transaction. Idempotent: re-running applies nothing. Returns the list of files applied this run.
  async migrate() {
    await this.query(
      `CREATE TABLE IF NOT EXISTS schema_migrations (
         version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    const files = (await readdir(MIGRATIONS)).filter((f) => f.endsWith(".sql")).sort();
    const applied = new Set(
      (await this.query("SELECT version FROM schema_migrations")).rows.map((r) => r.version));
    const ran = [];
    for (const f of files) {
      if (applied.has(f)) continue;
      const sql = await readFile(join(MIGRATIONS, f), "utf8");
      await this.withTx(async (c) => {
        await c.query(sql);
        await c.query("INSERT INTO schema_migrations (version) VALUES ($1)", [f]);
      });
      ran.push(f);
    }
    return ran;
  }

  // pendingMigrations returns migration files present on disk but NOT yet recorded in
  // schema_migrations — READ-ONLY (no DDL), so it is safe for the non-bypassing prod app role.
  // Used by the boot drift preflight when SOC_SKIP_MIGRATE=1 to refuse serving a schema-behind DB.
  async pendingMigrations() {
    const files = (await readdir(MIGRATIONS)).filter((f) => f.endsWith(".sql")).sort();
    let applied;
    try {
      applied = new Set(
        (await this.query("SELECT version FROM schema_migrations")).rows.map((r) => r.version));
    } catch (e) {
      // An ABSENT table (undefined_table / pg 42P01) means the DB was never migrated → all pending.
      // Any OTHER error (permission denied, connection blip) must NOT be masked as all-pending — that
      // would let SOC_STRICT_MIGRATE=1 false-refuse a working deploy. Rethrow so the caller treats it
      // as "DB unreachable" (warn + boot) rather than drift.
      if (e && e.code === "42P01") return files;
      throw e;
    }
    return files.filter((f) => !applied.has(f));
  }

  // withAdvisoryLock runs fn while holding a session-level advisory lock on `key`, on a DEDICATED
  // pooled connection — the acquire AND release happen on the SAME backend. This matters: a session
  // advisory lock is owned by the connection that took it, so releasing it via this.query() (a random
  // pooled connection) would FAIL and leak the lock until that backend closed — after which the sweep
  // could never re-acquire. Non-blocking: if the lock is already held (another tick/instance), fn does
  // NOT run and this returns { ran: false }. Serializes periodic sweeps across ticks and app instances.
  async withAdvisoryLock(key, fn) {
    const client = await this.pool.connect();
    try {
      const got = (await client.query("SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS ok", [key])).rows[0]?.ok;
      if (!got) return { ran: false };
      try { return { ran: true, result: await fn() }; }
      finally { await client.query("SELECT pg_advisory_unlock(hashtextextended($1, 0))", [key]).catch(() => {}); }
    } finally {
      client.release();
    }
  }

  // withAdvisoryLockBlocking is the BLOCKING sibling of withAdvisoryLock: it WAITS for the lock on a
  // dedicated connection, runs fn, releases. Used as a per-run mutex to serialize playbook advance/abort
  // so they can't interleave (one must finish before the other starts). Acquire+release on the same backend.
  async withAdvisoryLockBlocking(key, fn) {
    const client = await this.pool.connect();
    try {
      await client.query("SELECT pg_advisory_lock(hashtextextended($1, 0))", [key]);
      try { return await fn(); }
      finally { await client.query("SELECT pg_advisory_unlock(hashtextextended($1, 0))", [key]).catch(() => {}); }
    } finally {
      client.release();
    }
  }

  // withInstitution runs fn inside a tx with the RLS scope GUC set to institutionId (set_config,
  // local to the tx, injection-safe). Under a NON-BYPASSING role this binds the incidents RLS policy
  // to this tenant; under a superuser/owner connection RLS is bypassed and the explicit institution_id
  // predicate in the query remains the real guard.
  async withInstitution(institutionId, fn) {
    return this.withTx(async (c) => {
      await c.query("SELECT set_config('app.institution', $1, true)", [String(institutionId)]);
      return fn(c);
    });
  }

  async close() { await this.pool.end(); }
}
