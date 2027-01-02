// Analyst invitations (migration 021) — real-Postgres tests for the security-critical redemption path:
// atomic single-use accept, expiry, revoke, username-collision, and scope application.
import { test, before, beforeEach, after } from "node:test";
import assert from "node:assert/strict";
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { sessionTokenHash, hashPassword } from "../src/auth.js";

const CONN = process.env.VERIARK_SOC_TEST_DB_INVITES || "postgres:///veriark_soc_test_invites";
let db, store;

const mkInvite = async (over = {}) => {
  const token = `tok${Math.abs(over.n || 1)}${"a".repeat(28)}`.slice(0, 64);
  const row = await store.createAnalystInvite({
    tokenHash: sessionTokenHash(token),
    username: over.username || "newhire",
    displayName: over.displayName || "New Hire",
    role: over.role || "junior",
    scopeSlugs: over.scopeSlugs || [],
    invitedBy: "lead1",
    expiresAt: over.expiresAt || new Date(Date.now() + 7 * 864e5),
  });
  return { token, row };
};
const accept = async (token, pw = "a-strong-passphrase-123") => {
  const { salt, hash } = await hashPassword(pw);
  return store.acceptAnalystInvite({ tokenHash: sessionTokenHash(token), passwordHash: hash, passwordSalt: salt });
};

before(async () => { db = new Db(CONN); await db.migrate(); store = new IncidentStore(db); });
beforeEach(async () => { await db.query("TRUNCATE analyst_invites, analysts, analyst_scopes, institutions RESTART IDENTITY CASCADE"); });
after(async () => { await db.close?.(); });

test("accept creates the analyst at the invited role and consumes the invite (single-use)", async () => {
  const { token } = await mkInvite({ username: "alex", role: "senior" });
  const r = await accept(token);
  assert.equal(r.ok, true);
  assert.equal(r.analyst.username, "alex");
  assert.equal(r.analyst.role, "senior", "account created at the INVITED role, not a client-chosen one");
  // the invite is no longer valid (consumed)
  assert.equal(await store.getValidInviteByTokenHash(sessionTokenHash(token)), null);
  // a second accept fails — single-use
  const r2 = await accept(token);
  assert.equal(r2.ok, false);
  assert.equal(r2.reason, "already_used");
  // exactly one analyst created
  assert.equal((await db.query("SELECT count(*)::int n FROM analysts WHERE username='alex'")).rows[0].n, 1);
});

test("an expired invite cannot be looked up or accepted", async () => {
  const { token } = await mkInvite({ username: "late", expiresAt: new Date(Date.now() - 1000) });
  assert.equal(await store.getValidInviteByTokenHash(sessionTokenHash(token)), null);
  const r = await accept(token);
  assert.equal(r.ok, false);
  assert.equal(r.reason, "expired");
  assert.equal((await db.query("SELECT count(*)::int n FROM analysts")).rows[0].n, 0, "no account created from an expired invite");
});

test("a revoked invite cannot be accepted", async () => {
  const { token, row } = await mkInvite({ username: "gone" });
  assert.ok(await store.revokeAnalystInvite(row.id));
  const r = await accept(token);
  assert.equal(r.ok, false);
  assert.equal(r.reason, "already_used"); // status is now 'revoked', not pending
  assert.equal((await db.query("SELECT count(*)::int n FROM analysts")).rows[0].n, 0);
  // revoking a non-pending invite is a no-op
  assert.equal(await store.revokeAnalystInvite(row.id), null);
});

test("accept refuses to overwrite an existing username", async () => {
  const { salt, hash } = await hashPassword("existing-analyst-pw-xyz");
  await store.createAnalyst({ username: "dup", displayName: "Already Here", passwordHash: hash, passwordSalt: salt, role: "lead" });
  const { token } = await mkInvite({ username: "dup", role: "junior" });
  const r = await accept(token);
  assert.equal(r.ok, false);
  assert.equal(r.reason, "username_taken");
  // the existing analyst is untouched (still lead, not downgraded to the invite's junior)
  const a = await store.getAnalystByUsername("dup");
  assert.equal(a.role, "lead", "an invite must NEVER overwrite/downgrade an existing analyst");
});

test("accept applies the invited client scope", async () => {
  const inst = (await db.query("INSERT INTO institutions (slug, name, retention_days) VALUES ('acme','Acme',90) RETURNING id")).rows[0];
  const { token } = await mkInvite({ username: "scoped", scopeSlugs: ["acme"] });
  const r = await accept(token);
  assert.equal(r.ok, true);
  const scopes = (await db.query("SELECT institution_id FROM analyst_scopes WHERE analyst_id=$1", [r.analyst.id])).rows;
  assert.equal(scopes.length, 1);
  assert.equal(scopes[0].institution_id, inst.id);
});
