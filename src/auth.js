// Operator authentication + the earned-autonomy ladder.
//
// Passwords: scrypt (salted, memory-hard KDF) — right for low-entropy human passwords. Sessions:
// an opaque 256-bit random token; only its SHA-256 is stored, so a DB read can't recover a live
// session. The LADDER gates which analyst may AUTHORIZE which severity — the human-side authorization
// layer, distinct from (and on top of) Raptor's policy governance of the action itself.

import { scrypt as _scrypt, randomBytes, timingSafeEqual, createHash } from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(_scrypt); // ASYNC — never block the single-threaded SOC event loop on a hash
export const MAX_PASSWORD_LEN = 256; // bound the KDF input so a giant password can't amplify cost

export async function hashPassword(password, salt = randomBytes(16).toString("hex")) {
  const hash = (await scrypt(String(password).slice(0, MAX_PASSWORD_LEN), salt, 64)).toString("hex");
  return { salt, hash };
}

export async function verifyPassword(password, salt, expectedHash) {
  const h = await scrypt(String(password).slice(0, MAX_PASSWORD_LEN), salt, 64);
  const e = Buffer.from(expectedHash, "hex");
  return h.length === e.length && timingSafeEqual(h, e);
}

export function newSessionToken() {
  const token = randomBytes(32).toString("hex"); // 256-bit
  return { token, hash: sessionTokenHash(token) };
}

// A human-transcribable ONE-TIME password for a brand-new client login, revealed once at onboarding
// so a lead can hand it to the client. 16 Crockford-base32 chars (~78 bits), grouped for legibility,
// no ambiguous glyphs (0/O/1/I/L/U). It is a real password — hashed with scrypt like any other — not a
// session token. (A client-side password-reset flow is a separate, not-yet-built capability.)
const CROCKFORD = "23456789ABCDEFGHJKMNPQRSTVWXYZ"; // 30 unambiguous chars
export function genTempPassword() {
  const bytes = randomBytes(16);
  let out = "";
  for (let i = 0; i < 16; i++) {
    if (i > 0 && i % 4 === 0) out += "-";
    out += CROCKFORD[bytes[i] % CROCKFORD.length];
  }
  return out; // e.g. "7K3M-9QWA-RT4N-8PH2"
}
export const sessionTokenHash = (t) => createHash("sha256").update(t).digest("hex");

// Earned-autonomy ladder. A role's rank must meet the authority a severity demands to approve alone.
const RANK = { viewer: 0, junior: 1, senior: 2, lead: 3 };
// viewer is READ-ONLY: it may see the console but perform no mutating action. canMutate gates every
// operator write (approve/reject/assign/notes/engagement/onboarding/playbooks/reports/config/…).
export function canMutate(role) { return (RANK[role] ?? 0) >= RANK.junior; }
export const ROLES = ["viewer", "junior", "senior", "lead"];
const NEED = { low: 1, medium: 1, high: 2, critical: 3 };

export function canApprove(role, severity) {
  return (RANK[role] ?? 0) >= (NEED[String(severity).toLowerCase()] ?? 3);
}

export function minRoleFor(severity) {
  const need = NEED[String(severity).toLowerCase()] ?? 3;
  return ["junior", "senior", "lead"].find((r) => RANK[r] >= need) ?? "lead";
}

// QA sign-off: a lead, on a resolved-but-unsigned incident, who is NOT its approver (separation of
// duties — the same person cannot both authorize the action and sign off its work product).
export function canQA(analyst, incidentRow) {
  return analyst.role === "lead"
    && incidentRow.status === "resolved"
    && !incidentRow.qa
    && !!incidentRow.approver_analyst_id            // fail CLOSED: no recorded approver → nobody may QA
    && incidentRow.approver_analyst_id !== analyst.id;
}
