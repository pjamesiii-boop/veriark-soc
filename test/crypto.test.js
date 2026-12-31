// E3 — post-quantum crypto-agility. Proves the agility layer: hybrid (Ed25519 + ML-DSA-65) signing +
// verification round-trip, tamper detection, OFFLINE verification from the published keyset only, honest
// handling of key rotation / unknown algorithms (never a false pass), provisioned-vs-ephemeral keys, and
// that signing is ADDITIVE (never changes the evidence hash; unsigned evidence stays valid). Plus an engine
// integration proving the governed flow actually signs its evidence. Pure crypto — no DB.

import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { EvidenceSigner, verifyEvidence, digest, DIGEST_ALG, PQC_ALG, CLASSICAL_ALG, pqcAvailable } from "../src/crypto.js";
import { EvidencePackage } from "../src/evidence.js";
import { SOCEngine } from "../src/soc.js";

const PQC = pqcAvailable(); // this runtime (node:24+ / OpenSSL 3.5+) — prod image is node:24

test("digest() is algorithm-tagged + deterministic over canonicalized content", () => {
  const a = digest({ b: 1, a: 2 });
  const b = digest({ a: 2, b: 1 }); // key order must not matter
  assert.equal(a.alg, DIGEST_ALG);
  assert.equal(a.value, b.value);
  assert.match(a.value, /^[a-f0-9]{64}$/);
});

test("hybrid sign + verify round-trip: ed25519 AND ml-dsa-65 both valid; pqcVerified true", () => {
  const signer = new EvidenceSigner({}); // ephemeral demo keys
  const hash = digest({ evidence: "x" }).value;
  const sigs = signer.sign(hash);
  const algs = sigs.map((s) => s.alg).sort();
  assert.ok(algs.includes(CLASSICAL_ALG), "classical signature present");
  if (PQC) assert.ok(algs.includes(PQC_ALG), "post-quantum signature present on a PQC runtime");

  const v = verifyEvidence(sigs, hash, signer.keyset());
  assert.equal(v.allVerified, true);
  assert.equal(v.anyVerified, true);
  if (PQC) assert.equal(v.pqcVerified, true, "ML-DSA signature verifies");
  for (const r of v.results) assert.equal(r.verified, true, `${r.alg} verifies`);
});

test("tamper detection: a one-char change in the hash fails every signature", () => {
  const signer = new EvidenceSigner({});
  const hash = digest({ evidence: "y" }).value;
  const sigs = signer.sign(hash);
  const tampered = verifyEvidence(sigs, hash.slice(0, -1) + (hash.endsWith("0") ? "1" : "0"), signer.keyset());
  assert.equal(tampered.anyVerified, false);
  assert.equal(tampered.allVerified, false);
  for (const r of tampered.results) assert.equal(r.verified, false);
});

test("OFFLINE verification: a third party with ONLY the published keyset can verify", () => {
  const signer = new EvidenceSigner({});
  const hash = digest({ e: 1 }).value;
  const sigs = signer.sign(hash);
  // simulate a verifier that only has the JSON keyset (public keys), not the signer object
  const publishedKeyset = JSON.parse(JSON.stringify(signer.keyset()));
  const v = verifyEvidence(sigs, hash, publishedKeyset);
  assert.equal(v.allVerified, true, "public keyset alone is sufficient to verify");
});

test("fail-closed on a DIFFERENT key: signatures from signer A do NOT verify under signer B's keyset", () => {
  const a = new EvidenceSigner({});
  const b = new EvidenceSigner({});
  const hash = digest({ e: 2 }).value;
  const sigs = a.sign(hash);
  const v = verifyEvidence(sigs, hash, b.keyset()); // keyId mismatch
  assert.equal(v.allVerified, false);
  assert.equal(v.anyVerified, false);
  for (const r of v.results) assert.equal(r.verified, null, "keyId mismatch is honestly 'unverifiable', not a false pass or a false fail");
});

test("agile: an unknown algorithm in the signatures is reported, not crashed or falsely passed", () => {
  const signer = new EvidenceSigner({});
  const hash = digest({ e: 3 }).value;
  const sigs = [...signer.sign(hash), { alg: "pq-scheme-2030", keyId: signer.keyId, sig: "AAAA" }];
  const v = verifyEvidence(sigs, hash, signer.keyset());
  const unknown = v.results.find((r) => r.alg === "pq-scheme-2030");
  assert.equal(unknown.verified, null);
  assert.match(unknown.note, /no public key/i);
  assert.equal(v.anyVerified, true, "the known-good signatures still verify");
});

test("provisioned keys (env PEM) are stable + non-ephemeral; same env → same keyId", () => {
  const ed = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
  const env = { VERIARK_SIGNING_ED25519_PEM: ed };
  if (PQC) env.VERIARK_SIGNING_MLDSA_PEM = generateKeyPairSync(PQC_ALG).privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
  const s1 = new EvidenceSigner(env);
  const s2 = new EvidenceSigner(env);
  assert.equal(s1.ephemeral, false, "provisioned key is not ephemeral");
  assert.equal(s1.keyId, s2.keyId, "same provisioned key → same keyId (stable identity)");
  const hash = digest({ e: 4 }).value;
  assert.equal(verifyEvidence(s1.sign(hash), hash, s2.keyset()).allVerified, true, "cross-instance verify with the same provisioned key");
});

test("signing is ADDITIVE: EvidencePackage.signatures defaults null; setting it never changes the hash", () => {
  const pkg = new EvidencePackage({ incident: "INC-1", action: "contain" });
  const hashBefore = pkg.hash;
  assert.equal(pkg.signatures, null, "unsigned by default (older evidence stays valid)");
  const signer = new EvidenceSigner({});
  pkg.signatures = signer.sign(pkg.hash);
  assert.equal(pkg.hash, hashBefore, "attaching signatures does not alter the content digest");
  assert.equal(pkg.verify(), true, "recompute still valid");
  assert.equal(verifyEvidence(pkg.signatures, pkg.hash, signer.keyset()).allVerified, true);
});

test("unsigned evidence verifies gracefully (no signatures → empty result, no crash)", () => {
  const signer = new EvidenceSigner({});
  const v = verifyEvidence(null, digest({ e: 5 }).value, signer.keyset());
  assert.equal(v.anyVerified, false);
  assert.equal(v.allVerified, false);
  assert.deepEqual(v.results, []);
});

test("downgrade honesty: stripping the ML-DSA signature is flagged (pqcMissing), not silently accepted", (t) => {
  if (!PQC) return; // only meaningful where PQC is available/advertised
  const signer = new EvidenceSigner({});
  const hash = digest({ e: 6 }).value;
  const full = signer.sign(hash);
  const classicalOnly = full.filter((s) => s.alg === CLASSICAL_ALG); // attacker strips the PQC signature
  const v = verifyEvidence(classicalOnly, hash, signer.keyset());
  assert.equal(v.allVerified, true, "the remaining ed25519 signature still verifies (integrity intact)");
  assert.equal(v.pqcVerified, false, "but no PQC signature verified");
  assert.equal(v.pqcMissing, true, "and the missing post-quantum protection is surfaced, not hidden");
});

test("corrupt (non-array) signatures blob does not throw — returns empty, honest", () => {
  const signer = new EvidenceSigner({});
  const hash = digest({ e: 7 }).value;
  for (const bad of [{ not: "an array" }, 42, "oops"]) {
    const v = verifyEvidence(bad, hash, signer.keyset());
    assert.deepEqual(v.results, []);
    assert.equal(v.anyVerified, false);
    assert.equal(v.allVerified, false);
  }
});

test("engine integration: the governed flow SIGNS its evidence, and it verifies", async () => {
  const gov = { authorize: async (op) => ({ operation: op, allowed: true, reason: "ok", correlationId: "c", recourse: [] }), ingestEvents: async () => ({ ok: true }) };
  const sensor = { contain: async () => ({ vendor: "mock", action: "contain", target: "T", vendorRef: "r1" }) };
  const signer = new EvidenceSigner({});
  const eng = new SOCEngine({ gov, sensor, ledgerEnabled: true, signer });
  const incident = { id: "INC-9", summary: "s", target: "T", severity: "high", rule: "r", detectedAt: new Date().toISOString(), sources: [] };
  const held = await eng.handle(incident);
  assert.equal(held.status, "held");
  const resolved = await eng.approve(held, "amina");
  assert.ok(resolved.evidence.signatures && resolved.evidence.signatures.length, "evidence is signed");
  const v = verifyEvidence(resolved.evidence.signatures, resolved.evidence.hash, signer.keyset());
  assert.equal(v.allVerified, true, "the signed evidence verifies");
  if (PQC) assert.equal(v.pqcVerified, true, "post-quantum signature present + valid");
});
