// Crypto-agility layer (E3). The Veriark product is tamper-EVIDENT evidence; its integrity digest is
// SHA-256 (quantum-safe enough — Grover leaves SHA-256 at ~128-bit preimage, and NIST does not mandate
// replacing it). The quantum-VULNERABLE part is AUTHENTICITY: a classical signature (Ed25519/ECDSA) over
// evidence becomes forgeable once a Shor-capable quantum computer exists ("forge-later"). So this module
// adds an algorithm-TAGGED, HYBRID signature — classical Ed25519 + post-quantum ML-DSA-65 (NIST FIPS 204) —
// over each evidence hash, and verification dispatches on the recorded algorithm. Hybrid = valid if EITHER
// scheme holds, the standard migration posture (don't bet solely on newer PQC, nor solely on quantum-broken
// classical). Agility: the algorithm is DATA, so rotating to ML-DSA-87 / SLH-DSA / a future FIPS-206 scheme
// is a registry change, not a re-architecture; old evidence still verifies under its own recorded algorithm.
//
// Keys: provisioned from env (VERIARK_SIGNING_ED25519_PEM / _MLDSA_PEM, base64 PKCS8) = a STABLE published
// identity; absent = an EPHEMERAL demo keypair generated at boot, honestly labelled (mirrors the stub/live
// reasoner + Mock/Procured sensor seam). Public keys are published (/api/evidence-keys) so a third party can
// verify evidence OFFLINE without trusting the server. Requires Node >= 24.6 + OpenSSL >= 3.5 for ML-DSA;
// on an older runtime it degrades to classical-only and says so (never a silent "PQC" claim).

import { createHash, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, createPublicKey, createPrivateKey } from "node:crypto";
import { canonicalize } from "./evidence.js";

export const DIGEST_ALG = "sha-256";
export const CLASSICAL_ALG = "ed25519";
export const PQC_ALG = "ml-dsa-65"; // FIPS 204, NIST security category 3 (balanced)

// Agile content digest — the algorithm is recorded so a future hash migration is a version bump.
export function digest(obj) {
  return { alg: DIGEST_ALG, value: createHash("sha256").update(JSON.stringify(canonicalize(obj))).digest("hex") };
}

// Capability probe: does this runtime's OpenSSL expose ML-DSA? (Node >= 24.6 + OpenSSL >= 3.5.)
export function pqcAvailable() {
  try { generateKeyPairSync(PQC_ALG); return true; } catch { return false; }
}
const PQC = pqcAvailable();

function keyObjFromEnv(pemB64) {
  const priv = createPrivateKey({ key: Buffer.from(pemB64, "base64"), format: "der", type: "pkcs8" });
  return { privateKey: priv, publicKey: createPublicKey(priv) };
}

// The signer owns the loaded keys + exposes sign() and the published keyset. One instance per process.
export class EvidenceSigner {
  constructor(env = process.env) {
    this.pqcAvailable = PQC;
    this.keys = {}; // alg -> { privateKey, publicKey }
    let ephemeral = false;

    // classical (always present)
    if (env.VERIARK_SIGNING_ED25519_PEM) this.keys[CLASSICAL_ALG] = keyObjFromEnv(env.VERIARK_SIGNING_ED25519_PEM);
    else { this.keys[CLASSICAL_ALG] = generateKeyPairSync("ed25519"); ephemeral = true; }

    // post-quantum (only if the runtime supports it)
    if (PQC) {
      if (env.VERIARK_SIGNING_MLDSA_PEM) this.keys[PQC_ALG] = keyObjFromEnv(env.VERIARK_SIGNING_MLDSA_PEM);
      else { this.keys[PQC_ALG] = generateKeyPairSync(PQC_ALG); ephemeral = true; }
    }
    this.ephemeral = ephemeral;
    this.keyId = this.#computeKeyId();
  }

  // A short public fingerprint so a verifier can tell which key signed (and detect rotation/ephemerality).
  #computeKeyId() {
    const spki = Object.keys(this.keys).sort().map((a) => this.keys[a].publicKey.export({ type: "spki", format: "der" }));
    return createHash("sha256").update(Buffer.concat(spki)).digest("hex").slice(0, 16);
  }

  // Sign an evidence hash (hex string). Returns an algorithm-tagged signature per available key.
  // The hash binds the content, so signing the hash authenticates the whole evidence package.
  sign(hashHex) {
    const msg = Buffer.from(String(hashHex), "utf8");
    return Object.keys(this.keys).sort().map((alg) => ({
      alg, keyId: this.keyId, sig: cryptoSign(null, msg, this.keys[alg].privateKey).toString("base64"),
    }));
  }

  // The published public keyset — enough to verify any signature we produce, offline.
  keyset() {
    return {
      keyId: this.keyId,
      ephemeral: this.ephemeral,
      pqc: this.pqcAvailable ? PQC_ALG : "unavailable",
      digestAlg: DIGEST_ALG,
      keys: Object.keys(this.keys).sort().map((alg) => ({
        alg, publicKey: this.keys[alg].publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      })),
    };
  }

  // Compact state for boot-log / UI.
  summary() {
    const algs = Object.keys(this.keys).sort();
    return { keyId: this.keyId, algs, hybrid: algs.includes(PQC_ALG), pqcAvailable: this.pqcAvailable, ephemeral: this.ephemeral };
  }
}

// Stateless verification: given signatures, the evidence hash, and a keyset (public keys by algorithm),
// verify each signature. Returns per-algorithm results + aggregate flags. Agile: an unknown algorithm or a
// keyId mismatch is reported honestly (verified:null), never a crash and never a false pass.
export function verifyEvidence(signatures, hashHex, keyset) {
  const msg = Buffer.from(String(hashHex), "utf8");
  const sigList = Array.isArray(signatures) ? signatures : []; // tolerate a corrupt non-array blob (never throw on .map)
  const pubByAlg = {};
  for (const k of (keyset?.keys || [])) {
    try { pubByAlg[k.alg] = createPublicKey({ key: Buffer.from(k.publicKey, "base64"), type: "spki", format: "der" }); } catch { /* skip malformed */ }
  }
  const results = sigList.map((s) => {
    if (keyset?.keyId && s.keyId && s.keyId !== keyset.keyId) return { alg: s.alg, verified: null, note: "signed by a different key (rotated/ephemeral) — not in the presented keyset" };
    const pub = pubByAlg[s.alg];
    if (!pub) return { alg: s.alg, verified: null, note: "no public key for this algorithm in the keyset" };
    try { return { alg: s.alg, verified: cryptoVerify(null, msg, pub, Buffer.from(s.sig, "base64")) }; }
    catch (e) { return { alg: s.alg, verified: false, note: e.message }; }
  });
  const checked = results.filter((r) => r.verified !== null);
  // Downgrade honesty: if the current keyset advertises a PQC key but this evidence's signatures LACK a
  // PQC signature, the post-quantum protection was never applied or was stripped — surface it explicitly
  // (a non-expert won't infer a downgrade from a missing chip). pqcExpected ⇒ the server can verify PQC.
  const pqcExpected = (keyset?.keys || []).some((k) => k.alg === PQC_ALG);
  const pqcPresent = sigList.some((s) => s.alg === PQC_ALG);
  return {
    results,
    anyVerified: results.some((r) => r.verified === true),
    allVerified: checked.length > 0 && checked.every((r) => r.verified === true),
    pqcVerified: results.some((r) => r.alg === PQC_ALG && r.verified === true),
    pqcExpected,
    pqcMissing: pqcExpected && !pqcPresent, // PQC available but this evidence carries no PQC signature
  };
}
