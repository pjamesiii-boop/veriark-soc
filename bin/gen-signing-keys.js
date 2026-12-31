#!/usr/bin/env node
// Generate a DURABLE evidence-signing keypair (E3). Run once; paste the two private-key env vars into
// Railway (or your secret store) to give Veriark a STABLE published signing identity instead of the
// ephemeral per-boot demo key. The private keys are secrets — never commit them, never log them anywhere
// but here. The PUBLIC keys are safe to publish (they already serve at /api/evidence-keys).
//
//   node bin/gen-signing-keys.js
//
// Requires Node >= 24.6 + OpenSSL >= 3.5 for the ML-DSA (post-quantum) key.

import { generateKeyPairSync, createHash } from "node:crypto";

function pkcs8B64(privateKey) { return privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"); }
function spkiB64(publicKey) { return publicKey.export({ type: "spki", format: "der" }).toString("base64"); }

const ed = generateKeyPairSync("ed25519");

let ml = null, pqcNote = "";
try { ml = generateKeyPairSync("ml-dsa-65"); }
catch (e) { pqcNote = `\n# WARNING: ML-DSA unavailable in this runtime (${e.code || e.message}). Need Node >= 24.6 + OpenSSL >= 3.5.\n# Generated the classical Ed25519 key only; re-run on a PQC-capable runtime to add the post-quantum key.`; }

const keyId = createHash("sha256")
  .update(Buffer.concat([ed.publicKey.export({ type: "spki", format: "der" }), ...(ml ? [ml.publicKey.export({ type: "spki", format: "der" })] : [])]))
  .digest("hex").slice(0, 16);

process.stdout.write(`# Veriark evidence-signing keypair — key id ${keyId}${pqcNote}
# Set these as SECRETS (Railway variables). Private keys: PKCS8 DER, base64. Do NOT commit.
VERIARK_SIGNING_ED25519_PEM=${pkcs8B64(ed.privateKey)}
${ml ? `VERIARK_SIGNING_MLDSA_PEM=${pkcs8B64(ml.privateKey)}\n` : ""}
# Public keys (safe to publish/record; these also serve live at /api/evidence-keys):
#   ed25519   (SPKI b64): ${spkiB64(ed.publicKey)}
${ml ? `#   ml-dsa-65 (SPKI b64): ${spkiB64(ml.publicKey)}\n` : ""}`);
