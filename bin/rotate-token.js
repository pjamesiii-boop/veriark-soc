// Rotate (revoke + reissue) an institution's ingest token. Prints the new token once.
//   node bin/rotate-token.js <institution-slug>
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";

const slug = process.argv[2];
if (!slug) { console.error("usage: node bin/rotate-token.js <institution-slug>"); process.exit(1); }

const db = new Db();
const store = new IncidentStore(db);
try {
  const token = await store.rotateIngestToken(slug);
  if (!token) { console.error(`unknown institution: ${slug}`); process.exitCode = 1; }
  else console.log(`rotated — the previous token is now revoked.\nnew ingest token for ${slug}:\n  ${token}`);
} catch (e) {
  console.error("rotate failed:", e.message);
  process.exitCode = 1;
} finally {
  await db.close();
}
