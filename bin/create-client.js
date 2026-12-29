// Create a Veriark client-portal user for an institution with a REAL password — for production.
//   NEW_CLIENT_PASSWORD='<strong>' node bin/create-client.js <institution-slug> <email> "<display name>"
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword } from "../src/auth.js";

const [slug, username, displayName] = process.argv.slice(2);
const password = process.env.NEW_CLIENT_PASSWORD;
if (!slug || !username || !displayName || !password) {
  console.error('usage: NEW_CLIENT_PASSWORD=\'<strong>\' node bin/create-client.js <institution-slug> <email> "<display name>"');
  process.exit(1);
}

const db = new Db();
const store = new IncidentStore(db);
try {
  const inst = await store.getInstitutionBySlug(slug);
  if (!inst) { console.error(`unknown institution: ${slug}`); process.exit(1); }
  const { salt, hash } = await hashPassword(password);
  const cu = await store.createClientUser({ institutionId: inst.id, username, displayName, passwordHash: hash, passwordSalt: salt });
  console.log(`client user created: ${cu.display_name} (${cu.username}) for ${inst.name}`);
} catch (e) {
  console.error("failed:", e.message);
  process.exitCode = 1;
} finally {
  await db.close();
}
