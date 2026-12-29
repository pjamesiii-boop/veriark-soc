// Create a Veriark SOC operator (analyst) with a REAL password — for production (do not use the demo seed).
//   NEW_OPERATOR_PASSWORD='<strong>' node bin/create-operator.js <username> "<display name>" <junior|senior|lead>
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword } from "../src/auth.js";

const [username, displayName, role] = process.argv.slice(2);
const password = process.env.NEW_OPERATOR_PASSWORD;
if (!username || !displayName || !["junior", "senior", "lead"].includes(role) || !password) {
  console.error('usage: NEW_OPERATOR_PASSWORD=\'<strong>\' node bin/create-operator.js <username> "<display name>" <junior|senior|lead>');
  process.exit(1);
}

const db = new Db();
const store = new IncidentStore(db);
try {
  const { salt, hash } = await hashPassword(password);
  const a = await store.createAnalyst({ username, displayName, passwordHash: hash, passwordSalt: salt, role });
  console.log(`operator created: ${a.display_name} (${a.username}) · role ${a.role}`);
} catch (e) {
  console.error("failed:", e.message);
  process.exitCode = 1;
} finally {
  await db.close();
}
