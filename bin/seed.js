// Seed a couple of client institutions so multi-tenant isolation is demonstrable out of the box.
// Idempotent (upsert on slug). These are illustrative tenants, not real clients.
import { Db } from "../src/db.js";
import { IncidentStore } from "../src/store.js";
import { hashPassword } from "../src/auth.js";

// PRODUCTION GUARD — refuse to seed a production database. This script writes demo
// tenants + demo operators sharing one well-known password; running it against prod
// would inject known credentials. Previously this was prevented by documentation
// only (PRODUCTION.md); now it is enforced in code (Gauntlet Area 9 finding).
if ((process.env.NODE_ENV || "").toLowerCase() === "production") {
  console.error("Refusing to seed: NODE_ENV=production.");
  console.error("This script injects demo tenants and demo operators that share a well-known password — it must never touch a production database.");
  console.error("To provision a real production operator, use: npm run create-operator (see PRODUCTION.md).");
  process.exit(1);
}

const DEMO_PASSWORD = "veriark-demo"; // LOCAL DEMO ONLY — printed below; never a real credential

const INSTITUTIONS = [
  { name: "Accra Trust Bank", slug: "accra-trust-bank", raptorTenant: null },
  { name: "Volta Mobile Money", slug: "volta-mobile-money", raptorTenant: null },
];

const ANALYSTS = [
  { username: "amina", displayName: "Amina Mensah (Head of Delivery)", role: "lead" },
  { username: "kwame", displayName: "Kwame Owusu", role: "senior" },
  { username: "yaw", displayName: "Yaw Boateng", role: "junior" },
];

const CLIENT_USERS = [
  { slug: "accra-trust-bank", username: "ciso@accratrust.test", displayName: "Accra Trust Bank — CISO" },
  { slug: "volta-mobile-money", username: "security@voltamm.test", displayName: "Volta Mobile Money — Security Lead" },
];

const db = new Db();
const store = new IncidentStore(db);
try {
  await db.migrate();
  const instBySlug = {};
  for (const inst of INSTITUTIONS) {
    const row = await store.createInstitution(inst);
    instBySlug[row.slug] = row;
    const tok = row.ingestToken ? `ingest token → ${row.ingestToken}` : "(existing — ingest token unchanged)";
    console.log(`institution ready: ${row.name} (${row.slug})\n  ${tok}`);
  }
  for (const a of ANALYSTS) {
    const { salt, hash } = await hashPassword(DEMO_PASSWORD);
    const row = await store.createAnalyst({ username: a.username, displayName: a.displayName, passwordHash: hash, passwordSalt: salt, role: a.role });
    console.log(`analyst ready: ${row.display_name} — login "${row.username}" · role ${row.role}`);
  }
  await store.setEngagement("accra-trust-bank", { dataResidency: "Ghana", accessScope: "security telemetry and incident metadata only", retentionDays: 365, dpaVersion: "2026.1" });
  await store.setEngagement("volta-mobile-money", { dataResidency: "Ghana", accessScope: "security telemetry and incident metadata only", retentionDays: 180, dpaVersion: "2026.1" });
  console.log("engagement/DPA terms set (residency Ghana · retention 365/180d · DPA 2026.1)");
  console.log(`  (demo password for all analysts: ${DEMO_PASSWORD})`);
  for (const cu of CLIENT_USERS) {
    const inst = instBySlug[cu.slug];
    if (!inst) continue;
    const { salt, hash } = await hashPassword(DEMO_PASSWORD);
    await store.createClientUser({ institutionId: inst.id, username: cu.username, displayName: cu.displayName, passwordHash: hash, passwordSalt: salt });
    console.log(`client user ready: ${cu.displayName} — portal login "${cu.username}"`);
  }
  console.log(`  (client portal at /portal · demo password: ${DEMO_PASSWORD})`);
  console.log("\nPost an alert:  curl -X POST localhost:8900/api/institutions/<slug>/ingest \\\n  -H 'x-veriark-ingest-token: <token>' -H 'content-type: application/json' -d '<alert json>'");
} catch (e) {
  console.error("Seed failed:", e.message);
  process.exitCode = 1;
} finally {
  await db.close();
}
