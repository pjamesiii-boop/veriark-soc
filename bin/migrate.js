// Apply pending database migrations. Safe to re-run (idempotent).
//   npm run migrate                         → migrates postgres:///veriark_soc
//   VERIARK_SOC_DB=postgres:///other npm run migrate
import { Db } from "../src/db.js";

const db = new Db();
try {
  const ran = await db.migrate();
  console.log(ran.length ? `Applied: ${ran.join(", ")}` : "Already up to date — nothing to apply.");
} catch (e) {
  console.error("Migration failed:", e.message);
  process.exitCode = 1;
} finally {
  await db.close();
}
