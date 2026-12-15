// Whitelists serial numbers and prints each one's device secret, for flashing.
// Use this until the manufacturer app exists; it does the same as adminAddSerials.
// Usage (from backend/):
//   GOOGLE_APPLICATION_CREDENTIALS=service-account.json node scripts/add-serials.cjs DPRG-0001 DPRG-0002
// Output is CSV (serial,secret). Keep it private: anyone with a secret can impersonate that gauge.
const { createRequire } = require("node:module");
const { randomBytes } = require("node:crypto");
const req = createRequire(require.resolve("../functions/package.json"));
const { initializeApp } = req("firebase-admin/app");
const { getFirestore, FieldValue } = req("firebase-admin/firestore");

const serials = [...new Set(process.argv.slice(2).map((s) => s.trim().toUpperCase()))];
if (!serials.length || serials.some((s) => !/^[A-Za-z0-9-]{4,32}$/.test(s))) {
  console.error("Usage: node scripts/add-serials.cjs <serial> [serial ...]  (4-32 letters, digits or -)");
  process.exit(1);
}
initializeApp();
const db = getFirestore();
(async () => {
  const existing = await db.getAll(...serials.map((s) => db.doc(`serials/${s}`)));
  const taken = existing.filter((d) => d.exists).map((d) => d.id);
  if (taken.length) throw new Error(`Already registered: ${taken.join(", ")}`);
  const batch = db.batch();
  const rows = [];
  for (const serial of serials) {
    const secret = randomBytes(32).toString("hex");
    batch.set(db.doc(`serials/${serial}`), { status: "whitelisted", createdAt: FieldValue.serverTimestamp(), createdBy: "script" });
    batch.set(db.doc(`deviceSecrets/${serial}`), { secret, lastAuthTs: 0 });
    rows.push(`${serial},${secret}`);
  }
  await batch.commit();
  console.log("serial,secret\n" + rows.join("\n"));
})().catch((e) => { console.error(e.message); process.exit(1); });
