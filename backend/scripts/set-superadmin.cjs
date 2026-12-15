// Gives an existing account the manufacturer (superadmin) role.
// Usage (from backend/):
//   GOOGLE_APPLICATION_CREDENTIALS=service-account.json node scripts/set-superadmin.cjs you@example.com
// The account must sign out and back in for the role to take effect.
const { createRequire } = require("node:module");
const req = createRequire(require.resolve("../functions/package.json"));
const { initializeApp } = req("firebase-admin/app");
const { getAuth } = req("firebase-admin/auth");

const email = process.argv[2];
if (!email) { console.error("Usage: node scripts/set-superadmin.cjs <email>"); process.exit(1); }
initializeApp();
(async () => {
  const user = await getAuth().getUserByEmail(email);
  await getAuth().setCustomUserClaims(user.uid, { ...(user.customClaims || {}), superadmin: true });
  console.log(`Superadmin role given to ${email} (${user.uid}).`);
})().catch((e) => { console.error(e.message); process.exit(1); });
