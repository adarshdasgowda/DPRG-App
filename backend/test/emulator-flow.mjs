// End-to-end check of the claim, sign-in, sharing and admin flow against the
// Firebase emulators. Run from backend/:  npm run test:emulator
import { createHmac } from "node:crypto";
import assert from "node:assert/strict";

const PROJECT = process.env.GCLOUD_PROJECT || "demo-dprg";
const REGION = "asia-south1";
const AUTH = "http://127.0.0.1:9099";
const FS = `http://127.0.0.1:8080/v1/projects/${PROJECT}/databases/(default)/documents`;
const RTDB = "http://127.0.0.1:9000";
// The emulator's Admin SDK uses the "<project>" namespace for demo projects.
const NS = `ns=${process.env.RTDB_NS || PROJECT}`;
const FN = `http://127.0.0.1:5001/${PROJECT}/${REGION}`;
const KEY = "fake-api-key";

async function j(url, opts = {}) {
  const r = await fetch(url, { ...opts, headers: { "content-type": "application/json", ...(opts.headers || {}) } });
  const text = await r.text();
  let body; try { body = JSON.parse(text); } catch { body = text; }
  return { status: r.status, body };
}

async function signUp(email, { verified = true, claims } = {}) {
  const r = await j(`${AUTH}/identitytoolkit.googleapis.com/v1/accounts:signUp?key=${KEY}`, {
    method: "POST", body: JSON.stringify({ email, password: "secret123", returnSecureToken: true }) });
  const uid = r.body.localId;
  const upd = { localId: uid, emailVerified: verified };
  if (claims) upd.customAttributes = JSON.stringify(claims);
  await j(`${AUTH}/identitytoolkit.googleapis.com/v1/projects/${PROJECT}/accounts:update`, {
    method: "POST", headers: { authorization: "Bearer owner" }, body: JSON.stringify(upd) });
  const s = await j(`${AUTH}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${KEY}`, {
    method: "POST", body: JSON.stringify({ email, password: "secret123", returnSecureToken: true }) });
  return { uid, token: s.body.idToken, email };
}

async function call(name, user, data) {
  const r = await j(`${FN}/${name}`, { method: "POST",
    headers: user ? { authorization: `Bearer ${user.token}` } : {}, body: JSON.stringify({ data }) });
  return r.body.error ? { error: r.body.error } : r.body.result;
}

const sign = (secret, serial, ts) => createHmac("sha256", Buffer.from(secret, "hex")).update(`${serial}:${ts}`).digest("hex");
const now = () => Math.floor(Date.now() / 1000);

async function deviceAuth(serial, secret, ts, provisioned) {
  return j(`${FN}/deviceAuth`, { method: "POST",
    body: JSON.stringify({ serial, ts, sig: sign(secret, serial, ts), provisioned, fw: "1.0.0" }) });
}

let passed = 0;
function ok(cond, msg) { assert.ok(cond, msg); passed++; console.log("  ok -", msg); }

// Load the real rules into the namespace the Admin SDK writes to.
import { readFileSync } from "node:fs";
await fetch(`${RTDB}/.settings/rules.json?${NS}`, { method: "PUT", headers: { authorization: "Bearer owner" },
  body: readFileSync(new URL("../database.rules.json", import.meta.url)) });

const SER = "DPRG-TEST-0001";
const boss = await signUp("boss@example.com", { claims: { superadmin: true } });
const alice = await signUp("alice@example.com");
const bob = await signUp("bob@example.com");
const eve = await signUp("eve@example.com");
const unverified = await signUp("new@example.com", { verified: false });

// Manufacturer whitelists a serial
ok((await call("adminAddSerials", alice, { serials: [SER] })).error?.status === "PERMISSION_DENIED", "customer cannot whitelist serials");
const added = await call("adminAddSerials", boss, { serials: [SER.toLowerCase()] });
const secret = added.added[0].secret;
ok(added.added[0].serial === SER && /^[0-9a-f]{64}$/.test(secret), "superadmin whitelists serial and gets its secret");

ok((await call("checkSerial", alice, { serial: "DPRG-NOPE-9" })).reason === "not_registered", "unknown serial is rejected");
ok((await call("checkSerial", alice, { serial: SER })).ok === true, "whitelisted serial passes check");

// Unknown or forged gauges cannot sign in
ok((await deviceAuth("DPRG-NOPE-9", secret, now(), false)).status === 401, "unlisted serial cannot sign in");
ok((await deviceAuth(SER, "ff".repeat(32), now(), false)).status === 401, "wrong secret cannot sign in");

// Claim
ok((await call("startClaim", unverified, { serial: SER })).error?.status === "FAILED_PRECONDITION", "unverified email cannot claim");
ok((await call("startClaim", alice, { serial: SER, location: { lat: 12.97, lng: 77.59, accuracy: 20 } })).ok, "alice opens a claim");
ok((await call("startClaim", eve, { serial: SER })).error?.status === "RESOURCE_EXHAUSTED", "second claimer is blocked during alice's setup");

// Sign-in without fresh provisioning does not complete the claim
let t = now();
let r = await deviceAuth(SER, secret, t, false);
ok(r.status === 200 && r.body.owned === false, "gauge signs in but is not claimed without Bluetooth setup");
ok((await deviceAuth(SER, secret, t, true)).status === 401, "replayed signature is rejected");
r = await deviceAuth(SER, secret, t + 1, true);
ok(r.status === 200 && r.body.owned === true && r.body.token, "gauge sign-in after setup completes alice's claim");

// Gauge exchanges custom token and publishes
const dev = await j(`${AUTH}/identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=${KEY}`, {
  method: "POST", body: JSON.stringify({ token: r.body.token, returnSecureToken: true }) });
const devToken = dev.body.idToken;
const reading = { p: 0.0123, raw: 2048, rssi: -55, fw: "1.0.0", ts: { ".sv": "timestamp" } };
ok((await j(`${RTDB}/live/${SER}.json?${NS}&auth=${devToken}`, { method: "PUT", body: JSON.stringify(reading) })).status === 200, "gauge writes its own reading");
ok((await j(`${RTDB}/live/DPRG-OTHER-1.json?${NS}&auth=${devToken}`, { method: "PUT", body: JSON.stringify(reading) })).status === 401, "gauge cannot write another gauge's reading");
ok((await j(`${RTDB}/live/${SER}.json?${NS}&auth=${alice.token}`, { method: "PUT", body: JSON.stringify(reading) })).status === 401, "customer cannot fake a reading");

const readLive = (u) => j(`${RTDB}/live/${SER}.json?${NS}&auth=${u.token}`);
ok((await readLive(alice)).body.p === 0.0123, "owner reads live pressure");
ok((await readLive(bob)).status === 401, "stranger cannot read live pressure");

const readDev = (u) => j(`${FS}/devices/${SER}`, { headers: { authorization: `Bearer ${u.token}` } });
ok((await readDev(alice)).status === 200, "owner reads gauge record");
ok((await readDev(eve)).status === 403, "stranger cannot read gauge record");
ok((await readDev(boss)).status === 200, "superadmin reads gauge record");
const ser = await j(`${FS}/serials/${SER}`, { headers: { authorization: "Bearer owner" } });
ok(ser.body.fields.firstActivation.mapValue.fields.location.mapValue.fields.lat.doubleValue === 12.97, "activation location stored once on the serial");
ok((await j(`${FS}/deviceSecrets/${SER}`, { headers: { authorization: `Bearer ${boss.token}` } })).status === 403, "secrets unreadable even by superadmin client");

// Sharing
ok((await call("shareDevice", bob, { serial: SER, email: "eve@example.com" })).error?.status === "PERMISSION_DENIED", "non-admin cannot share");
ok((await call("shareDevice", alice, { serial: SER, email: "nobody@example.com" })).error?.status === "NOT_FOUND", "sharing needs a registered email");
ok((await call("shareDevice", alice, { serial: SER, email: "bob@example.com" })).ok, "admin shares with bob");
ok((await readLive(bob)).body.p === 0.0123 && (await readDev(bob)).status === 200, "bob now views readings");
ok((await call("renameDevice", bob, { serial: SER, name: "Hack" })).error?.status === "PERMISSION_DENIED", "viewer cannot rename");
for (let i = 0; i < 3; i++) {
  const u = await signUp(`v${i}@example.com`);
  await call("shareDevice", alice, { serial: SER, email: u.email });
}
ok((await call("shareDevice", alice, { serial: SER, email: "eve@example.com" })).error?.status === "RESOURCE_EXHAUSTED", "fifth viewer is refused");
ok((await call("unshareDevice", alice, { serial: SER, viewerUid: bob.uid })).ok, "admin removes bob");
ok((await readLive(bob)).status === 401, "bob loses access after removal");

// Manufacturer actions
ok((await call("adminTransfer", boss, { serial: SER, email: "eve@example.com" })).ok, "superadmin transfers to eve");
ok((await readLive(alice)).status === 401 && (await readLive(eve)).status === 200, "access moves with ownership");
ok((await call("adminSetSerialStatus", boss, { serial: SER, blocked: true })).ok, "superadmin blocks serial");
ok((await deviceAuth(SER, secret, now() + 2, false)).status === 403, "blocked gauge cannot sign in");
await call("adminSetSerialStatus", boss, { serial: SER, blocked: false });
ok((await call("adminReset", boss, { serial: SER })).ok, "superadmin resets gauge");
ok((await call("checkSerial", bob, { serial: SER })).ok === true, "reset gauge is claimable again");
const users = await call("adminListUsers", boss, {});
ok(users.users.some((u) => u.email === "alice@example.com") && !users.users.some((u) => u.uid.startsWith("dev_")), "superadmin lists customer accounts");

console.log(`\n${passed} checks passed`);
