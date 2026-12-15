import { onRequest } from "firebase-functions/v2/https";
import { logger } from "firebase-functions";
import { db, rtdb, auth, FieldValue, REGION, AUTH_CLOCK_SKEW_S, isValidSerial, deviceUid, audit } from "./common";
import { signatureMatches } from "./crypto";

/**
 * Gauge sign-in. POST JSON { serial, ts, sig, provisioned, fw }
 *   ts  = unix seconds (from NTP)
 *   sig = hex HMAC-SHA256(secret, "<serial>:<ts>")
 *   provisioned = true on the first sign-in after Bluetooth Wi-Fi setup
 * Returns { token } (a Firebase custom token the gauge exchanges for an ID token),
 * plus { owned } so the gauge knows whether anyone is watching.
 */
export const deviceAuth = onRequest({ region: REGION, cors: false }, async (req, res) => {
  if (req.method !== "POST") { res.status(405).json({ error: "method" }); return; }
  const body = (req.body ?? {}) as Record<string, unknown>;
  const serial = typeof body.serial === "string" ? body.serial.trim().toUpperCase() : "";
  const ts = Number(body.ts);
  const sig = typeof body.sig === "string" ? body.sig : "";
  const provisioned = body.provisioned === true;
  const fw = typeof body.fw === "string" ? body.fw.slice(0, 32) : null;

  if (!isValidSerial(serial) || !Number.isInteger(ts)) { res.status(400).json({ error: "bad_request" }); return; }
  if (Math.abs(Date.now() / 1000 - ts) > AUTH_CLOCK_SKEW_S) { res.status(401).json({ error: "clock" }); return; }

  const [serialDoc, secretDoc] = await Promise.all([
    db.doc(`serials/${serial}`).get(),
    db.doc(`deviceSecrets/${serial}`).get(),
  ]);
  // Same answer for "unknown serial" and "bad signature", so serials cannot be probed.
  if (!serialDoc.exists || !secretDoc.exists
      || !signatureMatches(secretDoc.get("secret"), serial, ts, sig)) {
    res.status(401).json({ error: "unauthorized" });
    return;
  }
  if (serialDoc.get("status") === "blocked") { res.status(403).json({ error: "blocked" }); return; }

  // Reject a replayed signature: each sign-in must use a newer timestamp.
  try {
    await db.runTransaction(async (tx) => {
      const sec = await tx.get(secretDoc.ref);
      const last = sec.get("lastAuthTs") ?? 0;
      if (ts <= last) throw new Error("replay");
      tx.update(secretDoc.ref, { lastAuthTs: ts });
    });
  } catch {
    res.status(401).json({ error: "replay" });
    return;
  }

  let owned = false;
  try {
    owned = await completeClaimIfAny(serial, provisioned, fw);
  } catch (e) {
    logger.error("claim completion failed", { serial, e });
  }

  const token = await auth.createCustomToken(deviceUid(serial), { device: true, serial });
  res.json({ token, owned });
});

async function completeClaimIfAny(serial: string, provisioned: boolean, fw: string | null): Promise<boolean> {
  const devRef = db.doc(`devices/${serial}`);
  const claimRef = db.doc(`claims/${serial}`);
  const serialRef = db.doc(`serials/${serial}`);

  const newOwner = await db.runTransaction(async (tx) => {
    const [dev, claim, ser] = await Promise.all([tx.get(devRef), tx.get(claimRef), tx.get(serialRef)]);
    if (dev.exists) {
      if (fw) tx.update(devRef, { firmware: fw, lastSeenAuthAt: FieldValue.serverTimestamp() });
      return null;
    }
    // A claim completes only right after Bluetooth setup, while the claim is fresh.
    if (!provisioned || !claim.exists || claim.get("status") !== "pending"
        || claim.get("expiresAt").toMillis() < Date.now()) {
      return null;
    }
    const uid: string = claim.get("uid");
    const firstEver = !ser.get("firstActivation");
    tx.set(devRef, {
      ownerUid: uid,
      viewerUids: [],
      viewerEmails: {},
      name: serial,
      activatedAt: FieldValue.serverTimestamp(),
      firmware: fw,
    });
    const serUpdate: Record<string, unknown> = { status: "active", ownerUid: uid };
    if (firstEver) {
      // Location is stored once, at the very first activation, and never updated.
      serUpdate.firstActivation = { at: FieldValue.serverTimestamp(), uid, location: claim.get("location") ?? null };
    }
    tx.update(serialRef, serUpdate);
    tx.update(claimRef, { status: "done", doneAt: FieldValue.serverTimestamp(), location: FieldValue.delete() });
    return uid;
  });

  if (newOwner) {
    await rtdb.ref(`access/${serial}`).set({ [newOwner]: true });
    await audit(deviceUid(serial), "activate", serial, { ownerUid: newOwner });
    return true;
  }
  return (await devRef.get()).exists;
}
