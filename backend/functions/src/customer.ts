import { onCall, HttpsError } from "firebase-functions/v2/https";
import {
  db, rtdb, auth, FieldValue, REGION, MAX_VIEWERS, CLAIM_MINUTES,
  cleanSerial, requireUser, requireVerifiedUser, audit,
} from "./common";

const opts = { region: REGION };

/** Screen 3: is this serial whitelisted and still free to claim? */
export const checkSerial = onCall(opts, async (req) => {
  requireUser(req);
  const serial = cleanSerial(req.data?.serial);
  const s = await db.doc(`serials/${serial}`).get();
  if (!s.exists) return { ok: false, reason: "not_registered" };
  if (s.get("status") === "blocked") return { ok: false, reason: "blocked" };
  const d = await db.doc(`devices/${serial}`).get();
  if (d.exists) {
    const mine = d.get("ownerUid") === req.auth!.uid;
    return { ok: false, reason: mine ? "already_yours" : "already_claimed" };
  }
  return { ok: true, serial };
});

/**
 * Opens a 10-minute claim before Bluetooth setup. It completes only when the
 * gauge itself signs in after being provisioned (see deviceAuth).
 * location is optional: { lat, lng, accuracy } from the phone, kept only if
 * this is the gauge's first ever activation.
 */
export const startClaim = onCall(opts, async (req) => {
  const uid = requireVerifiedUser(req);
  const serial = cleanSerial(req.data?.serial);
  const location = parseLocation(req.data?.location);

  await db.runTransaction(async (tx) => {
    const s = await tx.get(db.doc(`serials/${serial}`));
    if (!s.exists) throw new HttpsError("not-found", "This serial number is not registered.");
    if (s.get("status") === "blocked") throw new HttpsError("permission-denied", "This gauge is blocked. Contact the manufacturer.");
    const d = await tx.get(db.doc(`devices/${serial}`));
    if (d.exists) throw new HttpsError("already-exists", "This gauge already has an owner.");
    const c = await tx.get(db.doc(`claims/${serial}`));
    if (c.exists && c.get("uid") !== uid && c.get("status") === "pending"
        && c.get("expiresAt").toMillis() > Date.now()) {
      throw new HttpsError("resource-exhausted", "Someone else is setting up this gauge right now. Try again in 10 minutes.");
    }
    tx.set(db.doc(`claims/${serial}`), {
      uid,
      status: "pending",
      location,
      createdAt: FieldValue.serverTimestamp(),
      expiresAt: new Date(Date.now() + CLAIM_MINUTES * 60_000),
    });
  });
  return { ok: true, serial, expiresInMinutes: CLAIM_MINUTES };
});

function parseLocation(v: unknown): { lat: number; lng: number; accuracy: number | null } | null {
  if (!v || typeof v !== "object") return null;
  const o = v as Record<string, unknown>;
  const lat = Number(o.lat), lng = Number(o.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || Math.abs(lat) > 90 || Math.abs(lng) > 180) return null;
  const acc = Number(o.accuracy);
  return { lat, lng, accuracy: Number.isFinite(acc) ? acc : null };
}

async function ownedDevice(serial: string, uid: string) {
  const ref = db.doc(`devices/${serial}`);
  const d = await ref.get();
  if (!d.exists) throw new HttpsError("not-found", "Gauge not found.");
  if (d.get("ownerUid") !== uid) throw new HttpsError("permission-denied", "Only the gauge admin can do this.");
  return { ref, d };
}

export const renameDevice = onCall(opts, async (req) => {
  const uid = requireUser(req);
  const serial = cleanSerial(req.data?.serial);
  const name = typeof req.data?.name === "string" ? req.data.name.trim() : "";
  if (name.length < 1 || name.length > 40) throw new HttpsError("invalid-argument", "Name must be 1 to 40 characters.");
  const { ref } = await ownedDevice(serial, uid);
  await ref.update({ name });
  return { ok: true };
});

/** Admin shares a gauge with a registered user by email (view-only, max 4). */
export const shareDevice = onCall(opts, async (req) => {
  const uid = requireUser(req);
  const serial = cleanSerial(req.data?.serial);
  const email = typeof req.data?.email === "string" ? req.data.email.trim().toLowerCase() : "";
  if (!email) throw new HttpsError("invalid-argument", "Email is missing.");

  let viewer;
  try {
    viewer = await auth.getUserByEmail(email);
  } catch {
    throw new HttpsError("not-found", "No account uses this email. Ask them to register in the app first.");
  }
  if (viewer.uid === uid) throw new HttpsError("invalid-argument", "You already own this gauge.");

  await db.runTransaction(async (tx) => {
    const ref = db.doc(`devices/${serial}`);
    const d = await tx.get(ref);
    if (!d.exists) throw new HttpsError("not-found", "Gauge not found.");
    if (d.get("ownerUid") !== uid) throw new HttpsError("permission-denied", "Only the gauge admin can share it.");
    const viewers: string[] = d.get("viewerUids") ?? [];
    if (viewers.includes(viewer.uid)) return;
    if (viewers.length >= MAX_VIEWERS) throw new HttpsError("resource-exhausted", `A gauge can be shared with at most ${MAX_VIEWERS} people.`);
    tx.update(ref, {
      viewerUids: FieldValue.arrayUnion(viewer.uid),
      [`viewerEmails.${viewer.uid}`]: viewer.email ?? email,
    });
  });
  await rtdb.ref(`access/${serial}/${viewer.uid}`).set(true);
  await audit(uid, "share", serial, { viewerUid: viewer.uid });
  return { ok: true, viewerUid: viewer.uid };
});

export const unshareDevice = onCall(opts, async (req) => {
  const uid = requireUser(req);
  const serial = cleanSerial(req.data?.serial);
  const viewerUid = typeof req.data?.viewerUid === "string" ? req.data.viewerUid : "";
  if (!viewerUid) throw new HttpsError("invalid-argument", "Viewer is missing.");
  const d = await db.doc(`devices/${serial}`).get();
  if (!d.exists) throw new HttpsError("not-found", "Gauge not found.");
  const owner = d.get("ownerUid");
  // The admin can remove anyone; a viewer can remove themselves.
  if (owner !== uid && viewerUid !== uid) throw new HttpsError("permission-denied", "Only the gauge admin can do this.");
  await d.ref.update({
    viewerUids: FieldValue.arrayRemove(viewerUid),
    [`viewerEmails.${viewerUid}`]: FieldValue.delete(),
  });
  await rtdb.ref(`access/${serial}/${viewerUid}`).remove();
  await audit(uid, "unshare", serial, { viewerUid });
  return { ok: true };
});
