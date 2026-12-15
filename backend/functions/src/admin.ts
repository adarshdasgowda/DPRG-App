import { onCall, HttpsError } from "firebase-functions/v2/https";
import { db, rtdb, auth, FieldValue, REGION, cleanSerial, requireSuperadmin, audit } from "./common";
import { newDeviceSecret } from "./crypto";

const opts = { region: REGION };

/**
 * Whitelist new serials. Returns each serial's secret ONCE, for flashing.
 * data: { serials: string[] } (max 500 per call)
 */
export const adminAddSerials = onCall(opts, async (req) => {
  const uid = requireSuperadmin(req);
  const list: unknown = req.data?.serials;
  if (!Array.isArray(list) || list.length === 0 || list.length > 500) {
    throw new HttpsError("invalid-argument", "Send 1 to 500 serial numbers.");
  }
  const serials = [...new Set(list.map(cleanSerial))];
  const existing = await db.getAll(...serials.map((s) => db.doc(`serials/${s}`)));
  const taken = existing.filter((d) => d.exists).map((d) => d.id);
  if (taken.length) throw new HttpsError("already-exists", `Already registered: ${taken.join(", ")}`);

  const out: { serial: string; secret: string }[] = [];
  const batch = db.batch();
  for (const serial of serials) {
    const secret = newDeviceSecret();
    batch.set(db.doc(`serials/${serial}`), { status: "whitelisted", createdAt: FieldValue.serverTimestamp(), createdBy: uid });
    batch.set(db.doc(`deviceSecrets/${serial}`), { secret, lastAuthTs: 0 });
    out.push({ serial, secret });
  }
  await batch.commit();
  await audit(uid, "add_serials", null, { count: out.length });
  return { added: out };
});

/** Block or unblock a serial. A blocked gauge is refused at its next sign-in. */
export const adminSetSerialStatus = onCall(opts, async (req) => {
  const uid = requireSuperadmin(req);
  const serial = cleanSerial(req.data?.serial);
  const blocked = req.data?.blocked === true;
  const ref = db.doc(`serials/${serial}`);
  const s = await ref.get();
  if (!s.exists) throw new HttpsError("not-found", "Serial not registered.");
  const owned = (await db.doc(`devices/${serial}`).get()).exists;
  await ref.update({ status: blocked ? "blocked" : owned ? "active" : "whitelisted" });
  await audit(uid, blocked ? "block" : "unblock", serial);
  return { ok: true };
});

/** Move a gauge to another registered account. Viewers are removed. */
export const adminTransfer = onCall(opts, async (req) => {
  const uid = requireSuperadmin(req);
  const serial = cleanSerial(req.data?.serial);
  const email = typeof req.data?.email === "string" ? req.data.email.trim().toLowerCase() : "";
  let target;
  try { target = await auth.getUserByEmail(email); } catch {
    throw new HttpsError("not-found", "No account uses this email.");
  }
  const ref = db.doc(`devices/${serial}`);
  const d = await ref.get();
  if (!d.exists) throw new HttpsError("not-found", "This gauge has not been activated.");
  const from = d.get("ownerUid");
  await ref.update({ ownerUid: target.uid, viewerUids: [], viewerEmails: {}, transferredAt: FieldValue.serverTimestamp() });
  await db.doc(`serials/${serial}`).update({ ownerUid: target.uid });
  await rtdb.ref(`access/${serial}`).set({ [target.uid]: true });
  await audit(uid, "transfer", serial, { from, to: target.uid });
  return { ok: true };
});

/** Release a gauge so a new first user can claim it. First-activation record is kept. */
export const adminReset = onCall(opts, async (req) => {
  const uid = requireSuperadmin(req);
  const serial = cleanSerial(req.data?.serial);
  const s = await db.doc(`serials/${serial}`).get();
  if (!s.exists) throw new HttpsError("not-found", "Serial not registered.");
  const d = await db.doc(`devices/${serial}`).get();
  await db.doc(`devices/${serial}`).delete();
  await db.doc(`claims/${serial}`).delete();
  await db.doc(`serials/${serial}`).update({
    status: s.get("status") === "blocked" ? "blocked" : "whitelisted",
    ownerUid: FieldValue.delete(),
  });
  await rtdb.ref(`access/${serial}`).remove();
  await rtdb.ref(`live/${serial}`).remove();
  await audit(uid, "reset", serial, { previousOwner: d.exists ? d.get("ownerUid") : null });
  return { ok: true };
});

/** Page through accounts. data: { pageToken? } */
export const adminListUsers = onCall(opts, async (req) => {
  requireSuperadmin(req);
  const page = await auth.listUsers(100, typeof req.data?.pageToken === "string" ? req.data.pageToken : undefined);
  return {
    users: page.users.map((u) => ({
      uid: u.uid,
      email: u.email ?? null,
      emailVerified: u.emailVerified,
      disabled: u.disabled,
      createdAt: u.metadata.creationTime,
      lastSignIn: u.metadata.lastSignInTime,
    })).filter((u) => !u.uid.startsWith("dev_")),
    nextPageToken: page.pageToken ?? null,
  };
});

export const adminDisableUser = onCall(opts, async (req) => {
  const uid = requireSuperadmin(req);
  const target = typeof req.data?.uid === "string" ? req.data.uid : "";
  if (!target || target === uid) throw new HttpsError("invalid-argument", "Choose another account.");
  const disabled = req.data?.disabled !== false;
  await auth.updateUser(target, { disabled });
  if (disabled) await auth.revokeRefreshTokens(target);
  await audit(uid, disabled ? "disable_user" : "enable_user", null, { target });
  return { ok: true };
});
