import { initializeApp, getApps } from "firebase-admin/app";
import { getFirestore, FieldValue } from "firebase-admin/firestore";
import { getDatabase } from "firebase-admin/database";
import { getAuth } from "firebase-admin/auth";
import { HttpsError, CallableRequest } from "firebase-functions/v2/https";

if (getApps().length === 0) initializeApp();

export const db = getFirestore();
export const rtdb = getDatabase();
export const auth = getAuth();
export { FieldValue };

/** Region closest to the gauges. Change before the first deploy if needed. */
export const REGION = "asia-south1";

export const MAX_VIEWERS = 4;
export const CLAIM_MINUTES = 10;
export const AUTH_CLOCK_SKEW_S = 300;

const SERIAL_RE = /^[A-Za-z0-9-]{4,32}$/;

export function cleanSerial(value: unknown): string {
  if (typeof value !== "string") throw new HttpsError("invalid-argument", "Serial number is missing.");
  const s = value.trim().toUpperCase();
  if (!SERIAL_RE.test(s)) throw new HttpsError("invalid-argument", "Serial number format is not valid.");
  return s;
}

export function isValidSerial(s: string): boolean {
  return SERIAL_RE.test(s);
}

export function requireUser(req: CallableRequest): string {
  if (!req.auth) throw new HttpsError("unauthenticated", "Please log in.");
  return req.auth.uid;
}

export function requireVerifiedUser(req: CallableRequest): string {
  const uid = requireUser(req);
  if (req.auth?.token.email_verified !== true) {
    throw new HttpsError("failed-precondition", "Please verify your email address first.");
  }
  return uid;
}

export function requireSuperadmin(req: CallableRequest): string {
  const uid = requireUser(req);
  if (req.auth?.token.superadmin !== true) throw new HttpsError("permission-denied", "Manufacturer access only.");
  return uid;
}

export async function audit(actorUid: string, action: string, serial: string | null, details: Record<string, unknown> = {}) {
  await db.collection("auditLog").add({ actorUid, action, serial, details, at: FieldValue.serverTimestamp() });
}

/** Device sign-in uid; kept apart from human accounts. */
export function deviceUid(serial: string): string {
  return `dev_${serial}`;
}
