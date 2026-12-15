import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** 32 random bytes as 64 hex chars: the secret flashed into each gauge. */
export function newDeviceSecret(): string {
  return randomBytes(32).toString("hex");
}

/** The signature a gauge sends: HMAC-SHA256(secret, "<serial>:<ts>") as hex. */
export function deviceSignature(secretHex: string, serial: string, ts: number): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(`${serial}:${ts}`).digest("hex");
}

export function signatureMatches(secretHex: string, serial: string, ts: number, sigHex: string): boolean {
  if (typeof sigHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(sigHex)) return false;
  const expected = Buffer.from(deviceSignature(secretHex, serial, ts), "hex");
  return timingSafeEqual(expected, Buffer.from(sigHex.toLowerCase(), "hex"));
}
