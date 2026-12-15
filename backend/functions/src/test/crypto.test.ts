import { test } from "node:test";
import assert from "node:assert/strict";
import { deviceSignature, signatureMatches, newDeviceSecret } from "../crypto";

// Known-answer vector; the firmware's HMAC must produce the same hex.
const SECRET = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

test("signature is deterministic and verifiable", () => {
  const sig = deviceSignature(SECRET, "DPRG-0001", 1765700000);
  assert.equal(sig.length, 64);
  assert.ok(signatureMatches(SECRET, "DPRG-0001", 1765700000, sig));
  assert.ok(signatureMatches(SECRET, "DPRG-0001", 1765700000, sig.toUpperCase()));
});

test("signature fails for other serial, time or garbage", () => {
  const sig = deviceSignature(SECRET, "DPRG-0001", 1765700000);
  assert.ok(!signatureMatches(SECRET, "DPRG-0002", 1765700000, sig));
  assert.ok(!signatureMatches(SECRET, "DPRG-0001", 1765700001, sig));
  assert.ok(!signatureMatches(SECRET, "DPRG-0001", 1765700000, "zz"));
});

test("new secrets are 64 hex chars and unique", () => {
  const a = newDeviceSecret(), b = newDeviceSecret();
  assert.match(a, /^[0-9a-f]{64}$/);
  assert.notEqual(a, b);
});

test("print vector for firmware test", () => {
  console.log("VECTOR", deviceSignature(SECRET, "DPRG-0001", 1765700000));
});
