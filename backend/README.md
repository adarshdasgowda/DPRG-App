# DPRG backend (Firebase)

Security rules and Cloud Functions for the DPRG gauge system.

## What is here

| File | Purpose |
| --- | --- |
| `firestore.rules` | Who can read serials, gauges, claims, audit log. All writes go through functions. |
| `database.rules.json` | Live readings at `live/{serial}`: only that gauge writes, only its owner, viewers and the manufacturer read. |
| `functions/src/customer.ts` | `checkSerial`, `startClaim`, `renameDevice`, `shareDevice`, `unshareDevice` |
| `functions/src/device.ts` | `deviceAuth`: gauge sign-in with HMAC, completes a pending claim |
| `functions/src/admin.ts` | Manufacturer: `adminAddSerials`, `adminSetSerialStatus`, `adminTransfer`, `adminReset`, `adminListUsers`, `adminDisableUser` |
| `scripts/set-superadmin.cjs` | Gives your own account the manufacturer role |
| `scripts/add-serials.cjs` | Whitelists serials and prints their secrets (until the manufacturer app exists) |
| `test/emulator-flow.mjs` | 37-check end-to-end test on the local emulators |

## How a gauge signs in

1. The gauge sends `POST /deviceAuth` with JSON `{ serial, ts, sig, provisioned, fw }`.
   - `ts`: current Unix time in seconds (from NTP). Must be within 5 minutes and newer than the last sign-in.
   - `sig`: hex `HMAC-SHA256(secret, "<serial>:<ts>")`, where `secret` is the 32-byte key flashed into the gauge.
   - `provisioned`: `true` on the first sign-in after Bluetooth Wi-Fi setup. Only then can a pending claim complete.
2. It gets back `{ token, owned }`. `token` is a Firebase custom token; the gauge exchanges it at
   `https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=<WEB_API_KEY>`
   for an ID token (valid 1 hour) and refresh token.
3. It writes readings with `PUT <databaseURL>/live/<serial>.json?auth=<idToken>`:
   `{ "p": <mbar>, "raw": <adc>, "rssi": <dBm>, "fw": "<version>", "ts": {".sv": "timestamp"} }`

Test vector for the firmware: secret `00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff`,
serial `DPRG-0001`, ts `1765700000` → sig `5a5020725f25f9726b523c592e4c23ddd43c7bfeba0f7d75827a84552ed08a44`.

## Run the tests locally

Needs Node 22, Java 21+ and the Firebase CLI (`npm i -g firebase-tools`).

```
cd backend/functions && npm install && npm test   # unit tests
cd .. && npm run test:emulator                     # full flow on emulators
```

## Deploy to your Firebase project (one time)

1. In the [Firebase console](https://console.firebase.google.com), create a project and switch it to the **Blaze** plan
   (needed for Cloud Functions).
2. Enable **Authentication → Email/Password**, create a **Firestore** database and a **Realtime Database**
   (region: closest to your customers; the functions use `asia-south1`, change `REGION` in `functions/src/common.ts` if needed).
3. In Google Cloud console → IAM, give the **default compute service account** the role
   **Service Account Token Creator** (lets `deviceAuth` create gauge sign-in tokens).
4. On your computer:
   ```
   npm i -g firebase-tools
   firebase login
   cd backend
   cp .firebaserc.example .firebaserc     # then put your project id in it
   cd functions && npm install && cd ..
   firebase deploy --only firestore,database,functions
   ```
5. Register your own account in the app (or Firebase console → Authentication → Add user), then make it the manufacturer:
   download a service account key (Project settings → Service accounts → Generate new private key),
   save it as `backend/service-account.json` (git-ignored), and run
   ```
   GOOGLE_APPLICATION_CREDENTIALS=service-account.json node scripts/set-superadmin.cjs you@example.com
   ```
6. Whitelist your first gauges:
   ```
   GOOGLE_APPLICATION_CREDENTIALS=service-account.json node scripts/add-serials.cjs DPRG-0001 DPRG-0002
   ```
   Keep the printed secrets private; each one is flashed into its gauge.
