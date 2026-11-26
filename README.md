# TFrenzy Software Licensing SDK — v0.2 (Hardened Cross-Language Offline SDK)

TFrenzy Shield **v0.2** is a hardened, offline software licensing system built with **Ed25519** signatures and **RFC 8785 JSON Canonicalization Scheme (JCS)** for **Node.js** and **Python**.

- **v0.2 Scope:** RFC 8785 JCS canonicalization, `keyId` key-rotation & revocation support, local monotonic clock-rollback detection, clean separation between Issuer CLI and Client SDK (`@tfrenzy/shield-core`), a separate `protected-demo-app`, and a compatible Python verifier (`tfrenzy_shield`).
- **Out of Scope (Phase 3):** Cloud activation server, online seat enforcement, and remote telemetry.

---

## 1. Repository Layout

```text
tfrenzy-license-prototype/
├── tfrenzy-shield-core/      # @tfrenzy/shield-core — Client Verifier SDK ONLY (zero private-key code)
│   ├── src/
│   │   ├── crypto/           # canonicalize.ts (RFC 8785 JCS) & verification.ts (Ed25519 + keyring lookup)
│   │   ├── device/           # device-identity.ts (local installationId persistence)
│   │   ├── state/            # clock-state.ts (monotonic clock-rollback guard)
│   │   ├── license/          # license-schema.ts (v2.0 Zod), license-validator.ts, license-errors.ts
│   │   ├── sdk/              # shield-client.ts (ShieldClient API)
│   │   └── index.ts
│   └── tests/                # Vitest positive & negative security test suite (14 tests)
│
├── issuer-cli/               # @tfrenzy/shield-issuer — Vendor-only CLI (private-key ops only)
│   ├── src/
│   │   ├── key-generation.ts # Ed25519 key pair generation + keyring.json management
│   │   ├── signing.ts        # RFC 8785 JCS + Ed25519 detached signing
│   │   ├── license-issuer.ts # Standardized v2.0 license.json builder
│   │   └── cli.ts            # CLI commands: keys generate, keys revoke, license issue, license inspect
│   └── tests/
│
├── protected-demo-app/       # Separate Node.js app outside SDK importing "@tfrenzy/shield-core"
│   ├── src/index.ts          # Gates startup & feature execution
│   └── tests/
│
├── tfrenzy_shield/           # Thin Python verifier package (cryptography + rfc8785)
│   ├── verifier.py           # Keyring lookup, JCS verify, schema, clock-rollback, bindings, features
│   ├── device.py             # Compatible installationId storage
│   ├── clock_state.py        # Compatible clock-state.json monotonic guard
│   ├── cli.py                # `python -m tfrenzy_shield verify ...`
│   ├── requirements.txt      # cryptography>=41.0.0, rfc8785>=0.1.4
│   └── tests/test_cross_language.py  # Node.js Issuer CLI -> Python verifier tests
│
└── README.md
```

---

## 2. Standardized `license.json` Schema (`v2.0`)

```json
{
  "payload": {
    "schemaVersion": "2.0",
    "keyId": "tfrenzy-2026-11",
    "productId": "tfrenzy-demo-app",
    "installationId": "inst_4f1d2e3c-8a9b-4c12-9abc-1234567890ab",
    "issuedAt": "2026-11-26T14:45:00.000Z",
    "expiresAt": "2027-02-24T14:45:00.000Z",
    "features": ["analytics", "core"]
  },
  "signature": "<base64url Ed25519 signature over RFC 8785 JCS UTF-8 bytes of payload>"
}
```

Trusted `keyring.json` distributed with client apps (public keys only):

```json
{
  "keys": {
    "tfrenzy-2026-11": {
      "publicKey": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
      "status": "active"
    }
  }
}
```

---

## 3A. Vendor Desktop Application (No-Code GUI for Issuing & Access Control)

For non-technical / day-to-day vendor operations (generating keys, pasting a client's Installation ID, selecting allowed features, downloading `license.json` & `keyring.json`, or revoking/reactivating keys):

**Option 1 — Double-click on Windows:**
Double-click `Launch-Vendor-App.cmd` in the repository root.

**Option 2 — From PowerShell:**

```powershell
npm --prefix issuer-cli install
npm --prefix issuer-cli run build
npm --prefix issuer-cli run ui
```

This opens **TFrenzy Vendor Studio** in its own standalone desktop window (`http://127.0.0.1:4180`). Private keys stay strictly inside `issuer-cli/vendor-data/keys/` and are never exposed to clients.

---

## 3B. Setup & Build All Packages From Scratch

Run these commands from the repository root (`tfrenzy-license-prototype/`). Every block below is single-line and works directly in **Windows PowerShell**, **CMD**, and **Bash**:

```powershell
npm --prefix tfrenzy-shield-core install
npm --prefix tfrenzy-shield-core run build
npm --prefix issuer-cli install
npm --prefix issuer-cli run build
npm --prefix protected-demo-app install
npm --prefix protected-demo-app run build
python -m pip install -r tfrenzy_shield/requirements.txt
```

---

## 4. End-to-End Walkthrough (Copy-Paste Runnable in PowerShell)

Run all steps from the repository root (`tfrenzy-license-prototype/`):

### Step 1: Generate a Key Pair (`keyId: tfrenzy-2026-11`)

```powershell
node issuer-cli/dist/src/cli.js keys generate --key-id tfrenzy-2026-11 --out-dir ./demo-artifacts/keys --force
```

This creates:
- `./demo-artifacts/keys/tfrenzy-2026-11.private.pem` *(keep secret on vendor side)*
- `./demo-artifacts/keys/tfrenzy-2026-11.public.pem`
- `./demo-artifacts/keys/keyring.json` *(safe to ship to clients)*

### Step 2: Generate & Read the Client Installation ID

```powershell
node protected-demo-app/dist/src/index.js --show-id --data-dir ./demo-artifacts/client-data
$INST_ID = (Get-Content ./demo-artifacts/client-data/installation-id -Raw).Trim()
```

*(If using Bash/macOS/Linux instead of PowerShell, replace the second line with `INST_ID=$(tr -d '\r\n' < ./demo-artifacts/client-data/installation-id)`.)*

### Step 3: Issue a Signed `license.json`

```powershell
node issuer-cli/dist/src/cli.js license issue --private-key ./demo-artifacts/keys/tfrenzy-2026-11.private.pem --key-id tfrenzy-2026-11 --product tfrenzy-demo-app --installation $INST_ID --days 90 --features core,analytics --out ./demo-artifacts/license.json
```

### Step 4A: Run the Separate Node.js Demo App (Valid & Blocked Features)

Allowed feature (`analytics`, exits `0`):

```powershell
node protected-demo-app/dist/src/index.js --keyring ./demo-artifacts/keys/keyring.json --license ./demo-artifacts/license.json --data-dir ./demo-artifacts/client-data --feature analytics
```

Unlicensed feature (`ai-export`, exits `2` with `FEATURE_NOT_ENABLED`):

```powershell
node protected-demo-app/dist/src/index.js --keyring ./demo-artifacts/keys/keyring.json --license ./demo-artifacts/license.json --data-dir ./demo-artifacts/client-data --feature ai-export
```

### Step 4B: Verify the Exact Same `license.json` with Python (`tfrenzy_shield`)

```powershell
python -m tfrenzy_shield verify --license ./demo-artifacts/license.json --keyring ./demo-artifacts/keys/keyring.json --product tfrenzy-demo-app --data-dir ./demo-artifacts/client-data --features core,analytics
```

### Step 5: Test Key Rotation / Revocation

Revoke `tfrenzy-2026-11` in `keyring.json`:

```powershell
node issuer-cli/dist/src/cli.js keys revoke --key-id tfrenzy-2026-11 --keyring ./demo-artifacts/keys/keyring.json
```

Re-run either verifier (both now reject with `REVOKED_KEY_ID`, exit `1`):

```powershell
node protected-demo-app/dist/src/index.js --keyring ./demo-artifacts/keys/keyring.json --license ./demo-artifacts/license.json --data-dir ./demo-artifacts/client-data
python -m tfrenzy_shield verify --license ./demo-artifacts/license.json --keyring ./demo-artifacts/keys/keyring.json --product tfrenzy-demo-app --data-dir ./demo-artifacts/client-data
```

---

## 5. Running All Automated Tests

Run from the repository root (`tfrenzy-license-prototype/`):

```powershell
npm --prefix tfrenzy-shield-core test
npm --prefix issuer-cli test
npm --prefix protected-demo-app test
python -m unittest discover -s tfrenzy_shield/tests -p "test_*.py" -v
```

---

## 6. Security Model & Known Offline Limitations

1. **Clock-Rollback Detection Limits:** Both `@tfrenzy/shield-core` and `tfrenzy_shield` persist a monotonic `clock-state.json` file (`lastSeenAt`) and reject verification if the system clock moves backward past the tolerance window (`CLOCK_ROLLBACK_DETECTED`), or if `clock-state.json` is corrupted (`CLOCK_STATE_INVALID`). However, **on an unlocked machine where the user has local filesystem write access, local timestamp files can still be deleted or reset** to clear `lastSeenAt`.
2. **Installation-Bound vs. Hardware-Bound Identity:** `installationId` (`inst_<uuid>`) is a locally generated software installation identifier stored in the application data directory—**it is installation-bound, not hardware-bound**. It avoids collecting sensitive hardware serials or PII, which means copying both `installation-id` and `license.json` to another host will validate on that host.
3. **Client-Side Code Integrity:** On an untrusted host, an attacker who can modify or debug local Node.js/Python code can patch out verification calls. Offline licensing raises the cost of casual copying and tampering; high-value enforcement requires Phase 3 online activation/leases and server-side execution for sensitive logic.
4. **Offline Revocation:** Revoking a `keyId` inside `keyring.json` takes effect only when the client receives an updated `keyring.json` (e.g., via app update); offline clients without updated keyrings cannot learn about newly revoked keys.
