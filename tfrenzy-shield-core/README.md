# TFrenzy Shield Core

> **New to the project or presenting to a mentor?** Read [START_HERE.md](./START_HERE.md) first and run `npm run demo:ui` to open the interactive browser GUI at `http://127.0.0.1:4173`.

A standalone, pragmatic Node.js + TypeScript proof of concept (v0.1.0) for offline software license issuance and verification using **Ed25519** digital signatures.

---

## What Shield Core Does

**TFrenzy Shield Core** lets TFrenzy distribute a Node.js application to a customer while verifying—before startup and before running gated features—that the customer holds an authentic, untampered, unexpired license bound to the intended product and installation.

### Problem It Solves

When distributing software to client environments that must start reliably offline (or without a cloud licensing backend in v0.1), the application needs a trustworthy way to enforce licensing terms without shipping shared secrets inside client code.

Shield Core separates **issuance** from **verification**:

- **Issuer side (vendor-only)**: Holds the Ed25519 private signing key (`private.pem`) and signs deterministic canonical JSON license payloads.
- **Client side (distributed app)**: Embeds or loads **only** the Ed25519 public verification key (`public.pem`) and verifies the exact raw payload bytes before parsing or trusting any license field.

---

## Architecture

```mermaid
flowchart LR
  subgraph Issuer["Vendor / Issuer Environment (Trusted)"]
    CLI["Shield CLI / Issuer Script"]
    PrivKey["Ed25519 Private Key (private.pem)"]
    CLI -->|"Signs canonical payload bytes"| PrivKey
  end

  LicFile["Signed License File (license.json)"]
  CLI -->|"Exports envelope"| LicFile

  subgraph Client["Customer Environment (Untrusted Host)"]
    App["Protected Node.js App"]
    SDK["ShieldClient SDK"]
    PubKey["Ed25519 Public Key (public.pem)"]
    Device["Local Installation ID (app-data dir)"]

    App -->|"verifyLicense()"| SDK
    SDK -->|"Verifies raw payloadBytes"| PubKey
    SDK -->|"Reads installation-id"| Device
    LicFile -->|"Loaded at startup"| SDK
  end
```

## Verification Sequence

```mermaid
sequenceDiagram
  autonumber
  participant App as Protected Node.js App
  participant SDK as ShieldClient
  participant Device as DeviceIdentity
  participant Crypto as node:crypto (Ed25519)

  App->>SDK: verifyLicense()
  SDK->>Crypto: Validate publicKey PEM (Ed25519 SPKI)
  SDK->>SDK: Parse outer envelope & decode base64url bytes
  SDK->>Crypto: crypto.verify(null, rawPayloadBytes, publicKey, signature)
  alt Signature invalid or key invalid
    Crypto-->>SDK: false
    SDK-->>App: { valid: false, code: "INVALID_SIGNATURE" }
  else Signature valid
    Crypto-->>SDK: true
    SDK->>SDK: JSON.parse(rawPayloadBytes) & check schemaVersion === "1.0"
    SDK->>SDK: Validate Zod schema & expiration timestamps
    SDK->>Device: getOrCreateInstallationId()
    SDK->>SDK: Check productId, machineId, and requiredFeatures
    SDK-->>App: { valid: true, code: "VALID", license }
  end
```

---

## Project Structure

```text
tfrenzy-shield-core/
├── src/
│   ├── crypto/
│   │   ├── key-generation.ts     # Ed25519 key pair generation & SPKI fingerprints
│   │   ├── signing.ts            # Canonical JSON serialization & Ed25519 signing
│   │   └── verification.ts       # Ed25519 raw-byte signature verification
│   ├── license/
│   │   ├── license-schema.ts     # Zod schemas & strict ISO timestamp validation
│   │   ├── license-generator.ts  # Payload creation & signed envelope generation
│   │   ├── license-validator.ts  # Verification pipeline & license inspection
│   │   └── license-errors.ts     # Typed failure codes & ShieldError
│   ├── device/
│   │   └── device-identity.ts    # Privacy-safe local installation ID management
│   ├── cli/
│   │   └── index.ts              # `shield` CLI tool
│   ├── sdk/
│   │   └── shield-client.ts      # Client-facing ShieldClient SDK
│   └── index.ts                  # Public package exports
├── examples/
│   ├── license-issuer/           # Demo issuer script creating valid & invalid licenses
│   └── protected-node-app/       # Sample Node.js app + automated scenario runner
├── tests/                        # Vitest automated test suite (5 test files, 19 tests)
├── keys/                         # Local dev key directory (gitignored except .gitkeep)
├── package.json
├── tsconfig.json
├── README.md
└── SECURITY.md
```

---

## License Envelope Format

Signed licenses use a base64url-encoded payload envelope so the client verifies the **exact** UTF-8 bytes that were signed, without parsing and re-serializing JSON prior to signature verification:

```json
{
  "format": "tfrenzy-shield-license-v1",
  "payloadEncoding": "base64url",
  "payloadBytes": "<base64url of deterministic canonical UTF-8 JSON>",
  "signatureAlgorithm": "Ed25519",
  "signature": "<base64url 64-byte Ed25519 signature over raw payloadBytes>"
}
```

Decoded payload schema (`schemaVersion: "1.0"`):

```json
{
  "schemaVersion": "1.0",
  "licenseId": "lic_...",
  "productId": "tfrenzy-demo-app",
  "customerId": "cust_acme_corp",
  "licenseType": "enterprise",
  "issuedAt": "2026-11-26T00:00:00.000Z",
  "expiresAt": "2027-02-24T00:00:00.000Z",
  "machineId": "inst_...",
  "enabledFeatures": ["analytics", "core"],
  "maximumActivations": 1
}
```

---

## Getting Started (From Scratch)

### 1. Install Dependencies & Build

```bash
cd tfrenzy-shield-core
npm install
npm run build
```

### 2. Run Automated Tests

```bash
npm test
```

The test suite verifies all 10 required security and functional cases across 5 test files (`tests/*.test.ts`).

---

## CLI Walkthrough

### 1. Generate Development Keys

```bash
node dist/src/cli/index.js keys generate --out-dir ./keys
```

- Creates `./keys/public.pem` and `./keys/private.pem`.
- Private key material is never printed unless you explicitly run `keys export-private --key ./keys/private.pem --confirm-export`.

### 2. Get Target Installation ID

Run on the target installation (or specify `--data-dir` for an isolated test directory):

```bash
node dist/src/cli/index.js device id --product tfrenzy-demo-app --data-dir ./.shield-demo/cli-data
```

Copy the printed `Installation ID` (e.g. `inst_...`).

### 3. Issue a Signed License

```bash
node dist/src/cli/index.js license create \
  --private-key ./keys/private.pem \
  --product tfrenzy-demo-app \
  --customer cust_acme_corp \
  --machine <INSTALLATION_ID> \
  --days 90 \
  --type enterprise \
  --features core,analytics \
  --out ./license.json
```

### 4. Inspect or Verify a License

```bash
node dist/src/cli/index.js license inspect --license ./license.json --public-key ./keys/public.pem

node dist/src/cli/index.js license verify \
  --license ./license.json \
  --public-key ./keys/public.pem \
  --product tfrenzy-demo-app \
  --data-dir ./.shield-demo/cli-data \
  --features core,analytics
```

---

## Integrating the SDK

```ts
import { readFile } from "node:fs/promises";
import { ShieldClient } from "tfrenzy-shield-core";

const publicKey = await readFile("./public.pem", "utf8");

const shield = new ShieldClient({
  productId: "tfrenzy-demo-app",
  publicKey,
  licensePath: "./license.json",
  requiredFeatures: ["core"],
});

const result = await shield.verifyLicense();

if (!result.valid) {
  // Structured failure code (never parse error strings)
  console.error(`License rejected (${result.code}): ${result.message}`);
  process.exit(1);
}

console.log(`Licensed to ${result.license.customerId}`);

if (await shield.isFeatureEnabled("analytics")) {
  // Run gated feature
}
```

---

## Running the Protected App Demo & Invalid License Scenarios

The included example scripts demonstrate the complete lifecycle end to end:

```bash
npm run build
npm run demo:issue
npm run demo:scenarios
```

`npm run demo:issue` generates demo keys in `.shield-demo/issuer-keys/`, copies **only** `public.pem` to `.shield-demo/client-app/`, and creates 6 test licenses (`valid`, `tampered`, `expired`, `wrong-product`, `wrong-machine`, and `basic-features`).

`npm run demo:scenarios` executes `dist/examples/protected-node-app/index.js` against all 6 scenarios and verifies each exit code and rejection reason (`INVALID_SIGNATURE`, `LICENSE_EXPIRED`, `PRODUCT_MISMATCH`, `MACHINE_MISMATCH`, and `FEATURE_NOT_ENABLED`).

You can also invoke the sample app directly for any license file:

```bash
node dist/examples/protected-node-app/index.js \
  --license .shield-demo/licenses/valid-license.json \
  --public-key .shield-demo/client-app/public.pem \
  --data-dir .shield-demo/client-data \
  --feature analytics
```

---

## Security Limitations (Summary)

See [SECURITY.md](./SECURITY.md) for full details:

1. **Client-side enforcement**: A user with full control over the host machine can inspect, debug, or patch local JavaScript/Node.js code to bypass the check.
2. **Soft installation identity**: The locally generated `installation-id` file avoids collecting sensitive hardware identifiers, so it can be copied between machines or reset by deleting the app-data file.
3. **Local clock trust**: Expiration checks rely on the host system clock; an offline user can roll back the system clock.
4. **No online revocation**: Version 0.1 cannot revoke a leaked or refunded license prior to its `expiresAt` timestamp.
5. **No key rotation metadata**: Envelope v1 uses a single configured public key without `keyId`-based multi-key rotation.

---

## Roadmap Beyond v0.1 (Evolution to Production)

1. **v0.2 — Key Rotation & Offline Leases**: Add `keyId` to the license envelope, support multiple active public keys in `ShieldClient`, and store monotonic "last seen timestamp" markers to make trivial clock rollback harder.
2. **v0.3 — Activation & Revocation Server**: Introduce an online activation endpoint that binds `maximumActivations` to server-side records, issues short-lived signed offline leases, and serves signed CRLs/revocation lists.
3. **v0.4 — Packaging & Native Separation**: Pair license verification with server-side entitlement checks for hosted features or compiled native modules for sensitive algorithms where appropriate.
