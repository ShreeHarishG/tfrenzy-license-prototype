# Security Model & Limitations — TFrenzy Shield Core (v0.1)

This document describes the cryptographic guarantees, trust boundaries, and known limitations of **TFrenzy Shield Core** (`v0.1.0`).

---

## 1. Threat Model & Trust Boundary

TFrenzy Shield Core is a **practical licensing enforcement layer**, not unbreakable DRM.

- **Trusted**: The license issuer environment holding the Ed25519 private signing key (`private.pem`).
- **Untrusted**: Any customer host running the distributed Node.js application, including the filesystem, system clock, environment variables, and license file (`license.json`).

### Guarantees Provided

1. **Authenticity & Integrity (Ed25519)**: Without the private key, an attacker cannot forge a valid license or alter any field (customer, expiration, machine binding, or enabled features) without failing signature verification.
2. **No Pre-Verification Parsing**: `verifyLicenseJson()` decodes `payloadBytes` from base64url and verifies the Ed25519 signature over those **exact raw bytes** before calling `JSON.parse()` on the payload or trusting any payload fields.
3. **No Shared Secrets in Client**: The client SDK uses asymmetric verification (`public.pem` only). Recovering the public key from the distributed app does **not** allow signing new licenses.
4. **Explicit Schema Versioning**: Unknown `schemaVersion` values are rejected with `UNSUPPORTED_SCHEMA_VERSION` rather than silently accepted.
5. **Key Hygiene**: The CLI never prints private key material during key generation or license creation, and refuses `keys export-private` unless `--confirm-export` is explicitly passed.

---

## 2. Device / Installation Identity Strategy & Limitations

For this POC, `src/device/device-identity.ts` generates a random UUID-backed installation ID (`inst_<uuid>`) and stores it in a per-application local data directory (`LOCALAPPDATA` on Windows, `~/Library/Application Support` on macOS, `XDG_DATA_HOME` / `~/.local/share` on Linux).

### Why This Approach Was Chosen

- Cross-platform without native addons or OS-specific WMI/IOKit dependencies.
- Privacy-preserving: collects **no** MAC addresses, disk serial numbers, CPU IDs, hostnames, or user PII.

### Limitations of Soft Installation IDs

- **Cloneable**: Copying the `installation-id` file (along with `license.json`) to another machine allows the license to validate on the second machine.
- **Resettable**: Deleting the `installation-id` file causes the app to generate a new ID, breaking existing bindings until re-issued.
- **Not a Hardware Root of Trust**: It does not use TPM, Secure Enclave, or hardware dongles.

---

## 3. Known Limitations of Local Node.js Licensing

1. **Code Modification / Binary Patching**: Because Node.js runs on a customer-controlled machine, a determined attacker can edit JavaScript files, attach a debugger, or mock `ShieldClient.verifyLicense()` to return `{ valid: true }`. Code obfuscation or bundling increases effort slightly but is **never** a cryptographic boundary.
2. **System Clock Manipulation**: Offline expiration checks compare `expiresAt` against `new Date()`. An offline user who sets their OS clock backward can extend an expired license.
3. **No Revocation**: Without an online check or signed revocation list, an already-issued valid license cannot be revoked before its `expiresAt` date.
4. **`maximumActivations` Advisory Only in v0.1**: The `maximumActivations` field is carried in the signed payload and validated by schema, but enforcing a fleet-wide activation count requires a central activation service (explicitly out of scope for v0.1).
5. **Single Public Key**: v0.1 verifies against one configured Ed25519 public key without `keyId`-indexed key rotation.

---

## 4. Reporting & Production Hardening Recommendations

Before using this foundation in production:

1. Store issuer private keys in a KMS, HSM, or isolated signing service—never on developer laptops or CI artifacts distributed externally.
2. Add `keyId` metadata to the license envelope so `ShieldClient` can support graceful key rotation.
3. Implement short-lived online activation leases (e.g., 7–30 day refreshable tokens) when network access is periodically available.
4. Pair local license checks with server-side entitlement checks for any cloud APIs, model weights, or hosted services.

