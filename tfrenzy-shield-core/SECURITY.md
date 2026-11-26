# Security Model & Limitations — `@tfrenzy/shield-core` (v0.2)

## Guarantees

1. **Zero Private-Key Exposure:** `@tfrenzy/shield-core` contains only public-key verification logic (`node:crypto` Ed25519). Key generation and signing live exclusively in `issuer-cli/`.
2. **RFC 8785 (JCS) Deterministic Verification:** Payloads are canonicalized via RFC 8785 (`canonicalize` in Node.js, `rfc8785` in Python) and verified against the detached Ed25519 signature **before** trusting `expiresAt`, `productId`, `installationId`, or `features`.
3. **Key Rotation & Revocation (`keyId`):** Verifiers look up `payload.keyId` in a trusted public keyring and reject missing, unknown, or revoked `keyId` entries.
4. **Monotonic Clock-Rollback Guard:** Persists `lastSeenAt` in `clock-state.json` and rejects backward clock skew (`CLOCK_ROLLBACK_DETECTED`) or corrupted state files (`CLOCK_STATE_INVALID`).

## Known Limitations (Offline v0.2)

- **Local Clock State Can Be Deleted:** On unlocked customer machines, a user with write access to the app-data directory can delete `clock-state.json` to reset `lastSeenAt`.
- **Installation-Bound, Not Hardware-Bound:** `installationId` is a software installation UUID stored on disk, not a TPM/hardware-locked identifier.
- **Local Runtime Patching:** Customers with full control of the host can debug or modify local JS/Python source files.
- **Offline Revocation Delay:** Revoking a `keyId` requires distributing an updated `keyring.json` to clients (online revocation/lease checks are planned for Phase 3).
