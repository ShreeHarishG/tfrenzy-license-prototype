# `@tfrenzy/shield-core` (v0.2.0)

Client-side software license verification SDK for Node.js using **Ed25519** detached signatures, **RFC 8785 (JCS)** deterministic JSON canonicalization, `keyId` keyring lookup/revocation, installation ID binding, and monotonic clock-rollback detection.

This package contains **zero private-key or signing code** (`issuer-cli` lives in a separate package).

See the repository root [README.md](../README.md) for the full cross-language walkthrough (Issuer CLI, Protected Demo App, and Python Verifier `tfrenzy_shield`).

## Quick SDK Usage

`keyring.json` is bundled inside `tfrenzy-shield-core/` (auto-synced from Vendor Studio) and automatically seeded into a writable per-installation directory, so you don't need to pass `keyringPath` or `licensePath`:

```ts
import { ShieldClient } from "@tfrenzy/shield-core";

const shield = new ShieldClient({
  productId: "tfrenzy-demo-app",
});

const result = await shield.verifyLicense();
if (!result.valid) {
  console.error(`Rejected (${result.code}): ${result.message}`);
  process.exit(1);
}
```

## Security Notes

- **Clock-rollback detection:** Persists `clock-state.json` in the local Shield data directory and rejects backward clock jumps (`CLOCK_ROLLBACK_DETECTED`). On unlocked machines, local timestamp files can still be deleted or reset by a user with filesystem access.
- **Installation-bound identity:** Uses a locally generated `installation-id` file rather than invasive hardware fingerprinting; copying both `installation-id` and `license.json` to another host is possible unless paired with Phase 3 online activation.

## Commands

```bash
npm install
npm run typecheck
npm run build
npm test
```
