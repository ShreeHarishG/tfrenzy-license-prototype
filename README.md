# TFrenzy Software Licensing Prototype

Minimal **proof of concept**, not production DRM. It demonstrates signed licenses for client-installed Node.js and Python applications.

## What it demonstrates

- License payload includes product, customer, machine ID, expiry and feature entitlements.
- Ed25519 private signing key stays in the issuer folder, never in client code.
- Client contains only the public verification key.
- Both Node.js and Python validate the same license format.
- Tampering, wrong product/machine, expiry and missing feature are rejected.
- Python and Node tests run locally.

## Security boundary (read this)

If the customer controls the host and can debug/patch the process, they may bypass a local check or extract data after decryption. This prototype raises the cost of unauthorized copying; it does not make software unbreakable.

For production:
1. Keep signing private key in a protected licensing service or HSM, not a customer deliverable.
2. Avoid using a raw machine identifier as a secret. This demo accepts a caller-supplied machine ID to keep hardware fingerprinting platform-independent.
3. Use a stable, privacy-reviewed device identity strategy and a signed activation/lease.
4. Add server-side revocation/renewal, rate limits, audit logs, secure key rotation, and recovery procedures.
5. Do not put decryption keys permanently in the client. For AI models, encryption at rest helps, but inference generally exposes weights/data in memory.
6. Treat obfuscation, bundling, PyInstaller, Nuitka, or native compilation as friction, not a cryptographic boundary.

## Requirements

- Node.js 18+ (built-in `node:crypto`, no npm packages)
- Python 3.9+
- Python package `cryptography`

Install Python dependency:
```bash
python -m pip install cryptography
```

## Quick start

From project root:

### 1. Generate issuer keys (run once, on your trusted issuer machine)
```bash
python python/issuer.py keygen --out issuer-keys
```
Keep `issuer-keys/private.pem` secret and out of client packages/repos. Distribute only `issuer-keys/public.pem` to clients.

### 2. Issue a demo license
```bash
python python/issuer.py issue \
  --private-key issuer-keys/private.pem \
  --out license.json \
  --product TFrenzy-AI \
  --customer Customer-001 \
  --machine machine-demo-001 \
  --expires 2027-12-31T23:59:59Z \
  --features inference analytics
```

### 3. Verify with Python
```bash
python python/client.py verify \
  --license license.json \
  --public-key issuer-keys/public.pem \
  --product TFrenzy-AI \
  --machine machine-demo-001 \
  --feature inference
```

### 4. Verify with Node.js
```bash
node node/client.js verify \
  --license license.json \
  --public-key issuer-keys/public.pem \
  --product TFrenzy-AI \
  --machine machine-demo-001 \
  --feature inference
```

Expected: `LICENSE_VALID` and a JSON result.

## Tests

```bash
python -m unittest discover -s python -p "test_*.py"
node node/test.js
```

Tests include valid license, modified payload/signature, wrong machine, wrong product, expired license and missing feature.

## License format

Envelope:
```json
{
  "payload": "<base64url of exact UTF-8 JSON bytes>",
  "signature": "<base64url Ed25519 signature over those exact bytes>"
}
```

Payload:
```json
{
  "schema": 1,
  "product": "TFrenzy-AI",
  "customer": "Customer-001",
  "machine_id": "machine-demo-001",
  "issued_at": "2026-11-26T00:00:00Z",
  "expires_at": "2027-12-31T23:59:59Z",
  "features": ["inference", "analytics"]
}
```

The verifier authenticates the exact encoded payload bytes before parsing them. Changing any field invalidates the signature.
