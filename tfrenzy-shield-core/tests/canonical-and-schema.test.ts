import { generateKeyPairSync, sign } from "node:crypto";
import canonicalize from "canonicalize";
import { describe, expect, it } from "vitest";
import {
  canonicalizeJcsBytes,
  SUPPORTED_SCHEMA_VERSION,
  verifyLicenseJson,
} from "../src/index.js";

function makeKeyPair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function signPayload(payload: Record<string, unknown>, privateKeyPem: string) {
  const jcs = canonicalize(payload)!;
  const sig = sign(null, Buffer.from(jcs, "utf8"), privateKeyPem);
  return { payload, signature: sig.toString("base64url") };
}

describe("RFC 8785 Canonicalization & v2.0 Schema", () => {
  const keys = makeKeyPair();
  const now = new Date("2026-11-26T12:00:00.000Z");

  it("produces deterministic RFC 8785 JCS bytes regardless of property insertion order", () => {
    const a = {
      features: ["analytics", "core"],
      expiresAt: "2027-01-01T00:00:00.000Z",
      productId: "tfrenzy-cv",
      schemaVersion: "2.0",
    };
    const b = {
      schemaVersion: "2.0",
      productId: "tfrenzy-cv",
      expiresAt: "2027-01-01T00:00:00.000Z",
      features: ["analytics", "core"],
    };

    expect(canonicalizeJcsBytes(a).equals(canonicalizeJcsBytes(b))).toBe(true);
  });

  it("verifies a valid license even when JSON keys in payload are reordered or pretty-printed", async () => {
    const original = signPayload(
      {
        schemaVersion: SUPPORTED_SCHEMA_VERSION,
        keyId: "tfrenzy-2026-11",
        productId: "tfrenzy-demo-app",
        installationId: "inst_1234",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core", "analytics"],
      },
      keys.privateKey,
    );

    const reorderedJson = JSON.stringify(
      {
        signature: original.signature,
        payload: {
          features: ["core", "analytics"],
          expiresAt: "2027-11-01T00:00:00.000Z",
          issuedAt: "2026-11-01T00:00:00.000Z",
          installationId: "inst_1234",
          productId: "tfrenzy-demo-app",
          keyId: "tfrenzy-2026-11",
          schemaVersion: SUPPORTED_SCHEMA_VERSION,
        },
      },
      null,
      4,
    );

    const res = await verifyLicenseJson(reorderedJson, {
      keyring: { "tfrenzy-2026-11": keys.publicKey },
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_1234",
      requiredFeatures: ["analytics"],
      enforceClockRollback: false,
      now,
    });

    expect(res.valid).toBe(true);
    expect(res.code).toBe("VALID");
  });

  it("rejects unsupported schemaVersion after verifying signature", async () => {
    const signedOld = signPayload(
      {
        schemaVersion: "1.0",
        keyId: "tfrenzy-2026-11",
        productId: "tfrenzy-demo-app",
        installationId: "inst_1234",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core"],
      },
      keys.privateKey,
    );

    const res = await verifyLicenseJson(JSON.stringify(signedOld), {
      keyring: { "tfrenzy-2026-11": keys.publicKey },
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_1234",
      enforceClockRollback: false,
      now,
    });

    expect(res.valid).toBe(false);
    expect(res.code).toBe("UNSUPPORTED_SCHEMA_VERSION");
  });
});
