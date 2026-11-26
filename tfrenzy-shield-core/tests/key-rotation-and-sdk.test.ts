import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import canonicalize from "canonicalize";
import { afterEach, describe, expect, it } from "vitest";
import { ShieldClient, verifyLicenseJson } from "../src/index.js";

function makeKeyPair() {
  return generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

function signPayload(payload: Record<string, unknown>, privateKeyPem: string) {
  const jcs = canonicalize(payload)!;
  const sig = sign(null, Buffer.from(jcs, "utf8"), privateKeyPem);
  return JSON.stringify({ payload, signature: sig.toString("base64url") });
}

describe("Key Rotation (keyId) & ShieldClient SDK", () => {
  const tempDirs: string[] = [];
  const keyA = makeKeyPair();
  const keyB = makeKeyPair();
  const now = new Date("2026-11-26T12:00:00.000Z");

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("supports multiple active rotated keys in the keyring", async () => {
    const keyring = {
      "key-2026-01": { publicKey: keyA.publicKey, status: "active" as const },
      "key-2026-11": { publicKey: keyB.publicKey, status: "active" as const },
    };

    const licA = signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-2026-01",
        productId: "tfrenzy-demo-app",
        installationId: "inst_01",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core"],
      },
      keyA.privateKey,
    );
    const licB = signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-2026-11",
        productId: "tfrenzy-demo-app",
        installationId: "inst_01",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core", "analytics"],
      },
      keyB.privateKey,
    );

    const resA = await verifyLicenseJson(licA, {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_01",
      enforceClockRollback: false,
      now,
    });
    const resB = await verifyLicenseJson(licB, {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_01",
      enforceClockRollback: false,
      now,
    });

    expect(resA.valid).toBe(true);
    expect(resB.valid).toBe(true);
  });

  it("rejects unknown, missing, and revoked keyIds", async () => {
    const keyring = {
      "key-active": { publicKey: keyA.publicKey, status: "active" as const },
      "key-revoked": { publicKey: keyB.publicKey, status: "revoked" as const },
    };

    const unknownLic = signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-does-not-exist",
        productId: "tfrenzy-demo-app",
        installationId: "inst_01",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core"],
      },
      keyA.privateKey,
    );

    const unknownRes = await verifyLicenseJson(unknownLic, {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_01",
      enforceClockRollback: false,
      now,
    });
    expect(unknownRes.valid).toBe(false);
    expect(unknownRes.code).toBe("UNKNOWN_KEY_ID");

    const revokedLic = signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-revoked",
        productId: "tfrenzy-demo-app",
        installationId: "inst_01",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core"],
      },
      keyB.privateKey,
    );

    const revokedRes = await verifyLicenseJson(revokedLic, {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_01",
      enforceClockRollback: false,
      now,
    });
    expect(revokedRes.valid).toBe(false);
    expect(revokedRes.code).toBe("REVOKED_KEY_ID");

    const missingKeyIdLic = signPayload(
      {
        schemaVersion: "2.0",
        productId: "tfrenzy-demo-app",
        installationId: "inst_01",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core"],
      },
      keyA.privateKey,
    );
    const missingRes = await verifyLicenseJson(missingKeyIdLic, {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_01",
      enforceClockRollback: false,
      now,
    });
    expect(missingRes.valid).toBe(false);
    expect(missingRes.code).toBe("MISSING_KEY_ID");
  });

  it("loads keyring.json and license.json via ShieldClient and checks features", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-sdk-"));
    tempDirs.push(dir);
    const keyringPath = path.join(dir, "keyring.json");
    const licensePath = path.join(dir, "license.json");
    const dataDir = path.join(dir, "app-data");

    await writeFile(
      keyringPath,
      JSON.stringify({
        keys: {
          "key-2026-11": { publicKey: keyA.publicKey, status: "active" },
        },
      }),
      "utf8",
    );

    const probeClient = new ShieldClient({
      productId: "tfrenzy-demo-app",
      keyringPath,
      installationDataDir: dataDir,
    });
    const instId = await probeClient.getInstallationId();

    const signed = signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-2026-11",
        productId: "tfrenzy-demo-app",
        installationId: instId,
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-11-01T00:00:00.000Z",
        features: ["core", "analytics"],
      },
      keyA.privateKey,
    );
    await writeFile(licensePath, signed, "utf8");

    const client = new ShieldClient({
      productId: "tfrenzy-demo-app",
      keyringPath,
      licensePath,
      installationDataDir: dataDir,
      requiredFeatures: ["core"],
      now: () => now,
    });

    expect((await client.verifyLicense()).valid).toBe(true);
    expect(await client.isFeatureEnabled("analytics")).toBe(true);
    expect(await client.isFeatureEnabled("ai-export")).toBe(false);
  });
});
