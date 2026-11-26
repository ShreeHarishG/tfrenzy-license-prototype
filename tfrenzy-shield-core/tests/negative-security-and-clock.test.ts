import { generateKeyPairSync, sign } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import canonicalize from "canonicalize";
import { afterEach, describe, expect, it } from "vitest";
import {
  ShieldClient,
  verifyLicenseFile,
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

describe("Negative Security Cases & Clock-Rollback Detection", () => {
  const tempDirs: string[] = [];
  const keys = makeKeyPair();
  const keyring = { "key-v2": keys.publicKey };
  const baseNow = new Date("2026-11-26T12:00:00.000Z");

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  function validLicenseObj() {
    return signPayload(
      {
        schemaVersion: "2.0",
        keyId: "key-v2",
        productId: "tfrenzy-demo-app",
        installationId: "inst_abc_001",
        issuedAt: "2026-11-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        features: ["core", "analytics"],
      },
      keys.privateKey,
    );
  }

  it("rejects modified payload fields (altered expiresAt or features)", async () => {
    const lic = validLicenseObj();
    lic.payload.expiresAt = "2099-01-01T00:00:00.000Z";
    lic.payload.features = ["core", "analytics", "ai-export"];

    const res = await verifyLicenseJson(JSON.stringify(lic), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("INVALID_SIGNATURE");
  });

  it("rejects modified or corrupted signature", async () => {
    const lic = validLicenseObj();
    const first = lic.signature[0] === "A" ? "B" : "A";
    lic.signature = `${first}${lic.signature.slice(1)}`;

    const res = await verifyLicenseJson(JSON.stringify(lic), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("INVALID_SIGNATURE");

    const badB64 = { ...validLicenseObj(), signature: "not-valid!!" };
    const badB64Res = await verifyLicenseJson(JSON.stringify(badB64), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(badB64Res.valid).toBe(false);
    expect(badB64Res.code).toBe("INVALID_SIGNATURE");
  });

  it("rejects expired expiresAt timestamp", async () => {
    const res = await verifyLicenseJson(JSON.stringify(validLicenseObj()), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: new Date("2027-01-01T00:00:00.000Z"),
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("LICENSE_EXPIRED");
  });

  it("rejects mismatched productId", async () => {
    const res = await verifyLicenseJson(JSON.stringify(validLicenseObj()), {
      keyring,
      expectedProductId: "tfrenzy-other-product",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("PRODUCT_MISMATCH");
  });

  it("rejects mismatched installationId", async () => {
    const res = await verifyLicenseJson(JSON.stringify(validLicenseObj()), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_different_pc",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("INSTALLATION_MISMATCH");
  });

  it("rejects missing/unlicensed feature check", async () => {
    const res = await verifyLicenseJson(JSON.stringify(validLicenseObj()), {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      requiredFeatures: ["core", "ai-export"],
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(res.valid).toBe(false);
    expect(res.code).toBe("FEATURE_NOT_ENABLED");
  });

  it("rejects malformed or missing license.json", async () => {
    const malformed = await verifyLicenseJson("{not-json", {
      keyring,
      expectedProductId: "tfrenzy-demo-app",
      expectedInstallationId: "inst_abc_001",
      enforceClockRollback: false,
      now: baseNow,
    });
    expect(malformed.valid).toBe(false);
    expect(malformed.code).toBe("MALFORMED_LICENSE_ENVELOPE");

    const missing = await verifyLicenseFile(
      path.join(os.tmpdir(), "non-existent-shield-license-v2.json"),
      {
        keyring,
        expectedProductId: "tfrenzy-demo-app",
        expectedInstallationId: "inst_abc_001",
        enforceClockRollback: false,
        now: baseNow,
      },
    );
    expect(missing.valid).toBe(false);
    expect(missing.code).toBe("LICENSE_FILE_NOT_FOUND");
  });

  it("detects and rejects clock-rollback condition and corrupted clock-state", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-clock-"));
    tempDirs.push(dir);
    const licenseJson = JSON.stringify(validLicenseObj());
    let currentTime = new Date("2026-12-10T12:00:00.000Z");

    const client = new ShieldClient({
      productId: "tfrenzy-demo-app",
      keyring,
      licenseJson,
      installationId: "inst_abc_001",
      installationDataDir: dir,
      clockRollbackToleranceMs: 5_000,
      now: () => currentTime,
    });

    // First verification advances lastSeenAt to 2026-12-10T12:00:00Z
    const first = await client.verifyLicense();
    expect(first.valid).toBe(true);

    // User rolls system clock backward by 5 days to bypass upcoming expiration
    currentTime = new Date("2026-12-05T12:00:00.000Z");
    const rolledBack = await client.verifyLicense();
    expect(rolledBack.valid).toBe(false);
    expect(rolledBack.code).toBe("CLOCK_ROLLBACK_DETECTED");

    // Moving clock forward again recovers cleanly
    currentTime = new Date("2026-12-11T00:00:00.000Z");
    const recovered = await client.verifyLicense();
    expect(recovered.valid).toBe(true);

    // Corrupted clock-state.json fails safely
    await writeFile(path.join(dir, "clock-state.json"), "{corrupted", "utf8");
    const corrupted = await client.verifyLicense();
    expect(corrupted.valid).toBe(false);
    expect(corrupted.code).toBe("CLOCK_STATE_INVALID");
  });
});
