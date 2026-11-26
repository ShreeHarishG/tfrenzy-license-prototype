import { describe, expect, it } from "vitest";
import {
  generateEd25519KeyPair,
  generateSignedLicense,
  verifyLicenseJson,
} from "../src/index.js";

describe("License Expiration & Timestamp Validation", () => {
  const keys = generateEd25519KeyPair();

  const { envelope } = generateSignedLicense(
    {
      productId: "tfrenzy-demo-app",
      customerId: "cust_time",
      issuedAt: "2026-06-01T00:00:00.000Z",
      expiresAt: "2026-07-01T00:00:00.000Z",
      machineId: "inst_time_001",
      enabledFeatures: ["core"],
    },
    keys.privateKeyPem,
  );
  const licenseJson = JSON.stringify(envelope);

  it("accepts a license within its validity window", () => {
    const res = verifyLicenseJson(licenseJson, {
      publicKeyPem: keys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_time_001",
      now: new Date("2026-06-15T12:00:00.000Z"),
    });

    expect(res.valid).toBe(true);
    expect(res.code).toBe("VALID");
  });

  it("4. rejects an expired license (including exact boundary)", () => {
    const atBoundary = verifyLicenseJson(licenseJson, {
      publicKeyPem: keys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_time_001",
      now: new Date("2026-07-01T00:00:00.000Z"),
    });
    expect(atBoundary.valid).toBe(false);
    expect(atBoundary.code).toBe("LICENSE_EXPIRED");

    const afterExpiry = verifyLicenseJson(licenseJson, {
      publicKeyPem: keys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_time_001",
      now: new Date("2026-08-01T00:00:00.000Z"),
    });
    expect(afterExpiry.valid).toBe(false);
    expect(afterExpiry.code).toBe("LICENSE_EXPIRED");
  });

  it("rejects a license issued significantly in the future", () => {
    const tooEarly = verifyLicenseJson(licenseJson, {
      publicKeyPem: keys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_time_001",
      now: new Date("2026-05-01T00:00:00.000Z"),
      clockSkewMs: 60_000,
    });

    expect(tooEarly.valid).toBe(false);
    expect(tooEarly.code).toBe("LICENSE_NOT_YET_VALID");
  });
});

