import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  encodeBase64Url,
  generateEd25519KeyPair,
  generateSignedLicense,
  signRawLicensePayload,
  verifyLicenseJson,
} from "../src/index.js";

const NOW = new Date("2026-06-01T12:00:00.000Z");

describe("Signature Verification & Input Security", () => {
  const issuerKeys = generateEd25519KeyPair();

  function createValidEnvelopeJson() {
    const { envelope } = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_001",
        licenseType: "standard",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        machineId: "inst_machine_001",
        enabledFeatures: ["core", "analytics"],
        maximumActivations: 1,
      },
      issuerKeys.privateKeyPem,
    );
    return JSON.stringify(envelope);
  }

  it("1. verifies a valid signed license", () => {
    const result = verifyLicenseJson(createValidEnvelopeJson(), {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      requiredFeatures: ["core"],
      now: NOW,
    });

    expect(result.valid).toBe(true);
    expect(result.code).toBe("VALID");
    if (result.valid) {
      expect(result.license.customerId).toBe("cust_001");
      expect(result.license.enabledFeatures).toEqual(["analytics", "core"]);
    }
  });

  it("2. rejects an invalid signature or license signed by another key", () => {
    const envelope = JSON.parse(createValidEnvelopeJson()) as {
      payloadBytes: string;
      signature: string;
      format: string;
      payloadEncoding: string;
      signatureAlgorithm: string;
    };

    // Flip first character of base64url signature
    const badChar = envelope.signature[0] === "A" ? "B" : "A";
    const corruptedSignature = JSON.stringify({
      ...envelope,
      signature: `${badChar}${envelope.signature.slice(1)}`,
    });

    const resCorrupted = verifyLicenseJson(corruptedSignature, {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(resCorrupted.valid).toBe(false);
    expect(resCorrupted.code).toBe("INVALID_SIGNATURE");

    // Signed by a different key pair
    const otherKeys = generateEd25519KeyPair();
    const resWrongKey = verifyLicenseJson(createValidEnvelopeJson(), {
      publicKeyPem: otherKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(resWrongKey.valid).toBe(false);
    expect(resWrongKey.code).toBe("INVALID_SIGNATURE");
  });

  it("3. rejects a modified license payload", () => {
    const envelope = JSON.parse(createValidEnvelopeJson()) as {
      payloadBytes: string;
      signature: string;
      format: string;
      payloadEncoding: string;
      signatureAlgorithm: string;
    };

    const payloadObj = JSON.parse(
      Buffer.from(envelope.payloadBytes, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    payloadObj.customerId = "cust_attacker";

    const modifiedJson = JSON.stringify({
      ...envelope,
      payloadBytes: encodeBase64Url(
        Buffer.from(JSON.stringify(payloadObj), "utf8"),
      ),
    });

    const result = verifyLicenseJson(modifiedJson, {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });

    expect(result.valid).toBe(false);
    expect(result.code).toBe("INVALID_SIGNATURE");
  });

  it("8. rejects malformed license files", () => {
    const notJson = verifyLicenseJson("{not-json", {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(notJson.valid).toBe(false);
    expect(notJson.code).toBe("MALFORMED_LICENSE_ENVELOPE");

    const missingFields = verifyLicenseJson(JSON.stringify({ hello: "world" }), {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(missingFields.valid).toBe(false);
    expect(missingFields.code).toBe("MALFORMED_LICENSE_ENVELOPE");

    const badBase64 = JSON.parse(createValidEnvelopeJson()) as Record<
      string,
      string
    >;
    badBase64.payloadBytes = "not valid base64url!!";
    const badEncodingRes = verifyLicenseJson(JSON.stringify(badBase64), {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(badEncodingRes.valid).toBe(false);
    expect(badEncodingRes.code).toBe("MALFORMED_LICENSE_ENVELOPE");
  });

  it("9. rejects unsupported schema versions after verifying signature", () => {
    // Sign a v2.0 payload with the legitimate private key
    const signedV2 = signRawLicensePayload(
      {
        schemaVersion: "2.0",
        licenseId: "lic_v2",
        productId: "tfrenzy-demo-app",
        customerId: "cust_001",
        licenseType: "standard",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        machineId: "inst_machine_001",
        enabledFeatures: ["core"],
        maximumActivations: 1,
      },
      issuerKeys.privateKeyPem,
    );

    const res = verifyLicenseJson(JSON.stringify(signedV2), {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });

    expect(res.valid).toBe(false);
    expect(res.code).toBe("UNSUPPORTED_SCHEMA_VERSION");

    // Unsigned/tampered v2.0 payload must still fail at signature verification first
    const tamperedV2 = {
      ...signedV2,
      payloadBytes: encodeBase64Url(
        Buffer.from(JSON.stringify({ schemaVersion: "2.0" }), "utf8"),
      ),
    };
    const tamperedRes = verifyLicenseJson(JSON.stringify(tamperedV2), {
      publicKeyPem: issuerKeys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(tamperedRes.valid).toBe(false);
    expect(tamperedRes.code).toBe("INVALID_SIGNATURE");
  });

  it("10. rejects missing or invalid public keys", () => {
    const validJson = createValidEnvelopeJson();

    const missing = verifyLicenseJson(validJson, {
      publicKeyPem: "",
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(missing.valid).toBe(false);
    expect(missing.code).toBe("MISSING_PUBLIC_KEY");

    const garbage = verifyLicenseJson(validJson, {
      publicKeyPem: "not-a-pem-key",
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(garbage.valid).toBe(false);
    expect(garbage.code).toBe("INVALID_PUBLIC_KEY");

    // Non-Ed25519 key (RSA) must also be rejected
    const rsa = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const wrongAlgo = verifyLicenseJson(validJson, {
      publicKeyPem: rsa.publicKey,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_machine_001",
      now: NOW,
    });
    expect(wrongAlgo.valid).toBe(false);
    expect(wrongAlgo.code).toBe("INVALID_PUBLIC_KEY");
  });
});

