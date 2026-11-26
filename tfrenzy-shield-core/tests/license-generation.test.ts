import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  canonicalizeJson,
  computePublicKeyFingerprint,
  generateAndSaveKeyPair,
  generateEd25519KeyPair,
  generateSignedLicense,
  LICENSE_ENVELOPE_FORMAT,
  LICENSE_SIGNATURE_ALGORITHM,
  readLicenseFileText,
  SUPPORTED_SCHEMA_VERSION,
  writeLicenseFile,
} from "../src/index.js";

describe("License & Key Generation", () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-gen-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("generates an Ed25519 key pair and deterministic fingerprint", () => {
    const pair = generateEd25519KeyPair();

    expect(pair.publicKeyPem).toContain("-----BEGIN PUBLIC KEY-----");
    expect(pair.privateKeyPem).toContain("-----BEGIN PRIVATE KEY-----");
    expect(pair.keyFingerprint).toMatch(/^[a-f0-9]{64}$/);
    expect(computePublicKeyFingerprint(pair.publicKeyPem)).toBe(
      pair.keyFingerprint,
    );
  });

  it("saves key pairs to disk and refuses overwrite unless force=true", async () => {
    const dir = await makeTempDir();
    const first = await generateAndSaveKeyPair(dir);

    const pub = await readFile(first.publicKeyPath, "utf8");
    const priv = await readFile(first.privateKeyPath, "utf8");
    expect(pub).toContain("BEGIN PUBLIC KEY");
    expect(priv).toContain("BEGIN PRIVATE KEY");

    await expect(generateAndSaveKeyPair(dir)).rejects.toThrow(/already exists/i);

    const overwritten = await generateAndSaveKeyPair(dir, { force: true });
    expect(overwritten.keyFingerprint).not.toBe(first.keyFingerprint);
  });

  it("produces deterministic canonical JSON regardless of object key order", () => {
    const a = {
      z: 1,
      a: { y: "two", x: "one" },
      m: [3, { b: true, a: false }],
    };
    const b = {
      m: [3, { a: false, b: true }],
      a: { x: "one", y: "two" },
      z: 1,
    };

    expect(canonicalizeJson(a)).toBe(canonicalizeJson(b));
  });

  it("generates, signs, writes, and reads a valid license envelope", async () => {
    const dir = await makeTempDir();
    const { privateKeyPem } = generateEd25519KeyPair();

    const { payload, envelope } = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_001",
        licenseType: "enterprise",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2028-01-01T00:00:00.000Z",
        machineId: "inst_abc123",
        enabledFeatures: ["export", "core", "core"],
        maximumActivations: 3,
      },
      privateKeyPem,
    );

    expect(payload.schemaVersion).toBe(SUPPORTED_SCHEMA_VERSION);
    expect(payload.enabledFeatures).toEqual(["core", "export"]);
    expect(envelope.format).toBe(LICENSE_ENVELOPE_FORMAT);
    expect(envelope.signatureAlgorithm).toBe(LICENSE_SIGNATURE_ALGORITHM);

    const licensePath = path.join(dir, "license.json");
    await writeLicenseFile(licensePath, envelope);

    const raw = await readLicenseFileText(licensePath);
    expect(JSON.parse(raw)).toEqual(envelope);
  });
});

