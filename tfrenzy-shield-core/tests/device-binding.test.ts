import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  generateEd25519KeyPair,
  generateSignedLicense,
  getOrCreateInstallationId,
  readInstallationId,
  ShieldClient,
  verifyLicenseJson,
} from "../src/index.js";

const NOW = new Date("2026-06-15T00:00:00.000Z");

describe("Product & Device Installation Binding", () => {
  const tempDirs: string[] = [];
  const keys = generateEd25519KeyPair();

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-device-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("creates and persists a stable installation ID in the app data directory", async () => {
    const dataDir = await makeTempDir();
    expect(await readInstallationId({ dataDir })).toBeNull();

    const first = await getOrCreateInstallationId({ dataDir });
    expect(first.created).toBe(true);
    expect(first.installationId).toMatch(/^inst_/);

    const second = await getOrCreateInstallationId({ dataDir });
    expect(second.created).toBe(false);
    expect(second.installationId).toBe(first.installationId);
  });

  it("5. rejects a license issued for a different product ID", () => {
    const { envelope } = generateSignedLicense(
      {
        productId: "tfrenzy-other-app",
        customerId: "cust_001",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        machineId: "inst_abc",
      },
      keys.privateKeyPem,
    );

    const result = verifyLicenseJson(JSON.stringify(envelope), {
      publicKeyPem: keys.publicKeyPem,
      expectedProductId: "tfrenzy-demo-app",
      expectedMachineId: "inst_abc",
      now: NOW,
    });

    expect(result.valid).toBe(false);
    expect(result.code).toBe("PRODUCT_MISMATCH");
  });

  it("6. rejects a license bound to a different machine/installation ID", async () => {
    const dataDirA = await makeTempDir();
    const dataDirB = await makeTempDir();

    const installA = await getOrCreateInstallationId({ dataDir: dataDirA });
    const { envelope } = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_001",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        machineId: installA.installationId,
      },
      keys.privateKeyPem,
    );

    const clientOnInstallA = new ShieldClient({
      productId: "tfrenzy-demo-app",
      publicKey: keys.publicKeyPem,
      licenseJson: JSON.stringify(envelope),
      installationDataDir: dataDirA,
      now: () => NOW,
    });
    expect((await clientOnInstallA.verifyLicense()).valid).toBe(true);

    const clientOnInstallB = new ShieldClient({
      productId: "tfrenzy-demo-app",
      publicKey: keys.publicKeyPem,
      licenseJson: JSON.stringify(envelope),
      installationDataDir: dataDirB,
      now: () => NOW,
    });
    const resultB = await clientOnInstallB.verifyLicense();
    expect(resultB.valid).toBe(false);
    expect(resultB.code).toBe("MACHINE_MISMATCH");
  });
});

