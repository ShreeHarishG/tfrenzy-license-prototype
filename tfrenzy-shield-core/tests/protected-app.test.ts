import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runProtectedApp } from "../examples/protected-node-app/index.js";
import { runCli } from "../src/cli/index.js";
import {
  generateEd25519KeyPair,
  generateSignedLicense,
  getOrCreateInstallationId,
  ShieldClient,
  ShieldError,
  writeLicenseFile,
} from "../src/index.js";

const NOW = new Date("2026-06-15T00:00:00.000Z");

describe("Protected App, Feature Gating & CLI", () => {
  const tempDirs: string[] = [];

  async function makeTempDir(): Promise<string> {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-app-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("7. blocks missing features while allowing enabled features", async () => {
    const keys = generateEd25519KeyPair();
    const { envelope } = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_features",
        issuedAt: "2026-01-01T00:00:00.000Z",
        expiresAt: "2027-01-01T00:00:00.000Z",
        machineId: "inst_feat_001",
        enabledFeatures: ["core", "reporting"],
      },
      keys.privateKeyPem,
    );

    const client = new ShieldClient({
      productId: "tfrenzy-demo-app",
      publicKey: keys.publicKeyPem,
      licenseJson: JSON.stringify(envelope),
      machineId: "inst_feat_001",
      requiredFeatures: ["core"],
      now: () => NOW,
    });

    expect(await client.isFeatureEnabled("reporting")).toBe(true);

    const denied = await client.checkFeature("ai-export");
    expect(denied.valid).toBe(false);
    expect(denied.code).toBe("FEATURE_NOT_ENABLED");
    if (!denied.valid) {
      expect(denied.details?.missingFeatures).toEqual(["ai-export"]);
    }

    await expect(
      client.requireLicense({ requiredFeatures: ["ai-export"] }),
    ).rejects.toBeInstanceOf(ShieldError);
  });

  it("runs the sample protected app with valid, invalid, and feature-gated licenses", async () => {
    const dir = await makeTempDir();
    const dataDir = path.join(dir, "app-data");
    const pubPath = path.join(dir, "public.pem");
    const validLicPath = path.join(dir, "valid.json");
    const basicLicPath = path.join(dir, "basic.json");
    const missingLicPath = path.join(dir, "does-not-exist.json");

    const keys = generateEd25519KeyPair();
    await writeFile(pubPath, keys.publicKeyPem, "utf8");

    const install = await getOrCreateInstallationId({ dataDir });
    const futureExpiry = new Date(Date.now() + 30 * 86400 * 1000).toISOString();

    const valid = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_demo",
        expiresAt: futureExpiry,
        machineId: install.installationId,
        enabledFeatures: ["core", "analytics"],
      },
      keys.privateKeyPem,
    );
    await writeLicenseFile(validLicPath, valid.envelope);

    const basic = generateSignedLicense(
      {
        productId: "tfrenzy-demo-app",
        customerId: "cust_demo",
        expiresAt: futureExpiry,
        machineId: install.installationId,
        enabledFeatures: ["core"],
      },
      keys.privateKeyPem,
    );
    await writeLicenseFile(basicLicPath, basic.envelope);

    expect(
      await runProtectedApp({
        licensePath: validLicPath,
        publicKeyPath: pubPath,
        dataDir,
        feature: "analytics",
      }),
    ).toBe(0);

    expect(
      await runProtectedApp({
        licensePath: basicLicPath,
        publicKeyPath: pubPath,
        dataDir,
        feature: "analytics",
      }),
    ).toBe(2);

    expect(
      await runProtectedApp({
        licensePath: missingLicPath,
        publicKeyPath: pubPath,
        dataDir,
      }),
    ).toBe(1);
  });

  it("supports end-to-end CLI workflow without leaking private key material", async () => {
    const dir = await makeTempDir();
    const keysDir = path.join(dir, "keys");
    const licensePath = path.join(dir, "cli-license.json");
    const stdoutLines: string[] = [];
    const stderrLines: string[] = [];
    const io = {
      stdout: (line: string) => stdoutLines.push(line),
      stderr: (line: string) => stderrLines.push(line),
    };

    const genCode = await runCli(["keys", "generate", "--out-dir", keysDir], io);
    expect(genCode).toBe(0);
    expect(stdoutLines.join("\n")).not.toContain("PRIVATE KEY");

    const exportDenied = await runCli(
      ["keys", "export-private", "--key", path.join(keysDir, "private.pem")],
      io,
    );
    expect(exportDenied).toBe(1);

    const createCode = await runCli(
      [
        "license",
        "create",
        "--private-key",
        path.join(keysDir, "private.pem"),
        "--product",
        "tfrenzy-cli-app",
        "--customer",
        "cust_cli",
        "--machine",
        "inst_cli_001",
        "--days",
        "30",
        "--features",
        "core,analytics",
        "--out",
        licensePath,
      ],
      io,
    );
    expect(createCode).toBe(0);

    const verifyOk = await runCli(
      [
        "license",
        "verify",
        "--license",
        licensePath,
        "--public-key",
        path.join(keysDir, "public.pem"),
        "--product",
        "tfrenzy-cli-app",
        "--machine",
        "inst_cli_001",
        "--features",
        "analytics",
      ],
      io,
    );
    expect(verifyOk).toBe(0);

    const inspectOk = await runCli(
      [
        "license",
        "inspect",
        "--license",
        licensePath,
        "--public-key",
        path.join(keysDir, "public.pem"),
      ],
      io,
    );
    expect(inspectOk).toBe(0);
    expect(stderrLines.join("\n")).not.toContain("PRIVATE KEY");
  });
});

