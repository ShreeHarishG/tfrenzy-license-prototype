import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runIssuerCli } from "../src/cli.js";

describe("Issuer CLI", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("generates rotated keys, updates keyring.json, issues v2.0 license, and revokes keys", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-issuer-"));
    tempDirs.push(dir);
    const keysDir = path.join(dir, "keys");
    const keyringPath = path.join(keysDir, "keyring.json");
    const licensePath = path.join(dir, "license.json");
    const logs: string[] = [];
    const io = {
      stdout: (s: string) => logs.push(s),
      stderr: (s: string) => logs.push(s),
    };

    expect(
      await runIssuerCli(
        ["keys", "generate", "--key-id", "k-2026-11", "--out-dir", keysDir],
        io,
      ),
    ).toBe(0);

    // Private key material must never be printed
    expect(logs.join("\n")).not.toContain("BEGIN PRIVATE KEY");

    expect(
      await runIssuerCli(
        [
          "license",
          "issue",
          "--private-key",
          path.join(keysDir, "k-2026-11.private.pem"),
          "--key-id",
          "k-2026-11",
          "--product",
          "tfrenzy-cv-app",
          "--installation",
          "inst_cv_01",
          "--days",
          "30",
          "--features",
          "core,analytics",
          "--out",
          licensePath,
        ],
        io,
      ),
    ).toBe(0);

    const license = JSON.parse(await readFile(licensePath, "utf8")) as {
      payload: { schemaVersion: string; keyId: string; features: string[] };
      signature: string;
    };
    expect(license.payload.schemaVersion).toBe("2.0");
    expect(license.payload.keyId).toBe("k-2026-11");
    expect(license.payload.features).toEqual(["analytics", "core"]);
    expect(license.signature.length).toBeGreaterThan(20);

    expect(
      await runIssuerCli(
        ["keys", "revoke", "--key-id", "k-2026-11", "--keyring", keyringPath],
        io,
      ),
    ).toBe(0);

    const keyring = JSON.parse(await readFile(keyringPath, "utf8")) as {
      keys: Record<string, { status: string }>;
    };
    expect(keyring.keys["k-2026-11"]?.status).toBe("revoked");
  });
});
