import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { afterEach, describe, expect, it } from "vitest";
import { runProtectedDemoApp } from "../src/index.js";

const execFileAsync = promisify(execFile);

describe("protected-demo-app integration with @tfrenzy/shield-core", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("gates startup using a license issued by issuer-cli and rejects wrong product", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-demo-app-"));
    tempDirs.push(dir);
    const keysDir = path.join(dir, "keys");
    const dataDir = path.join(dir, "client-data");
    const keyringPath = path.join(keysDir, "keyring.json");
    const licensePath = path.join(dir, "license.json");

    expect(
      await runProtectedDemoApp({
        keyringPath,
        licensePath,
        dataDir,
        showId: true,
      }),
    ).toBe(0);

    const instId = (
      await readFile(path.join(dataDir, "installation-id"), "utf8")
    ).trim();

    const issuerBin = path.resolve("../issuer-cli/dist/src/cli.js");
    await execFileAsync(process.execPath, [
      issuerBin,
      "keys",
      "generate",
      "--key-id",
      "demo-k1",
      "--out-dir",
      keysDir,
    ]);
    await execFileAsync(process.execPath, [
      issuerBin,
      "license",
      "issue",
      "--private-key",
      path.join(keysDir, "demo-k1.private.pem"),
      "--key-id",
      "demo-k1",
      "--product",
      "tfrenzy-demo-app",
      "--installation",
      instId,
      "--days",
      "30",
      "--out",
      licensePath,
    ]);

    expect(
      await runProtectedDemoApp({
        keyringPath,
        licensePath,
        dataDir,
      }),
    ).toBe(0);

    expect(
      await runProtectedDemoApp({
        productId: "wrong-product",
        keyringPath,
        licensePath,
        dataDir,
      }),
    ).toBe(1);
  });
});
