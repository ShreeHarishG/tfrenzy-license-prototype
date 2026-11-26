import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createVendorDesktopServer,
  getVendorAppPaths,
} from "../src/desktop-app.js";

describe("Vendor Desktop Application API", () => {
  const tempDirs: string[] = [];
  const servers: ReturnType<typeof createVendorDesktopServer>[] = [];

  async function startVendorServer() {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-vendor-ui-"));
    tempDirs.push(dir);
    const server = createVendorDesktopServer(getVendorAppPaths(dir));
    servers.push(server);

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    return `http://127.0.0.1:${addr.port}`;
  }

  afterEach(async () => {
    await Promise.all(
      servers
        .splice(0)
        .map((s) => new Promise<void>((resolve) => s.close(() => resolve()))),
    );
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("serves vendor GUI, generates keys, issues downloadable license.json, and toggles key revocation", async () => {
    const baseUrl = await startVendorServer();

    const htmlRes = await fetch(`${baseUrl}/`);
    expect(htmlRes.status).toBe(200);
    expect(await htmlRes.text()).toContain("TFrenzy Vendor Studio");

    const genRes = await fetch(`${baseUrl}/api/keys/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId: "vendor-k1" }),
    });
    const genJson = (await genRes.json()) as {
      ok: boolean;
      keyId: string;
      state: { keys: Array<{ keyId: string; status: string }> };
    };
    expect(genJson.ok).toBe(true);
    expect(genJson.state.keys[0]?.keyId).toBe("vendor-k1");

    const issueRes = await fetch(`${baseUrl}/api/license/issue`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        clientLabel: "Acme CV",
        installationId: "inst_01171ee1-9478-4d73-82fe-1a0d184e2917",
        productId: "tfrenzy-cv-app",
        keyId: "vendor-k1",
        days: 90,
        features: ["core", "vision"],
      }),
    });
    const issueJson = (await issueRes.json()) as {
      ok: boolean;
      entry: { id: string };
      license: { payload: { features: string[] }; signature: string };
    };
    expect(issueJson.ok).toBe(true);
    expect(issueJson.license.payload.features).toEqual(["core", "vision"]);

    // Verify downloadable license.json and keyring.json
    const dlLic = await fetch(
      `${baseUrl}/api/download/license?id=${encodeURIComponent(issueJson.entry.id)}`,
    );
    expect(dlLic.status).toBe(200);
    const dlLicText = await dlLic.text();

    const dlKeyring = await fetch(`${baseUrl}/api/download/keyring`);
    expect(dlKeyring.status).toBe(200);
    const dlKeyringText = await dlKeyring.text();
    expect(dlKeyringText).not.toContain("PRIVATE KEY");

    // Verify license check endpoint passes while active
    const checkValid = (await (
      await fetch(`${baseUrl}/api/license/verify-check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ licenseJson: dlLicText }),
      })
    ).json()) as { result: { valid: boolean; code: string } };
    expect(checkValid.result.valid).toBe(true);
    expect(checkValid.result.code).toBe("VALID");

    // Revoke key from GUI and confirm verify check fails with REVOKED_KEY_ID
    await fetch(`${baseUrl}/api/keys/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId: "vendor-k1", status: "revoked" }),
    });

    const checkRevoked = (await (
      await fetch(`${baseUrl}/api/license/verify-check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ licenseJson: dlLicText }),
      })
    ).json()) as { result: { valid: boolean; code: string } };
    expect(checkRevoked.result.valid).toBe(false);
    expect(checkRevoked.result.code).toBe("REVOKED_KEY_ID");
  });
});
