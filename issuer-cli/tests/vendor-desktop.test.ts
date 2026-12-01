import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import canonicalize from "canonicalize";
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
    const pySyncTarget = path.join(dir, "py-sdk", "keyring.json");
    const nodeSyncTarget = path.join(dir, "node-sdk", "keyring.json");
    await import("node:fs/promises").then(async (fs) => {
      await fs.mkdir(path.dirname(pySyncTarget), { recursive: true });
      await fs.mkdir(path.dirname(nodeSyncTarget), { recursive: true });
    });
    const server = createVendorDesktopServer(getVendorAppPaths(dir), {
      sdkKeyringTargets: [pySyncTarget, nodeSyncTarget],
    });
    servers.push(server);

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address() as AddressInfo;
    return { baseUrl: `http://127.0.0.1:${addr.port}`, pySyncTarget, nodeSyncTarget };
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

  it("serves vendor GUI, generates keys, auto-syncs to SDKs, issues token, and toggles revocation", async () => {
    const { baseUrl, pySyncTarget, nodeSyncTarget } = await startVendorServer();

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
      syncedTo: string[];
      state: { keys: Array<{ keyId: string; status: string }> };
    };
    expect(genJson.ok).toBe(true);
    expect(genJson.state.keys[0]?.keyId).toBe("vendor-k1");
    expect(genJson.syncedTo.length).toBe(2);

    const syncedPy = await readFile(pySyncTarget, "utf8");
    const syncedNode = await readFile(nodeSyncTarget, "utf8");
    expect(syncedPy).toContain("vendor-k1");
    expect(syncedPy).not.toContain("PRIVATE KEY");
    expect(syncedNode).toContain("vendor-k1");

    const issueRes = await fetch(`${baseUrl}/api/license/issue`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        clientLabel: "Acme CV",
        installationId: "inst_01171ee1-9478-4d73-82fe-1a0d184e2917",
        productId: "tfrenzy-cv-app",
        keyId: "vendor-k1",
        days: 90,
      }),
    });
    const issueJson = (await issueRes.json()) as {
      ok: boolean;
      entry: { id: string };
      license: { payload: { productId: string }; signature: string };
    };
    expect(issueJson.ok).toBe(true);
    expect(issueJson.license.payload.productId).toBe("tfrenzy-cv-app");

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

    // Re-activate key and test Hikvision-style TFREQ1 -> TFLIC2 & TFRST2 endpoints
    await fetch(`${baseUrl}/api/keys/status`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId: "vendor-k1", status: "active" }),
    });

    const devKp = generateKeyPairSync("x25519");
    const devPubB64 = devKp.publicKey
      .export({ type: "spki", format: "der" })
      .subarray(-32)
      .toString("base64url");
    const reqCode = `TFREQ1.${Buffer.from(
      canonicalize({
        v: "2.2",
        action: "activate",
        productId: "tfrenzy-cv-app",
        installationId: "inst_01171ee1-9478-4d73-82fe-1a0d184e2917",
        devicePublicKey: devPubB64,
        challengeNonce: "nonce_test_123",
        createdAt: new Date().toISOString(),
      })!,
      "utf8",
    ).toString("base64url")}`;

    const decodeRes = (await (
      await fetch(`${baseUrl}/api/token/decode-request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ requestCode: reqCode }),
      })
    ).json()) as { ok: boolean; request: { productId: string } };
    expect(decodeRes.ok).toBe(true);
    expect(decodeRes.request.productId).toBe("tfrenzy-cv-app");

    const tokRes = (await (
      await fetch(`${baseUrl}/api/token/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestCode: reqCode,
          actionMode: "activate",
          keyId: "vendor-k1",
          days: 90,
        }),
      })
    ).json()) as { ok: boolean; token: string };
    expect(tokRes.ok).toBe(true);
    expect(tokRes.token.startsWith("TFLIC2.")).toBe(true);
  });
});
