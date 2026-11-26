import { mkdtemp, rm } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  createDemoUiServer,
  getDemoUiPaths,
} from "../examples/visual-demo-ui/server.js";

describe("Visual Mentor Demo UI Server", () => {
  const tempDirs: string[] = [];
  const servers: ReturnType<typeof createDemoUiServer>[] = [];

  async function startTestServer() {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-ui-"));
    tempDirs.push(dir);
    const server = createDemoUiServer(getDemoUiPaths(dir));
    servers.push(server);

    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });

    const address = server.address() as AddressInfo;
    return `http://127.0.0.1:${address.port}`;
  }

  afterEach(async () => {
    await Promise.all(
      servers
        .splice(0)
        .map(
          (server) =>
            new Promise<void>((resolve) => server.close(() => resolve())),
        ),
    );
    await Promise.all(
      tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
    );
  });

  it("serves HTML UI and runs full key -> issue -> verify -> tamper -> machine mismatch flow", async () => {
    const baseUrl = await startTestServer();

    const htmlRes = await fetch(`${baseUrl}/`);
    expect(htmlRes.status).toBe(200);
    const html = await htmlRes.text();
    expect(html).toContain("TFrenzy Shield Core");

    const keyRes = await fetch(`${baseUrl}/api/keys/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const keyJson = (await keyRes.json()) as {
      ok: boolean;
      state: { keysReady: boolean; machines: { A: string; B: string } };
    };
    expect(keyJson.ok).toBe(true);
    expect(keyJson.state.keysReady).toBe(true);
    expect(keyJson.state.machines.A).not.toBe(keyJson.state.machines.B);

    const issueRes = await fetch(`${baseUrl}/api/license/issue`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        productId: "tfrenzy-demo-app",
        customerId: "cust_ui",
        machine: "A",
        features: ["core", "analytics"],
      }),
    });
    expect(((await issueRes.json()) as { ok: boolean }).ok).toBe(true);

    // Valid on Machine A
    const verifyOkRes = await fetch(`${baseUrl}/api/app/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        machine: "A",
        productId: "tfrenzy-demo-app",
        requiredFeatures: ["core", "analytics"],
      }),
    });
    const verifyOk = (await verifyOkRes.json()) as {
      verification: { valid: boolean; code: string };
    };
    expect(verifyOk.verification.valid).toBe(true);
    expect(verifyOk.verification.code).toBe("VALID");

    // Rejected on Machine B
    const verifyWrongMachineRes = await fetch(`${baseUrl}/api/app/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        machine: "B",
        productId: "tfrenzy-demo-app",
        requiredFeatures: ["core"],
      }),
    });
    const verifyWrongMachine = (await verifyWrongMachineRes.json()) as {
      verification: { valid: boolean; code: string };
    };
    expect(verifyWrongMachine.verification.valid).toBe(false);
    expect(verifyWrongMachine.verification.code).toBe("MACHINE_MISMATCH");

    // Tampered license rejected
    await fetch(`${baseUrl}/api/license/tamper`, { method: "POST" });
    const verifyTamperRes = await fetch(`${baseUrl}/api/app/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        machine: "A",
        productId: "tfrenzy-demo-app",
        requiredFeatures: ["core"],
      }),
    });
    const verifyTamper = (await verifyTamperRes.json()) as {
      verification: { valid: boolean; code: string };
    };
    expect(verifyTamper.verification.valid).toBe(false);
    expect(verifyTamper.verification.code).toBe("INVALID_SIGNATURE");
  });
});

