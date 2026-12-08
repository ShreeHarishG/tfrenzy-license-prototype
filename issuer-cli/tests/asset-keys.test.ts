import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  decryptAssetFileToBuffer,
  ShieldClient,
} from "../../tfrenzy-shield-core/src/index.js";
import {
  encryptAssetsWithStore,
  ensureProductAssetKey,
  getProductAssetKeysMap,
  rotateProductAssetKey,
} from "../src/asset-keys.js";
import { runIssuerCli } from "../src/cli.js";
import {
  createVendorDesktopServer,
  getVendorAppPaths,
} from "../src/desktop-app.js";

describe("Issuer CLI & Vendor Studio asset encryption integration", () => {
  const tempDirs: string[] = [];
  const servers: ReturnType<typeof createVendorDesktopServer>[] = [];

  async function makeTempDir() {
    const dir = await mkdtemp(path.join(os.tmpdir(), "shield-issuer-assets-"));
    tempDirs.push(dir);
    return dir;
  }

  afterEach(async () => {
    await Promise.all(
      servers
        .splice(0)
        .map((s) => new Promise<void>((resolve) => s.close(() => resolve()))),
    );
    await Promise.all(
      tempDirs.splice(0).map((d) => rm(d, { recursive: true, force: true })),
    );
  });

  it("manages per-product asset keys, encrypts folders, and embeds keys via CLI", async () => {
    const dir = await makeTempDir();
    const storePath = path.join(dir, "vendor-data", "asset-keys.json");
    const keysDir = path.join(dir, "vendor-keys");
    const srcFolder = path.join(dir, "models");
    const outFolder = path.join(dir, "models-enc");
    await mkdir(path.join(srcFolder, "sub"), { recursive: true });

    const ptData = Buffer.from("DUMMY_PYTORCH_BYTES_0123456789");
    const imgData = Buffer.from("DUMMY_IMAGE_BYTES_ABCDEF");
    await writeFile(path.join(srcFolder, "line.pt"), ptData);
    await writeFile(path.join(srcFolder, "sub", "logo.png"), imgData);

    const k1 = await ensureProductAssetKey("tfrenzy-ocr", storePath);
    expect(k1.created).toBe(true);
    expect(k1.keyId).toBe("ak-1");

    const encRes = await encryptAssetsWithStore({
      inputPath: srcFolder,
      outputPath: outFolder,
      productId: "tfrenzy-ocr",
      storePath,
    });
    expect(encRes.count).toBe(2);

    const k2 = await rotateProductAssetKey("tfrenzy-ocr", storePath);
    expect(k2.keyId).toBe("ak-2");
    const keyMap = await getProductAssetKeysMap("tfrenzy-ocr", storePath);
    expect(Object.keys(keyMap ?? {})).toEqual(["ak-1", "ak-2"]);

    // CLI keygen + token issue embedding assetKeys
    const outLines: string[] = [];
    const cliCode = await runIssuerCli(
      ["keys", "generate", "--key-id", "k-main", "--out-dir", keysDir],
      { stdout: (l) => outLines.push(l), stderr: (l) => outLines.push(l) },
    );
    expect(cliCode).toBe(0);

    const client = new ShieldClient({
      productId: "tfrenzy-ocr",
      keyringPath: path.join(keysDir, "keyring.json"),
      installationDataDir: path.join(dir, "client-data"),
    });
    const req = await client.createRequestCode("activate");

    const tokOut: string[] = [];
    const tokCode = await runIssuerCli(
      [
        "token",
        "issue",
        "--request",
        req,
        "--private-key",
        path.join(keysDir, "k-main.private.pem"),
        "--key-id",
        "k-main",
        "--days",
        "30",
        "--asset-keys-file",
        storePath,
      ],
      { stdout: (l) => tokOut.push(l), stderr: (l) => tokOut.push(l) },
    );
    expect(tokCode).toBe(0);

    const actRes = await client.activateWithToken(tokOut[0]!);
    expect(actRes.valid).toBe(true);

    const decPt = await client.decryptAssetFile(path.join(outFolder, "line.pt.tfenc"));
    expect(decPt.plaintext.equals(ptData)).toBe(true);

    const decImg = await client.decryptAssetFile(
      path.join(outFolder, "sub", "logo.png.tfenc"),
    );
    expect(decImg.plaintext.equals(imgData)).toBe(true);
  });

  it("exposes asset endpoints in Vendor Studio and embeds asset keys in issued TFLIC2 tokens", async () => {
    const dir = await makeTempDir();
    const server = createVendorDesktopServer(getVendorAppPaths(dir), {
      sdkKeyringTargets: [],
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    await fetch(`${baseUrl}/api/keys/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId: "studio-k1" }),
    });

    const assetInit = await (
      await fetch(`${baseUrl}/api/assets/init-key`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ productId: "tfrenzy-ocr" }),
      })
    ).json();
    expect(assetInit.ok).toBe(true);
    expect(assetInit.keyId).toBe("ak-1");

    const rawFile = path.join(dir, "sample.raw");
    const rawContent = Buffer.from("SECRET_MODEL_CONFIG");
    await writeFile(rawFile, rawContent);

    const encApi = await (
      await fetch(`${baseUrl}/api/assets/encrypt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          productId: "tfrenzy-ocr",
          inputPath: rawFile,
        }),
      })
    ).json();
    expect(encApi.ok).toBe(true);
    expect(encApi.result.count).toBe(1);

    const client = new ShieldClient({
      productId: "tfrenzy-ocr",
      keyringPath: path.join(dir, "keys", "keyring.json"),
      installationDataDir: path.join(dir, "client-data"),
    });
    const reqCode = await client.createRequestCode("activate");

    const decodeRes = await (
      await fetch(`${baseUrl}/api/token/decode-request`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ requestCode: reqCode }),
      })
    ).json();
    expect(decodeRes.assetKeyIds).toEqual(["ak-1"]);

    const tokRes = await (
      await fetch(`${baseUrl}/api/token/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          requestCode: reqCode,
          actionMode: "activate",
          keyId: "studio-k1",
          days: 30,
        }),
      })
    ).json();
    expect(tokRes.ok).toBe(true);
    expect(tokRes.includedAssetKeyIds).toEqual(["ak-1"]);

    const act = await client.activateWithToken(tokRes.token);
    expect(act.valid).toBe(true);

    const dec = await decryptAssetFileToBuffer(`${rawFile}.tfenc`, {
      assetKeys: (act.valid && act.assetKeys) || {},
      expectedProductId: "tfrenzy-ocr",
    });
    expect(dec.plaintext.equals(rawContent)).toBe(true);
  });

  it("packages encrypted assets + tfrenzy_shield SDK in-place in the picked folder and preserves .py entrypoints", async () => {
    const dir = await makeTempDir();
    const projectDir = path.join(dir, "client-ocr-app");
    const modelsDir = path.join(projectDir, "models");
    await mkdir(modelsDir, { recursive: true });
    await writeFile(path.join(projectDir, "app.py"), "print('keep me')");
    await writeFile(path.join(modelsDir, "line.pt"), Buffer.from("WEIGHTS_1234"));

    const fakeSdkDir = path.join(dir, "sdk-src");
    await mkdir(path.join(fakeSdkDir, "__pycache__"), { recursive: true });
    await writeFile(path.join(fakeSdkDir, "__init__.py"), "# init");
    await writeFile(path.join(fakeSdkDir, "runtime.py"), "# runtime");
    await writeFile(path.join(fakeSdkDir, "requirements.txt"), "cryptography>=41\n");
    await writeFile(path.join(fakeSdkDir, "__pycache__", "junk.pyc"), "ignored");

    let openedTarget = "";
    const server = createVendorDesktopServer(getVendorAppPaths(path.join(dir, "vendor")), {
      sdkKeyringTargets: [],
      pythonSdkSourceDir: fakeSdkDir,
      pickPathFn: async () => projectDir,
      openFolderFn: async (target) => {
        openedTarget = target;
      },
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address() as AddressInfo;
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    await fetch(`${baseUrl}/api/keys/generate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ keyId: "pkg-k1" }),
    });

    const pickRes = await (
      await fetch(`${baseUrl}/api/system/pick-path`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode: "folder" }),
      })
    ).json();
    expect(pickRes).toEqual({ ok: true, canceled: false, path: projectDir });

    const pkgRes = await (
      await fetch(`${baseUrl}/api/assets/encrypt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          productId: "tfrenzy-ocr",
          inputPath: pickRes.path,
          deleteSource: true,
          skipSourceCode: true,
          copyShieldSdk: true,
        }),
      })
    ).json();

    expect(pkgRes.ok).toBe(true);
    expect(pkgRes.result.count).toBe(1);
    expect(pkgRes.result.targetFolder).toBe(projectDir);
    expect(existsSync(path.join(projectDir, "app.py"))).toBe(true);
    expect(existsSync(path.join(modelsDir, "line.pt"))).toBe(false);
    expect(existsSync(path.join(modelsDir, "line.pt.tfenc"))).toBe(true);
    expect(existsSync(path.join(projectDir, "tfrenzy_shield", "runtime.py"))).toBe(true);
    expect(existsSync(path.join(projectDir, "tfrenzy_shield", "__pycache__"))).toBe(false);

    const copiedKeyring = JSON.parse(
      await readFile(path.join(projectDir, "tfrenzy_shield", "keyring.json"), "utf8"),
    );
    expect(copiedKeyring.keys["pkg-k1"]).toBeDefined();

    await fetch(`${baseUrl}/api/system/open-folder`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetPath: pkgRes.result.targetFolder }),
    });
    expect(openedTarget).toBe(projectDir);

    const listRes = await (
      await fetch(`${baseUrl}/api/system/list-dir`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: projectDir }),
      })
    ).json();
    expect(listRes.ok).toBe(true);
    expect(listRes.currentPath).toBe(projectDir);
    expect(listRes.entries.some((e: { name: string }) => e.name === "app.py")).toBe(true);

    // Delete asset key, signing key, and clear history
    const delAsset = await (
      await fetch(`${baseUrl}/api/assets/delete-key`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ productId: "tfrenzy-ocr" }),
      })
    ).json();
    expect(delAsset.ok).toBe(true);
    expect(delAsset.state.assetProducts).toEqual([]);

    const delKey = await (
      await fetch(`${baseUrl}/api/keys/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ keyId: "pkg-k1" }),
      })
    ).json();
    expect(delKey.ok).toBe(true);
    expect(delKey.state.keys).toEqual([]);

    const clearHist = await (
      await fetch(`${baseUrl}/api/history/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clearAll: true }),
      })
    ).json();
    expect(clearHist.ok).toBe(true);
    expect(clearHist.state.issuedLicenses).toEqual([]);
  });
});
