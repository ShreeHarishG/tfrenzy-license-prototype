import { execFile, spawn } from "node:child_process";
import { createPublicKey, randomUUID, verify } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import canonicalize from "canonicalize";
import {
  copyPythonSdkToFolder,
  deleteProductAssetKeys,
  ensureProductAssetKey,
  encryptAssetsWithStore,
  getProductAssetKeysMap,
  listAssetKeySummaries,
  rotateProductAssetKey,
} from "./asset-keys.js";

const execFileAsync = promisify(execFile);
import {
  computeSpkiFingerprint,
  deleteKeyFromStore,
  generateKeyForId,
  readOrInitKeyring,
  setKeyStatusInKeyring,
} from "./key-generation.js";
import {
  issueSignedLicense,
  writeSignedLicenseFile,
} from "./license-issuer.js";
import {
  issueActivationToken,
  issueKeyUpdateToken,
  issuePasswordResetToken,
  parseClientRequestCode,
} from "./token-issuer.js";

const DEFAULT_PORT = 4180;
const MAX_BODY_BYTES = 1024 * 1024;

export interface VendorAppPaths {
  dataDir: string;
  keysDir: string;
  keyringPath: string;
  assetKeysPath: string;
  issuedDir: string;
  registryPath: string;
}

export interface IssuedRegistryEntry {
  id: string;
  mode: "file" | "TFLIC2" | "TFRST2" | "TFKEY2";
  clientLabel: string;
  productId: string;
  installationId: string;
  keyId: string;
  issuedAt: string;
  expiresAt: string;
  filePath?: string;
  token?: string;
  includedAssetKeyIds?: string[];
}

export function getVendorAppPaths(
  baseDir = path.resolve("vendor-data"),
): VendorAppPaths {
  const resolved = path.resolve(baseDir);
  return {
    dataDir: resolved,
    keysDir: path.join(resolved, "keys"),
    keyringPath: path.join(resolved, "keys", "keyring.json"),
    assetKeysPath: path.join(resolved, "asset-keys.json"),
    issuedDir: path.join(resolved, "issued"),
    registryPath: path.join(resolved, "issued-registry.json"),
  };
}

function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(data, null, 2));
}

async function readJsonBody(
  req: IncomingMessage,
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) {
      throw new Error("Request body too large.");
    }
    chunks.push(buf);
  }

  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {};
  }
  const parsed = JSON.parse(raw) as unknown;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Expected a JSON object body.");
  }
  return parsed as Record<string, unknown>;
}

async function readRegistry(paths: VendorAppPaths): Promise<IssuedRegistryEntry[]> {
  try {
    const raw = await readFile(paths.registryPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? (parsed as IssuedRegistryEntry[]) : [];
  } catch {
    return [];
  }
}

async function appendRegistry(
  paths: VendorAppPaths,
  entry: IssuedRegistryEntry,
): Promise<void> {
  const list = await readRegistry(paths);
  list.unshift(entry);
  await mkdir(path.dirname(paths.registryPath), { recursive: true });
  await writeFile(paths.registryPath, `${JSON.stringify(list, null, 2)}\n`, "utf8");
}

async function getVendorState(paths: VendorAppPaths) {
  await mkdir(paths.keysDir, { recursive: true });
  await mkdir(paths.issuedDir, { recursive: true });

  const keyring = await readOrInitKeyring(paths.keyringPath);
  const keys = Object.entries(keyring.keys).map(([keyId, entry]) => {
    const privExists = existsSync(path.join(paths.keysDir, `${keyId}.private.pem`));
    let fingerprint = "";
    try {
      fingerprint = computeSpkiFingerprint(entry.publicKey);
    } catch {
      fingerprint = "invalid";
    }
    return {
      keyId,
      status: entry.status,
      fingerprint,
      hasPrivateKey: privExists,
    };
  });

  const issuedLicenses = await readRegistry(paths);
  const assetProducts = await listAssetKeySummaries(paths.assetKeysPath);

  return {
    dataDir: paths.dataDir,
    keyringPath: paths.keyringPath,
    keys,
    assetProducts,
    issuedLicenses,
  };
}

function resolveHtmlPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const local = path.join(here, "desktop-ui.html");
  if (existsSync(local)) {
    return local;
  }
  const srcFallback = path.resolve(here, "../../src/desktop-ui.html");
  if (existsSync(srcFallback)) {
    return srcFallback;
  }
  return path.resolve("src/desktop-ui.html");
}

function verifyLicenseWithKeyring(
  rawLicenseJson: string,
  keyring: Awaited<ReturnType<typeof readOrInitKeyring>>,
) {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLicenseJson);
  } catch {
    return { valid: false, code: "MALFORMED_JSON", message: "Not valid JSON." };
  }

  if (
    typeof parsed !== "object" ||
    parsed === null ||
    typeof (parsed as { payload?: unknown }).payload !== "object" ||
    (parsed as { payload?: unknown }).payload === null ||
    typeof (parsed as { signature?: unknown }).signature !== "string"
  ) {
    return {
      valid: false,
      code: "MALFORMED_ENVELOPE",
      message: "Expected { payload, signature }.",
    };
  }

  const envelope = parsed as {
    payload: Record<string, unknown>;
    signature: string;
  };
  const keyId =
    typeof envelope.payload.keyId === "string" ? envelope.payload.keyId : "";
  const entry = keyring.keys[keyId];
  if (!entry) {
    return {
      valid: false,
      code: "UNKNOWN_KEY_ID",
      message: `Key ID "${keyId}" not found in keyring.`,
      payload: envelope.payload,
    };
  }

  if (entry.status === "revoked") {
    return {
      valid: false,
      code: "REVOKED_KEY_ID",
      message: `Key ID "${keyId}" is currently revoked.`,
      payload: envelope.payload,
    };
  }

  const jcs = canonicalize(envelope.payload);
  if (typeof jcs !== "string") {
    return {
      valid: false,
      code: "MALFORMED_PAYLOAD",
      message: "Payload could not be canonicalized.",
    };
  }

  const sigBuf = Buffer.from(envelope.signature, "base64url");
  const pubKey = createPublicKey({ key: entry.publicKey, format: "pem" });
  const sigOk =
    sigBuf.byteLength === 64 &&
    verify(null, Buffer.from(jcs, "utf8"), pubKey, sigBuf);

  if (!sigOk) {
    return {
      valid: false,
      code: "INVALID_SIGNATURE",
      message: "Signature verification failed (file modified or wrong key).",
      payload: envelope.payload,
    };
  }

  const expiresAt =
    typeof envelope.payload.expiresAt === "string"
      ? Date.parse(envelope.payload.expiresAt)
      : NaN;
  if (Number.isFinite(expiresAt) && Date.now() >= expiresAt) {
    return {
      valid: false,
      code: "LICENSE_EXPIRED",
      message: `Signature is authentic, but license expired at ${envelope.payload.expiresAt}.`,
      payload: envelope.payload,
    };
  }

  return {
    valid: true,
    code: "VALID",
    message: "Signature authentic and license is currently active.",
    payload: envelope.payload,
  };
}

function getRepoRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return existsSync(path.resolve(here, "../../tfrenzy_shield"))
    ? path.resolve(here, "../..")
    : path.resolve(here, "../../..");
}

function getDefaultSdkKeyringTargets(): string[] {
  const repoRoot = getRepoRoot();
  return [
    path.join(repoRoot, "tfrenzy_shield", "keyring.json"),
    path.join(repoRoot, "tfrenzy-shield-core", "keyring.json"),
  ];
}

function getDefaultPythonSdkSourceDir(): string {
  return path.join(getRepoRoot(), "tfrenzy_shield");
}

async function pickNativePath(mode: "folder" | "file"): Promise<string | null> {
  if (process.platform === "win32") {
    const baseLines = [
      "$ErrorActionPreference = 'Stop'",
      "Add-Type -AssemblyName System.Windows.Forms",
      "Add-Type -AssemblyName System.Drawing",
      "[System.Windows.Forms.Application]::EnableVisualStyles()",
      "$owner = New-Object System.Windows.Forms.Form",
      "$owner.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::None",
      "$owner.Size = New-Object System.Drawing.Size(1, 1)",
      "$owner.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen",
      "$owner.TopMost = $true",
      "$owner.ShowInTaskbar = $false",
      "$owner.Show()",
      "$owner.Activate()",
    ];
    const dlgLines =
      mode === "folder"
        ? [
            "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog",
            "$dlg.Description = 'Select your client project, models, or assets folder'",
            "$dlg.ShowNewFolderButton = $true",
            "if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dlg.SelectedPath) }",
          ]
        : [
            "$dlg = New-Object System.Windows.Forms.OpenFileDialog",
            "$dlg.Title = 'Select a model (.pt / .safetensors / .pkl), image, or raw file'",
            "$dlg.Filter = 'All Files (*.*)|*.*|Models (*.pt;*.pth;*.safetensors;*.pkl)|*.pt;*.pth;*.safetensors;*.pkl'",
            "if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) { [Console]::Out.Write($dlg.FileName) }",
          ];
    const psScript = [...baseLines, ...dlgLines, "$owner.Dispose()"].join("; ");

    const encoded = Buffer.from(psScript, "utf16le").toString("base64");
    const { stdout } = await execFileAsync(
      "powershell.exe",
      ["-NoProfile", "-STA", "-EncodedCommand", encoded],
      { windowsHide: true, timeout: 120_000 },
    );
    const picked = stdout.trim();
    return picked.length > 0 ? picked : null;
  }

  if (process.platform === "darwin") {
    const script =
      mode === "folder"
        ? 'POSIX path of (choose folder with prompt "Select folder")'
        : 'POSIX path of (choose file with prompt "Select file")';
    const { stdout } = await execFileAsync("osascript", ["-e", script]);
    return stdout.trim() || null;
  }

  const args =
    mode === "folder"
      ? ["--file-selection", "--directory"]
      : ["--file-selection"];
  const { stdout } = await execFileAsync("zenity", args);
  return stdout.trim() || null;
}

async function listLocalDirectory(dirInput?: string): Promise<{
  currentPath: string;
  parentPath: string | null;
  drives: string[];
  entries: Array<{ name: string; fullPath: string; isDirectory: boolean }>;
}> {
  const drives: string[] = [];
  if (process.platform === "win32") {
    for (let code = 65; code <= 90; code++) {
      const drv = `${String.fromCharCode(code)}:\\`;
      if (existsSync(drv)) {
        drives.push(drv);
      }
    }
  } else {
    drives.push("/");
  }

  const target =
    dirInput && dirInput.trim()
      ? path.resolve(dirInput.trim())
      : os.homedir();
  const dirents = await readdir(target, { withFileTypes: true });
  const entries = dirents
    .filter((d) => !d.name.startsWith("$") && d.name !== "System Volume Information")
    .map((d) => ({
      name: d.name,
      fullPath: path.join(target, d.name),
      isDirectory: d.isDirectory(),
    }))
    .sort((a, b) => {
      if (a.isDirectory !== b.isDirectory) return a.isDirectory ? -1 : 1;
      return a.name.localeCompare(b.name);
    });

  const parent = path.dirname(target);
  return {
    currentPath: target,
    parentPath: parent !== target ? parent : null,
    drives,
    entries,
  };
}

async function openNativeFolder(targetPath: string): Promise<void> {
  const resolved = path.resolve(targetPath);
  if (process.platform === "win32") {
    const child = spawn("explorer.exe", [resolved], {
      detached: true,
      stdio: "ignore",
    });
    child.unref();
    return;
  }
  const cmd = process.platform === "darwin" ? "open" : "xdg-open";
  const child = spawn(cmd, [resolved], { detached: true, stdio: "ignore" });
  child.unref();
}

async function syncKeyringToTargets(
  keyringPath: string,
  targets: string[],
): Promise<string[]> {
  const keyring = await readOrInitKeyring(keyringPath);
  const content = `${JSON.stringify(keyring, null, 2)}\n`;
  const synced: string[] = [];

  for (const target of targets) {
    const resolved = path.resolve(target);
    if (existsSync(path.dirname(resolved))) {
      await writeFile(resolved, content, "utf8");
      synced.push(resolved);
    }
  }
  return synced;
}

export function createVendorDesktopServer(
  paths: VendorAppPaths = getVendorAppPaths(),
  options: {
    sdkKeyringTargets?: string[];
    pythonSdkSourceDir?: string;
    pickPathFn?: (mode: "folder" | "file") => Promise<string | null>;
    openFolderFn?: (targetPath: string) => Promise<void>;
  } = {},
) {
  const htmlPath = resolveHtmlPath();
  const sdkTargets = options.sdkKeyringTargets ?? getDefaultSdkKeyringTargets();
  const pythonSdkDir = options.pythonSdkSourceDir ?? getDefaultPythonSdkSourceDir();
  const pickPath = options.pickPathFn ?? pickNativePath;
  const openFolder = options.openFolderFn ?? openNativeFolder;

  return http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const urlPath = reqUrl.pathname;
    const method = req.method ?? "GET";

    try {
      if (method === "GET" && urlPath === "/") {
        const html = await readFile(htmlPath, "utf8");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      if (method === "GET" && urlPath === "/api/state") {
        sendJson(res, 200, await getVendorState(paths));
        return;
      }

      if (method === "POST" && urlPath === "/api/keys/generate") {
        const body = await readJsonBody(req);
        const keyId =
          typeof body.keyId === "string" && body.keyId.trim()
            ? body.keyId.trim()
            : `tfrenzy-${new Date().toISOString().slice(0, 10)}`;
        const force = body.force === true;

        const created = await generateKeyForId(keyId, paths.keysDir, {
          keyringPath: paths.keyringPath,
          force,
        });
        const syncedTo = await syncKeyringToTargets(paths.keyringPath, sdkTargets);
        const state = await getVendorState(paths);
        sendJson(res, 200, {
          ok: true,
          keyId: created.keyId,
          fingerprint: created.fingerprint,
          syncedTo,
          state,
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/keys/status") {
        const body = await readJsonBody(req);
        const keyId = typeof body.keyId === "string" ? body.keyId.trim() : "";
        const status = body.status === "revoked" ? "revoked" : "active";
        if (!keyId) {
          sendJson(res, 400, { ok: false, error: "keyId is required." });
          return;
        }
        await setKeyStatusInKeyring(keyId, paths.keyringPath, status);
        const syncedTo = await syncKeyringToTargets(paths.keyringPath, sdkTargets);
        sendJson(res, 200, {
          ok: true,
          syncedTo,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/keys/delete") {
        const body = await readJsonBody(req);
        const keyId = typeof body.keyId === "string" ? body.keyId.trim() : "";
        if (!keyId) {
          sendJson(res, 400, { ok: false, error: "keyId is required." });
          return;
        }
        await deleteKeyFromStore(keyId, {
          keyringPath: paths.keyringPath,
          keysDir: paths.keysDir,
        });
        const syncedTo = await syncKeyringToTargets(paths.keyringPath, sdkTargets);
        sendJson(res, 200, {
          ok: true,
          syncedTo,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/keys/sync-sdks") {
        const syncedTo = await syncKeyringToTargets(paths.keyringPath, sdkTargets);
        sendJson(res, 200, { ok: true, syncedTo });
        return;
      }

      if (method === "POST" && urlPath === "/api/token/decode-request") {
        const body = await readJsonBody(req);
        const requestCode =
          typeof body.requestCode === "string" ? body.requestCode : "";
        const decoded = parseClientRequestCode(requestCode);
        const assetMap = await getProductAssetKeysMap(
          decoded.productId,
          paths.assetKeysPath,
        );
        sendJson(res, 200, {
          ok: true,
          request: decoded,
          assetKeyIds: assetMap ? Object.keys(assetMap) : [],
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/assets/init-key") {
        const body = await readJsonBody(req);
        const productId = typeof body.productId === "string" ? body.productId.trim() : "";
        const keyId = typeof body.keyId === "string" && body.keyId.trim() ? body.keyId.trim() : undefined;
        if (!productId) {
          sendJson(res, 400, { ok: false, error: "productId is required." });
          return;
        }
        const created = await ensureProductAssetKey(productId, paths.assetKeysPath, keyId);
        sendJson(res, 200, {
          ok: true,
          ...created,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/assets/rotate-key") {
        const body = await readJsonBody(req);
        const productId = typeof body.productId === "string" ? body.productId.trim() : "";
        const keyId = typeof body.keyId === "string" && body.keyId.trim() ? body.keyId.trim() : undefined;
        if (!productId) {
          sendJson(res, 400, { ok: false, error: "productId is required." });
          return;
        }
        const rotated = await rotateProductAssetKey(productId, paths.assetKeysPath, keyId);
        sendJson(res, 200, {
          ok: true,
          ...rotated,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/assets/delete-key") {
        const body = await readJsonBody(req);
        const productId = typeof body.productId === "string" ? body.productId.trim() : "";
        if (!productId) {
          sendJson(res, 400, { ok: false, error: "productId is required." });
          return;
        }
        await deleteProductAssetKeys(productId, paths.assetKeysPath);
        sendJson(res, 200, {
          ok: true,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/history/delete") {
        const body = await readJsonBody(req);
        const clearAll = body.clearAll === true;
        const targetId = typeof body.id === "string" ? body.id.trim() : "";
        const list = await readRegistry(paths);
        const next = clearAll ? [] : list.filter((item) => item.id !== targetId);
        await mkdir(path.dirname(paths.registryPath), { recursive: true });
        await writeFile(paths.registryPath, `${JSON.stringify(next, null, 2)}\n`, "utf8");
        sendJson(res, 200, {
          ok: true,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/system/pick-path") {
        const body = await readJsonBody(req);
        const mode = body.mode === "file" ? "file" : "folder";
        const picked = await pickPath(mode);
        sendJson(res, 200, {
          ok: true,
          canceled: picked === null,
          path: picked,
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/system/list-dir") {
        const body = await readJsonBody(req);
        const dirPath = typeof body.path === "string" ? body.path : undefined;
        const listed = await listLocalDirectory(dirPath);
        sendJson(res, 200, { ok: true, ...listed });
        return;
      }

      if (method === "POST" && urlPath === "/api/system/open-folder") {
        const body = await readJsonBody(req);
        const targetPath =
          typeof body.targetPath === "string" ? body.targetPath.trim() : "";
        if (!targetPath) {
          sendJson(res, 400, { ok: false, error: "targetPath is required." });
          return;
        }
        await openFolder(targetPath);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (method === "POST" && urlPath === "/api/assets/encrypt") {
        const body = await readJsonBody(req);
        const productId = typeof body.productId === "string" ? body.productId.trim() : "";
        const inputPath = typeof body.inputPath === "string" ? body.inputPath.trim() : "";
        const outputPath = typeof body.outputPath === "string" && body.outputPath.trim() ? body.outputPath.trim() : undefined;
        const keyId = typeof body.keyId === "string" && body.keyId.trim() ? body.keyId.trim() : undefined;
        const deleteSource = body.deleteSource === true;
        const skipSourceCode = body.skipSourceCode !== false;
        const copyShieldSdk = body.copyShieldSdk === true;
        if (!productId || !inputPath) {
          sendJson(res, 400, { ok: false, error: "productId and inputPath are required." });
          return;
        }
        const result = await encryptAssetsWithStore({
          productId,
          inputPath,
          storePath: paths.assetKeysPath,
          deleteSource,
          skipSourceCode,
          ...(outputPath !== undefined ? { outputPath } : {}),
          ...(keyId !== undefined ? { keyId } : {}),
        });
        let sdkCopy: { targetSdkDir: string; copiedFiles: string[] } | undefined;
        if (copyShieldSdk && existsSync(pythonSdkDir)) {
          sdkCopy = await copyPythonSdkToFolder({
            sourceSdkDir: pythonSdkDir,
            targetFolder: result.targetFolder,
            keyringPath: paths.keyringPath,
          });
        }
        sendJson(res, 200, {
          ok: true,
          result,
          ...(sdkCopy ? { sdkCopy } : {}),
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/token/issue") {
        const body = await readJsonBody(req);
        const requestCode =
          typeof body.requestCode === "string" ? body.requestCode.trim() : "";
        const actionMode =
          body.actionMode === "reset-password" || body.actionMode === "rotate-key"
            ? body.actionMode
            : "activate";
        const keyId = typeof body.keyId === "string" ? body.keyId.trim() : "";
        const clientLabel =
          typeof body.clientLabel === "string" && body.clientLabel.trim()
            ? body.clientLabel.trim()
            : "Client";

        if (!requestCode) {
          sendJson(res, 400, {
            ok: false,
            error: "Paste the Client Request Code (TFREQ1...) first.",
          });
          return;
        }
        if (!keyId) {
          sendJson(res, 400, {
            ok: false,
            error: "Select or create a signing key first.",
          });
          return;
        }

        const privPath = path.join(paths.keysDir, `${keyId}.private.pem`);
        let privPem: string;
        try {
          privPem = await readFile(privPath, "utf8");
        } catch {
          sendJson(res, 400, {
            ok: false,
            error: `Private key for "${keyId}" not found on vendor PC.`,
          });
          return;
        }

        const id = randomUUID().slice(0, 8);
        const nowIso = new Date().toISOString();

        if (actionMode === "reset-password") {
          const ttlMinutes =
            typeof body.ttlMinutes === "number" && body.ttlMinutes > 0
              ? body.ttlMinutes
              : 30;
          const { token, request, expiresAt } = issuePasswordResetToken(
            requestCode,
            { keyId, privateKeyPem: privPem, ttlMinutes, issuedAt: nowIso },
          );
          const entry: IssuedRegistryEntry = {
            id,
            mode: "TFRST2",
            clientLabel: clientLabel === "Client" ? request.installationId : clientLabel,
            productId: request.productId,
            installationId: request.installationId,
            keyId,
            issuedAt: nowIso,
            expiresAt,
            token,
          };
          await appendRegistry(paths, entry);
          sendJson(res, 200, {
            ok: true,
            token,
            entry,
            state: await getVendorState(paths),
          });
          return;
        }

        if (actionMode === "rotate-key") {
          const keyring = await readOrInitKeyring(paths.keyringPath);
          const { token, request, expiresAt } = issueKeyUpdateToken(
            requestCode,
            {
              keyId,
              privateKeyPem: privPem,
              updates: keyring.keys,
              issuedAt: nowIso,
            },
          );
          const entry: IssuedRegistryEntry = {
            id,
            mode: "TFKEY2",
            clientLabel: clientLabel === "Client" ? request.installationId : clientLabel,
            productId: request.productId,
            installationId: request.installationId,
            keyId,
            issuedAt: nowIso,
            expiresAt,
            token,
          };
          await appendRegistry(paths, entry);
          sendJson(res, 200, {
            ok: true,
            token,
            entry,
            state: await getVendorState(paths),
          });
          return;
        }

        // Default: encrypted+signed TFLIC2 activation token
        const days =
          typeof body.days === "number" && Number.isFinite(body.days) && body.days > 0
            ? body.days
            : 90;
        const expiresAt = new Date(
          Date.now() + days * 24 * 60 * 60 * 1000,
        ).toISOString();
        const productOverride =
          typeof body.productId === "string" && body.productId.trim()
            ? body.productId.trim()
            : undefined;
        const includeAssetKeys = body.includeAssetKeys !== false;
        const decodedPreview = parseClientRequestCode(requestCode);
        const targetProductId = productOverride ?? decodedPreview.productId;
        const assetKeys = includeAssetKeys
          ? await getProductAssetKeysMap(targetProductId, paths.assetKeysPath)
          : undefined;

        const { token, request } = issueActivationToken(requestCode, {
          keyId,
          privateKeyPem: privPem,
          expiresAt,
          ...(productOverride !== undefined ? { productId: productOverride } : {}),
          ...(assetKeys !== undefined ? { assetKeys } : {}),
          issuedAt: nowIso,
        });

        const includedAssetKeyIds = assetKeys ? Object.keys(assetKeys) : [];
        const entry: IssuedRegistryEntry = {
          id,
          mode: "TFLIC2",
          clientLabel: clientLabel === "Client" ? request.installationId : clientLabel,
          productId: productOverride ?? request.productId,
          installationId: request.installationId,
          keyId,
          issuedAt: nowIso,
          expiresAt,
          token,
          ...(includedAssetKeyIds.length > 0 ? { includedAssetKeyIds } : {}),
        };
        await appendRegistry(paths, entry);

        sendJson(res, 200, {
          ok: true,
          token,
          includedAssetKeyIds,
          entry,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "POST" && urlPath === "/api/license/issue") {
        const body = await readJsonBody(req);
        const installationId =
          typeof body.installationId === "string"
            ? body.installationId.trim()
            : "";
        const productId =
          typeof body.productId === "string" && body.productId.trim()
            ? body.productId.trim()
            : "tfrenzy-cv-app";
        const keyId =
          typeof body.keyId === "string" ? body.keyId.trim() : "";
        const clientLabel =
          typeof body.clientLabel === "string" && body.clientLabel.trim()
            ? body.clientLabel.trim()
            : installationId;

        if (!installationId) {
          sendJson(res, 400, {
            ok: false,
            error: "Client Installation ID is required.",
          });
          return;
        }
        if (!keyId) {
          sendJson(res, 400, {
            ok: false,
            error: "Please select or generate a signing key first.",
          });
          return;
        }

        const privPath = path.join(paths.keysDir, `${keyId}.private.pem`);
        let privPem: string;
        try {
          privPem = await readFile(privPath, "utf8");
        } catch {
          sendJson(res, 400, {
            ok: false,
            error: `Private key for "${keyId}" was not found on this vendor machine.`,
          });
          return;
        }

        let expiresAt: string;
        if (typeof body.expiresAt === "string" && body.expiresAt.trim()) {
          expiresAt = body.expiresAt.trim();
        } else {
          const days =
            typeof body.days === "number" &&
            Number.isFinite(body.days) &&
            body.days > 0
              ? body.days
              : 90;
          expiresAt = new Date(
            Date.now() + days * 24 * 60 * 60 * 1000,
          ).toISOString();
        }

        const doc = issueSignedLicense(
          {
            keyId,
            productId,
            installationId,
            expiresAt,
          },
          privPem,
        );

        const id = randomUUID().slice(0, 8);
        const safeProd = productId.replace(/[^a-zA-Z0-9._-]/g, "_");
        const outPath = path.join(paths.issuedDir, `${safeProd}-${id}-license.json`);
        await writeSignedLicenseFile(outPath, doc);

        const entry: IssuedRegistryEntry = {
          id,
          mode: "file",
          clientLabel,
          productId: doc.payload.productId,
          installationId: doc.payload.installationId,
          keyId: doc.payload.keyId,
          issuedAt: doc.payload.issuedAt,
          expiresAt: doc.payload.expiresAt,
          filePath: outPath,
        };
        await appendRegistry(paths, entry);

        sendJson(res, 200, {
          ok: true,
          entry,
          license: doc,
          state: await getVendorState(paths),
        });
        return;
      }

      if (method === "GET" && urlPath === "/api/download/keyring") {
        const keyring = await readOrInitKeyring(paths.keyringPath);
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": 'attachment; filename="keyring.json"',
          "Cache-Control": "no-store",
        });
        res.end(`${JSON.stringify(keyring, null, 2)}\n`);
        return;
      }

      if (method === "GET" && urlPath === "/api/download/license") {
        const id = reqUrl.searchParams.get("id") ?? "";
        const registry = await readRegistry(paths);
        const match = registry.find((item) => item.id === id);
        if (!match || !match.filePath) {
          sendJson(res, 404, { ok: false, error: "License file record not found." });
          return;
        }
        const raw = await readFile(match.filePath, "utf8");
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": 'attachment; filename="license.json"',
          "Cache-Control": "no-store",
        });
        res.end(raw);
        return;
      }

      if (method === "POST" && urlPath === "/api/license/verify-check") {
        const body = await readJsonBody(req);
        const licenseJson =
          typeof body.licenseJson === "string" ? body.licenseJson : "";
        const keyring = await readOrInitKeyring(paths.keyringPath);
        const result = verifyLicenseWithKeyring(licenseJson, keyring);
        sendJson(res, 200, { ok: true, result });
        return;
      }

      sendJson(res, 404, { ok: false, error: "Not found" });
    } catch (error) {
      sendJson(res, 500, {
        ok: false,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  });
}

function findDesktopBrowser(): string | null {
  if (process.platform === "win32") {
    const candidates = [
      path.join(
        process.env["ProgramFiles(x86)"] ?? "C:\\Program Files (x86)",
        "Microsoft\\Edge\\Application\\msedge.exe",
      ),
      path.join(
        process.env.ProgramFiles ?? "C:\\Program Files",
        "Microsoft\\Edge\\Application\\msedge.exe",
      ),
      path.join(
        process.env.ProgramFiles ?? "C:\\Program Files",
        "Google\\Chrome\\Application\\chrome.exe",
      ),
      path.join(
        process.env.LocalAppData ?? "",
        "Google\\Chrome\\Application\\chrome.exe",
      ),
    ];
    return candidates.find((p) => p && existsSync(p)) ?? null;
  }

  if (process.platform === "darwin") {
    const candidates = [
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ];
    return candidates.find((p) => existsSync(p)) ?? null;
  }

  return null;
}

function launchDesktopWindow(url: string, profileDir: string): boolean {
  const browser = findDesktopBrowser();
  if (!browser) {
    return false;
  }
  const child = spawn(
    browser,
    [
      `--app=${url}`,
      "--window-size=1280,860",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
    ],
    { detached: true, stdio: "ignore" },
  );
  child.unref();
  return true;
}

function isMain(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(entry);
  } catch {
    return false;
  }
}

if (isMain()) {
  const port = Number(process.env.PORT ?? DEFAULT_PORT);
  const noWindow = process.argv.includes("--no-window");
  const paths = getVendorAppPaths();
  const server = createVendorDesktopServer(paths);

  server.on("error", (err: NodeJS.ErrnoException) => {
    if (err.code === "EADDRINUSE" && port !== 0) {
      console.log(
        `Port ${port} is already in use; starting on an available port instead...`,
      );
      server.listen(0, "127.0.0.1");
      return;
    }
    throw err;
  });

  server.listen(port, "127.0.0.1", () => {
    const address = server.address();
    const actualPort =
      typeof address === "object" && address !== null ? address.port : port;
    const url = `http://127.0.0.1:${actualPort}`;
    const launched = noWindow
      ? false
      : launchDesktopWindow(url, path.join(paths.dataDir, "window-profile"));
    console.log("====================================================");
    console.log(" TFrenzy Shield — Vendor Desktop Application (v0.22)");
    console.log(` App URL  : ${url}`);
    console.log(` Data Dir : ${paths.dataDir}`);
    if (launched) {
      console.log(" Desktop application window opened.");
    } else if (!noWindow) {
      console.log(" Open the URL above in your browser.");
    }
    console.log(" Press Ctrl+C to stop.");
    console.log("====================================================");
  });
}
