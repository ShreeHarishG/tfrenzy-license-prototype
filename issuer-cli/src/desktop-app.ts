import { spawn } from "node:child_process";
import { createPublicKey, randomUUID, verify } from "node:crypto";
import { existsSync, realpathSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import canonicalize from "canonicalize";
import {
  computeSpkiFingerprint,
  generateKeyForId,
  readOrInitKeyring,
  setKeyStatusInKeyring,
} from "./key-generation.js";
import {
  issueSignedLicense,
  writeSignedLicenseFile,
} from "./license-issuer.js";

const DEFAULT_PORT = 4180;
const MAX_BODY_BYTES = 1024 * 1024;

export interface VendorAppPaths {
  dataDir: string;
  keysDir: string;
  keyringPath: string;
  issuedDir: string;
  registryPath: string;
}

export interface IssuedRegistryEntry {
  id: string;
  clientLabel: string;
  productId: string;
  installationId: string;
  keyId: string;
  features: string[];
  issuedAt: string;
  expiresAt: string;
  filePath: string;
}

export function getVendorAppPaths(
  baseDir = path.resolve("vendor-data"),
): VendorAppPaths {
  const resolved = path.resolve(baseDir);
  return {
    dataDir: resolved,
    keysDir: path.join(resolved, "keys"),
    keyringPath: path.join(resolved, "keys", "keyring.json"),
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

  return {
    dataDir: paths.dataDir,
    keyringPath: paths.keyringPath,
    keys,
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

export function createVendorDesktopServer(
  paths: VendorAppPaths = getVendorAppPaths(),
) {
  const htmlPath = resolveHtmlPath();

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
        const state = await getVendorState(paths);
        sendJson(res, 200, {
          ok: true,
          keyId: created.keyId,
          fingerprint: created.fingerprint,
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
        sendJson(res, 200, { ok: true, state: await getVendorState(paths) });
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

        const features = Array.isArray(body.features)
          ? body.features.filter(
              (f): f is string => typeof f === "string" && f.trim().length > 0,
            )
          : ["core"];

        const doc = issueSignedLicense(
          {
            keyId,
            productId,
            installationId,
            expiresAt,
            features,
          },
          privPem,
        );

        const id = randomUUID().slice(0, 8);
        const safeProd = productId.replace(/[^a-zA-Z0-9._-]/g, "_");
        const outPath = path.join(paths.issuedDir, `${safeProd}-${id}-license.json`);
        await writeSignedLicenseFile(outPath, doc);

        const entry: IssuedRegistryEntry = {
          id,
          clientLabel,
          productId: doc.payload.productId,
          installationId: doc.payload.installationId,
          keyId: doc.payload.keyId,
          features: doc.payload.features,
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
        if (!match) {
          sendJson(res, 404, { ok: false, error: "License record not found." });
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
      "--window-size=1260,840",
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

  server.listen(port, "127.0.0.1", () => {
    const url = `http://127.0.0.1:${port}`;
    const launched = noWindow
      ? false
      : launchDesktopWindow(url, path.join(paths.dataDir, "window-profile"));
    console.log("====================================================");
    console.log(" TFrenzy Shield — Vendor Desktop Application");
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
