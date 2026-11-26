import { spawn } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  computePublicKeyFingerprint,
  encodeBase64Url,
  generateAndSaveKeyPair,
  generateSignedLicense,
  getOrCreateInstallationId,
  inspectLicenseJson,
  ShieldClient,
  type LicenseType,
  writeLicenseFile,
} from "../../src/index.js";

const DEFAULT_PORT = 4173;
const MAX_BODY_BYTES = 1024 * 1024;

export interface DemoUiPaths {
  rootDir: string;
  keysDir: string;
  machineADir: string;
  machineBDir: string;
  licensePath: string;
}

export function getDemoUiPaths(baseDir = path.resolve(".shield-demo/ui")): DemoUiPaths {
  return {
    rootDir: baseDir,
    keysDir: path.join(baseDir, "issuer-keys"),
    machineADir: path.join(baseDir, "machine-a-data"),
    machineBDir: path.join(baseDir, "machine-b-data"),
    licensePath: path.join(baseDir, "current-license.json"),
  };
}

function sendJson(res: ServerResponse, statusCode: number, data: unknown): void {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    totalBytes += buf.byteLength;
    if (totalBytes > MAX_BODY_BYTES) {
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

async function fileExistsText(filePath: string): Promise<string | null> {
  try {
    return await readFile(filePath, "utf8");
  } catch {
    return null;
  }
}

async function getStateSnapshot(paths: DemoUiPaths) {
  await mkdir(paths.rootDir, { recursive: true });
  const pubPem = await fileExistsText(path.join(paths.keysDir, "public.pem"));
  const privExists = (await fileExistsText(path.join(paths.keysDir, "private.pem"))) !== null;

  const machineA = await getOrCreateInstallationId({
    productId: "tfrenzy-demo-app",
    dataDir: paths.machineADir,
  });
  const machineB = await getOrCreateInstallationId({
    productId: "tfrenzy-demo-app",
    dataDir: paths.machineBDir,
  });

  const currentLicenseRaw = await fileExistsText(paths.licensePath);
  let licensePreview: unknown = null;
  if (currentLicenseRaw) {
    try {
      const inspected = inspectLicenseJson(
        currentLicenseRaw,
        pubPem ?? undefined,
      );
      licensePreview = {
        envelope: inspected.envelope,
        decodedPayload: inspected.rawPayload,
        signatureValid: inspected.signatureValid,
      };
    } catch {
      licensePreview = { rawText: currentLicenseRaw, parseError: true };
    }
  }

  return {
    keysReady: Boolean(pubPem && privExists),
    publicKeyFingerprint: pubPem ? computePublicKeyFingerprint(pubPem) : null,
    publicKeyPreview: pubPem ? pubPem.trim() : null,
    privateKeyNote: privExists
      ? "Stored safely on Vendor/Issuer side only (never sent to browser or client app)"
      : null,
    machines: {
      A: machineA.installationId,
      B: machineB.installationId,
    },
    currentLicense: licensePreview,
  };
}

function resolveHtmlPath(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const localCandidate = path.join(here, "index.html");
  if (existsSync(localCandidate)) {
    return localCandidate;
  }
  const sourceCandidate = path.resolve(
    here,
    "../../../examples/visual-demo-ui/index.html",
  );
  if (existsSync(sourceCandidate)) {
    return sourceCandidate;
  }
  return path.resolve("examples/visual-demo-ui/index.html");
}

export function createDemoUiServer(paths: DemoUiPaths = getDemoUiPaths()) {
  const htmlPath = resolveHtmlPath();

  return http.createServer(async (req, res) => {
    const urlPath = (req.url ?? "/").split("?")[0] ?? "/";
    const method = req.method ?? "GET";

    try {
      if (method === "GET" && urlPath === "/") {
        const html = await readFile(htmlPath, "utf8");
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(html);
        return;
      }

      if (method === "GET" && urlPath === "/api/state") {
        const state = await getStateSnapshot(paths);
        sendJson(res, 200, state);
        return;
      }

      if (method === "POST" && urlPath === "/api/keys/generate") {
        await generateAndSaveKeyPair(paths.keysDir, { force: true });
        const state = await getStateSnapshot(paths);
        sendJson(res, 200, { ok: true, state });
        return;
      }

      if (method === "POST" && urlPath === "/api/machines/reset") {
        const body = await readJsonBody(req);
        const which = body.machine === "B" ? "B" : "A";
        const targetDir = which === "A" ? paths.machineADir : paths.machineBDir;
        await rm(path.join(targetDir, "installation-id"), { force: true });
        const state = await getStateSnapshot(paths);
        sendJson(res, 200, { ok: true, state });
        return;
      }

      if (method === "POST" && urlPath === "/api/license/issue") {
        const privPem = await fileExistsText(path.join(paths.keysDir, "private.pem"));
        if (!privPem) {
          sendJson(res, 400, {
            ok: false,
            error: "Generate TFrenzy signing keys first (Step 1).",
          });
          return;
        }

        const body = await readJsonBody(req);
        const productId =
          typeof body.productId === "string" && body.productId.trim()
            ? body.productId.trim()
            : "tfrenzy-demo-app";
        const customerId =
          typeof body.customerId === "string" && body.customerId.trim()
            ? body.customerId.trim()
            : "cust_acme_corp";
        const machineChoice = body.machine === "B" ? "B" : "A";
        const machineIdentity = await getOrCreateInstallationId({
          productId,
          dataDir: machineChoice === "A" ? paths.machineADir : paths.machineBDir,
        });
        const machineId =
          typeof body.customMachineId === "string" && body.customMachineId.trim()
            ? body.customMachineId.trim()
            : machineIdentity.installationId;

        const licenseType: LicenseType =
          body.licenseType === "trial" ||
          body.licenseType === "standard" ||
          body.licenseType === "enterprise"
            ? body.licenseType
            : "enterprise";

        const expiredMode = body.expired === true;
        const days =
          typeof body.days === "number" && Number.isFinite(body.days) && body.days > 0
            ? body.days
            : 90;

        const issuedAt = expiredMode
          ? "2024-01-01T00:00:00.000Z"
          : new Date().toISOString();
        const expiresAt = expiredMode
          ? "2024-02-01T00:00:00.000Z"
          : new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();

        const enabledFeatures = Array.isArray(body.features)
          ? body.features.filter((item): item is string => typeof item === "string")
          : ["core", "analytics"];

        const { envelope } = generateSignedLicense(
          {
            productId,
            customerId,
            licenseType,
            issuedAt,
            expiresAt,
            machineId,
            enabledFeatures,
            maximumActivations: 1,
          },
          privPem,
        );

        await writeLicenseFile(paths.licensePath, envelope);
        const state = await getStateSnapshot(paths);
        sendJson(res, 200, { ok: true, state });
        return;
      }

      if (method === "POST" && urlPath === "/api/license/tamper") {
        const raw = await fileExistsText(paths.licensePath);
        if (!raw) {
          sendJson(res, 400, {
            ok: false,
            error: "Issue a license first before simulating tampering.",
          });
          return;
        }
        const envelope = JSON.parse(raw) as Record<string, string>;
        const payload = JSON.parse(
          Buffer.from(envelope.payloadBytes ?? "", "base64url").toString("utf8"),
        ) as Record<string, unknown>;
        payload.customerId = "cust_hacked_free_forever";
        payload.expiresAt = "2099-12-31T23:59:59.000Z";
        payload.enabledFeatures = ["core", "analytics", "ai-export"];

        const tampered = {
          ...envelope,
          payloadBytes: encodeBase64Url(Buffer.from(JSON.stringify(payload), "utf8")),
        };
        await writeFile(
          paths.licensePath,
          `${JSON.stringify(tampered, null, 2)}\n`,
          "utf8",
        );
        const state = await getStateSnapshot(paths);
        sendJson(res, 200, { ok: true, state });
        return;
      }

      if (method === "POST" && urlPath === "/api/app/verify") {
        const pubPem = await fileExistsText(path.join(paths.keysDir, "public.pem"));
        const body = await readJsonBody(req);
        const runOnMachine = body.machine === "B" ? "B" : "A";
        const expectedProductId =
          typeof body.productId === "string" && body.productId.trim()
            ? body.productId.trim()
            : "tfrenzy-demo-app";
        const requiredFeatures = Array.isArray(body.requiredFeatures)
          ? body.requiredFeatures.filter(
              (item): item is string => typeof item === "string" && item.trim().length > 0,
            )
          : ["core"];

        const dataDir =
          runOnMachine === "A" ? paths.machineADir : paths.machineBDir;

        const shield = new ShieldClient({
          productId: expectedProductId,
          ...(pubPem !== null ? { publicKey: pubPem } : {}),
          licensePath: paths.licensePath,
          installationDataDir: dataDir,
          requiredFeatures,
        });

        const result = await shield.verifyLicense();
        const machineIdUsed = await shield.getInstallationId();
        sendJson(res, 200, {
          ok: true,
          machineUsed: runOnMachine,
          machineIdUsed,
          expectedProductId,
          requiredFeatures,
          verification: result,
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: "Not found" });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      sendJson(res, 500, { ok: false, error: message });
    }
  });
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

function findAppModeBrowser(): string | null {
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

function launchDesktopAppWindow(url: string, profileDir: string): boolean {
  const browserBin = findAppModeBrowser();
  if (!browserBin) {
    return false;
  }

  const child = spawn(
    browserBin,
    [
      `--app=${url}`,
      "--window-size=1360,860",
      `--user-data-dir=${profileDir}`,
      "--no-first-run",
      "--no-default-browser-check",
    ],
    {
      detached: true,
      stdio: "ignore",
    },
  );
  child.unref();
  return true;
}

if (isMain()) {
  const port = Number(process.env.PORT ?? DEFAULT_PORT);
  const noWindow = process.argv.includes("--no-window");
  const server = createDemoUiServer();
  server.listen(port, "127.0.0.1", () => {
    const url = `http://127.0.0.1:${port}`;
    const launched = noWindow
      ? false
      : launchDesktopAppWindow(url, path.resolve(".shield-demo/app-window-profile"));

    console.log("====================================================");
    console.log(" TFrenzy Shield Core — Standalone Desktop App Demo");
    console.log(` App URL: ${url}`);
    if (launched) {
      console.log(" Desktop app window launched (no browser URL bar/tabs).");
    } else if (!noWindow) {
      console.log(" Open the URL above in your browser if window did not open.");
    }
    console.log(" Press Ctrl+C in this terminal to stop the app.");
    console.log("====================================================");
  });
}
