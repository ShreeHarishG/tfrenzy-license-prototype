import { existsSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { ShieldClient } from "@tfrenzy/shield-core";
import { createClientUiServer, launchClientWindow } from "./client-ui.js";

export interface DemoAppOptions {
  productId?: string;
  keyringPath?: string;
  licensePath?: string;
  dataDir?: string;
  showId?: boolean;
  requestCodeAction?: "activate" | "reset-password" | "rotate-key";
  activateToken?: string;
  resetToken?: string;
  newPassword?: string;
  ui?: boolean;
  uiPort?: number;
}

export async function runProtectedDemoApp(
  options: DemoAppOptions,
): Promise<number> {
  const productId = options.productId ?? "tfrenzy-demo-app";

  const shield = new ShieldClient({
    productId,
    ...(options.keyringPath !== undefined
      ? { keyringPath: options.keyringPath }
      : {}),
    ...(options.licensePath !== undefined
      ? { licensePath: options.licensePath }
      : {}),
    ...(options.dataDir !== undefined
      ? { installationDataDir: options.dataDir }
      : {}),
  });

  if (options.ui) {
    const server = createClientUiServer(shield);
    const port = options.uiPort ?? 4181;
    await new Promise<void>((resolve) => {
      server.listen(port, "127.0.0.1", () => resolve());
    });
    const url = `http://127.0.0.1:${port}`;
    launchClientWindow(url, shield.getDataDir());
    console.log(`Client Activation UI running at ${url}`);
    return 0;
  }

  const installationId = await shield.getInstallationId();
  if (options.showId) {
    console.log(`Installation ID: ${installationId}`);
    return 0;
  }

  if (options.requestCodeAction) {
    console.log(await shield.createRequestCode(options.requestCodeAction));
    return 0;
  }

  if (options.activateToken) {
    const res = await shield.activateWithToken(options.activateToken);
    if (!res.valid) {
      console.error(`[ACTIVATION FAILED] ${res.code}: ${res.message}`);
      return 1;
    }
    console.log(`[ACTIVATED] Token saved for ${res.license.productId}.`);
    return 0;
  }

  if (options.resetToken) {
    if (!options.newPassword) {
      console.error("Error: --new-password is required with --reset-password.");
      return 1;
    }
    const res = await shield.resetPasswordWithToken(
      options.resetToken,
      options.newPassword,
    );
    if (!res.ok) {
      console.error(`[RESET FAILED] ${res.code}: ${res.message}`);
      return 1;
    }
    console.log("[PASSWORD RESET] Admin password updated.");
    return 0;
  }

  const startup = await shield.verifyLicense();
  if (!startup.valid) {
    console.error(`[STARTUP BLOCKED] ${startup.code}: ${startup.message}`);
    return 1;
  }

  console.log("[STARTUP ALLOWED] Protected Demo App initialized.");
  console.log(`  Product         : ${startup.license.productId}`);
  console.log(`  Key ID          : ${startup.license.keyId}`);
  console.log(`  Installation ID : ${startup.license.installationId}`);
  console.log(`  Expires At      : ${startup.license.expiresAt}`);

  return 0;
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
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      product: { type: "string", default: "tfrenzy-demo-app" },
      keyring: { type: "string" },
      license: { type: "string" },
      "data-dir": { type: "string" },
      "show-id": { type: "boolean", default: false },
      "request-code": { type: "string" },
      activate: { type: "string" },
      "reset-password": { type: "string" },
      "new-password": { type: "string" },
      ui: { type: "boolean", default: false },
      port: { type: "string" },
    },
  });

  const reqAction =
    values["request-code"] === "activate" ||
    values["request-code"] === "reset-password" ||
    values["request-code"] === "rotate-key"
      ? values["request-code"]
      : undefined;

  const resolvedKeyring =
    values.keyring ??
    (existsSync("./keyring.json") ? "./keyring.json" : undefined);

  const code = await runProtectedDemoApp({
    productId: values.product,
    ...(resolvedKeyring !== undefined ? { keyringPath: resolvedKeyring } : {}),
    ...(values.license !== undefined ? { licensePath: values.license } : {}),
    ...(values["data-dir"] !== undefined ? { dataDir: values["data-dir"] } : {}),
    showId: values["show-id"],
    ...(reqAction !== undefined ? { requestCodeAction: reqAction } : {}),
    ...(values.activate !== undefined ? { activateToken: values.activate } : {}),
    ...(values["reset-password"] !== undefined
      ? { resetToken: values["reset-password"] }
      : {}),
    ...(values["new-password"] !== undefined
      ? { newPassword: values["new-password"] }
      : {}),
    ui: values.ui,
    ...(values.port !== undefined ? { uiPort: Number(values.port) } : {}),
  });
  process.exitCode = code;
}
