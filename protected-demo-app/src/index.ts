import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { ShieldClient } from "@tfrenzy/shield-core";

export interface DemoAppOptions {
  productId?: string;
  keyringPath: string;
  licensePath: string;
  dataDir?: string;
  feature?: string;
  showId?: boolean;
}

export async function runProtectedDemoApp(
  options: DemoAppOptions,
): Promise<number> {
  const productId = options.productId ?? "tfrenzy-demo-app";

  const shield = new ShieldClient({
    productId,
    keyringPath: options.keyringPath,
    licensePath: options.licensePath,
    ...(options.dataDir !== undefined
      ? { installationDataDir: options.dataDir }
      : {}),
    requiredFeatures: ["core"],
  });

  const installationId = await shield.getInstallationId();
  if (options.showId) {
    console.log(`Installation ID: ${installationId}`);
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
  console.log(`  Features        : ${startup.license.features.join(", ")}`);

  if (options.feature) {
    const featResult = await shield.checkFeature(options.feature);
    if (!featResult.valid) {
      console.error(
        `[FEATURE BLOCKED] "${options.feature}" denied (${featResult.code}): ${featResult.message}`,
      );
      return 2;
    }
    console.log(
      `[FEATURE ALLOWED] Running protected module "${options.feature}".`,
    );
  }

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
      keyring: { type: "string", default: "./keyring.json" },
      license: { type: "string", default: "./license.json" },
      "data-dir": { type: "string" },
      feature: { type: "string" },
      "show-id": { type: "boolean", default: false },
    },
  });

  const code = await runProtectedDemoApp({
    productId: values.product,
    keyringPath: values.keyring,
    licensePath: values.license,
    ...(values["data-dir"] !== undefined ? { dataDir: values["data-dir"] } : {}),
    ...(values.feature !== undefined ? { feature: values.feature } : {}),
    showId: values["show-id"],
  });
  process.exitCode = code;
}
