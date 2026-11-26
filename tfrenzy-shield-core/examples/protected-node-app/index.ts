import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { ShieldClient } from "../../src/index.js";

const PRODUCT_ID = "tfrenzy-demo-app";

export interface ProtectedAppArgs {
  licensePath: string;
  publicKeyPath: string;
  dataDir: string;
  feature?: string;
}

/**
 * Sample protected Node.js application that verifies a TFrenzy Shield license
 * before executing core or gated features.
 */
export async function runProtectedApp(args: ProtectedAppArgs): Promise<number> {
  let publicKeyPem = "";
  try {
    publicKeyPem = await readFile(path.resolve(args.publicKeyPath), "utf8");
  } catch {
    console.error(
      `[BLOCKED] Could not load public verification key at ${args.publicKeyPath}`,
    );
    return 1;
  }

  const shield = new ShieldClient({
    productId: PRODUCT_ID,
    publicKey: publicKeyPem,
    licensePath: args.licensePath,
    installationDataDir: args.dataDir,
    requiredFeatures: ["core"],
  });

  const startupResult = await shield.verifyLicense();

  if (!startupResult.valid) {
    console.error(`[STARTUP REJECTED] Code: ${startupResult.code}`);
    console.error(`  Reason: ${startupResult.message}`);
    return 1;
  }

  const { license } = startupResult;
  console.log("[STARTUP ALLOWED] TFrenzy Protected Demo App started.");
  console.log(`  Product     : ${license.productId}`);
  console.log(`  Customer    : ${license.customerId}`);
  console.log(`  License ID  : ${license.licenseId}`);
  console.log(`  Type        : ${license.licenseType}`);
  console.log(`  Machine ID  : ${license.machineId}`);
  console.log(`  Expires At  : ${license.expiresAt}`);
  console.log(`  Features    : ${license.enabledFeatures.join(", ")}`);

  if (args.feature) {
    const featureCheck = await shield.checkFeature(args.feature);
    if (!featureCheck.valid) {
      console.error(
        `[FEATURE BLOCKED] Feature "${args.feature}" denied (${featureCheck.code}): ${featureCheck.message}`,
      );
      return 2;
    }

    console.log(
      `[FEATURE ALLOWED] Executing protected "${args.feature}" module for ${license.customerId}.`,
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
    return (
      realpathSync(fileURLToPath(import.meta.url)) === realpathSync(entry)
    );
  } catch {
    return false;
  }
}

if (isMain()) {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      license: {
        type: "string",
        default: ".shield-demo/licenses/valid-license.json",
      },
      "public-key": {
        type: "string",
        default: ".shield-demo/client-app/public.pem",
      },
      "data-dir": {
        type: "string",
        default: ".shield-demo/client-data",
      },
      feature: { type: "string" },
    },
  });

  const code = await runProtectedApp({
    licensePath: values.license,
    publicKeyPath: values["public-key"],
    dataDir: values["data-dir"],
    ...(values.feature !== undefined ? { feature: values.feature } : {}),
  });
  process.exitCode = code;
}
