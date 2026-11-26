import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  encodeBase64Url,
  generateAndSaveKeyPair,
  generateSignedLicense,
  getOrCreateInstallationId,
  writeLicenseFile,
} from "../../src/index.js";

const DEMO_ROOT = path.resolve(".shield-demo");
const ISSUER_KEYS_DIR = path.join(DEMO_ROOT, "issuer-keys");
const CLIENT_APP_DIR = path.join(DEMO_ROOT, "client-app");
const CLIENT_DATA_DIR = path.join(DEMO_ROOT, "client-data");
const LICENSES_DIR = path.join(DEMO_ROOT, "licenses");

const PRODUCT_ID = "tfrenzy-demo-app";
const CUSTOMER_ID = "cust_acme_corp";

async function main(): Promise<void> {
  await mkdir(CLIENT_APP_DIR, { recursive: true });
  await mkdir(LICENSES_DIR, { recursive: true });

  // 1. Generate development signing key pair in issuer directory (overwrite for repeatable demo).
  const keyResult = await generateAndSaveKeyPair(ISSUER_KEYS_DIR, {
    force: true,
  });
  const privateKeyPem = await readFile(keyResult.privateKeyPath, "utf8");
  const publicKeyPem = await readFile(keyResult.publicKeyPath, "utf8");

  // 2. Ship ONLY the public key to the client directory. Never copy private.pem.
  const clientPublicKeyPath = path.join(CLIENT_APP_DIR, "public.pem");
  await writeFile(clientPublicKeyPath, publicKeyPem, "utf8");

  // 3. Resolve the demo client's local installation ID.
  const installation = await getOrCreateInstallationId({
    productId: PRODUCT_ID,
    dataDir: CLIENT_DATA_DIR,
  });

  const futureExpiry = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString();

  // 4. Issue valid license with "core" and "analytics" features.
  const valid = generateSignedLicense(
    {
      productId: PRODUCT_ID,
      customerId: CUSTOMER_ID,
      licenseType: "enterprise",
      expiresAt: futureExpiry,
      machineId: installation.installationId,
      enabledFeatures: ["core", "analytics"],
      maximumActivations: 1,
    },
    privateKeyPem,
  );
  await writeLicenseFile(path.join(LICENSES_DIR, "valid-license.json"), valid.envelope);

  // 5. Create tampered license by altering payloadBytes after signing.
  const decodedPayload = JSON.parse(
    Buffer.from(valid.envelope.payloadBytes, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
  decodedPayload.customerId = "cust_tampered_attacker";
  decodedPayload.enabledFeatures = ["core", "analytics", "ai-export"];
  const tamperedEnvelope = {
    ...valid.envelope,
    payloadBytes: encodeBase64Url(
      Buffer.from(JSON.stringify(decodedPayload), "utf8"),
    ),
  };
  await writeLicenseFile(
    path.join(LICENSES_DIR, "tampered-license.json"),
    tamperedEnvelope,
  );

  // 6. Issue expired license.
  const expired = generateSignedLicense(
    {
      productId: PRODUCT_ID,
      customerId: CUSTOMER_ID,
      licenseType: "trial",
      issuedAt: "2024-01-01T00:00:00.000Z",
      expiresAt: "2024-02-01T00:00:00.000Z",
      machineId: installation.installationId,
      enabledFeatures: ["core", "analytics"],
    },
    privateKeyPem,
  );
  await writeLicenseFile(
    path.join(LICENSES_DIR, "expired-license.json"),
    expired.envelope,
  );

  // 7. Issue license for a different product.
  const wrongProduct = generateSignedLicense(
    {
      productId: "tfrenzy-other-product",
      customerId: CUSTOMER_ID,
      licenseType: "standard",
      expiresAt: futureExpiry,
      machineId: installation.installationId,
      enabledFeatures: ["core", "analytics"],
    },
    privateKeyPem,
  );
  await writeLicenseFile(
    path.join(LICENSES_DIR, "wrong-product-license.json"),
    wrongProduct.envelope,
  );

  // 8. Issue license bound to another installation ID.
  const wrongMachine = generateSignedLicense(
    {
      productId: PRODUCT_ID,
      customerId: CUSTOMER_ID,
      licenseType: "standard",
      expiresAt: futureExpiry,
      machineId: "inst_00000000-0000-4000-8000-000000000999",
      enabledFeatures: ["core", "analytics"],
    },
    privateKeyPem,
  );
  await writeLicenseFile(
    path.join(LICENSES_DIR, "wrong-machine-license.json"),
    wrongMachine.envelope,
  );

  // 9. Issue valid license missing the "analytics" and "ai-export" features.
  const basicFeatures = generateSignedLicense(
    {
      productId: PRODUCT_ID,
      customerId: CUSTOMER_ID,
      licenseType: "trial",
      expiresAt: futureExpiry,
      machineId: installation.installationId,
      enabledFeatures: ["core"],
    },
    privateKeyPem,
  );
  await writeLicenseFile(
    path.join(LICENSES_DIR, "basic-features-license.json"),
    basicFeatures.envelope,
  );

  console.log("Demo artifacts generated successfully:");
  console.log(`  Issuer keys       : ${ISSUER_KEYS_DIR}`);
  console.log(`  Client public key : ${clientPublicKeyPath}`);
  console.log(`  Client install ID : ${installation.installationId}`);
  console.log(`  Licenses dir      : ${LICENSES_DIR}`);
}

await main();

