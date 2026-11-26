#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  computePublicKeyFingerprint,
  generateAndSaveKeyPair,
  parseEd25519PrivateKeyObject,
} from "../crypto/key-generation.js";
import { getOrCreateInstallationId } from "../device/device-identity.js";
import {
  generateSignedLicense,
  readLicenseFileText,
  writeLicenseFile,
} from "../license/license-generator.js";
import {
  LicenseTypeSchema,
  type LicenseType,
} from "../license/license-schema.js";
import {
  inspectLicenseJson,
  verifyLicenseFile,
} from "../license/license-validator.js";

interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => console.log(line),
  stderr: (line) => console.error(line),
};

function printRootUsage(io: CliIo): void {
  io.stdout(`TFrenzy Shield Core CLI (v0.1.0)

Usage:
  shield <group> <command> [options]

Commands:
  keys generate        Generate an Ed25519 signing key pair
  keys fingerprint     Print the SHA-256 fingerprint of a public key
  keys export-private  Explicitly print a private key (requires --confirm-export)

  device id            Show or initialize the local installation ID

  license create       Create and sign a license JSON file
  license inspect      Inspect a license payload (optionally verify signature)
  license verify       Verify a license against key, product, machine, and features

Run "shield <group> <command> --help" for command options.`);
}

function printCommandHelp(topic: string, io: CliIo): void {
  switch (topic) {
    case "keys generate":
      io.stdout(`Usage: shield keys generate [--out-dir <dir>] [--force]

Options:
  --out-dir <dir>   Output directory for public.pem and private.pem (default: ./keys)
  --force           Overwrite existing key files if present`);
      return;
    case "keys fingerprint":
      io.stdout(`Usage: shield keys fingerprint --key <public.pem>

Options:
  --key <path>      Path to Ed25519 public key PEM file`);
      return;
    case "keys export-private":
      io.stdout(`Usage: shield keys export-private --key <private.pem> --confirm-export

Options:
  --key <path>      Path to Ed25519 private key PEM file
  --confirm-export  Required explicit confirmation before printing private key material`);
      return;
    case "device id":
      io.stdout(`Usage: shield device id [--product <id>] [--data-dir <dir>]

Options:
  --product <id>    Product namespace for default app-data directory (default: default-app)
  --data-dir <dir>  Explicit data directory to read/store installation-id`);
      return;
    case "license create":
      io.stdout(`Usage: shield license create --private-key <path> --product <id> --customer <id> --machine <id> (--expires <iso> | --days <n>) [options]

Required:
  --private-key <path>       Path to Ed25519 private key PEM
  --product <id>             Product identifier
  --customer <id>            Customer identifier
  --machine <id>             Target machine or installation ID
  --expires <iso>            UTC ISO-8601 expiration timestamp (e.g. 2027-12-31T23:59:59Z)
  --days <number>            Alternative to --expires: expire N days from now

Optional:
  --type <type>              trial | standard | enterprise (default: standard)
  --features <list>          Comma-separated feature names (e.g. core,analytics,export)
  --max-activations <n>      Positive integer (default: 1)
  --license-id <id>          Custom license ID (default: generated lic_<uuid>)
  --out <path>               Output license JSON path (default: ./license.json)`);
      return;
    case "license inspect":
      io.stdout(`Usage: shield license inspect --license <path> [--public-key <path>] [--json]

Options:
  --license <path>           Path to license JSON file
  --public-key <path>        Optional public key PEM to also verify signature
  --json                     Output JSON`);
      return;
    case "license verify":
      io.stdout(`Usage: shield license verify --license <path> --public-key <path> --product <id> [options]

Required:
  --license <path>           Path to license JSON file
  --public-key <path>        Path to Ed25519 public key PEM
  --product <id>             Expected product ID

Optional:
  --machine <id>             Expected machine/installation ID (defaults to local installation ID)
  --data-dir <dir>           Data directory for local installation ID lookup
  --features <list>          Comma-separated required features
  --json                     Output structured JSON verification result`);
      return;
    default:
      printRootUsage(io);
  }
}

function parseFeatureList(raw: string | undefined): string[] {
  if (!raw) {
    return [];
  }
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

async function handleKeysGenerate(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      "out-dir": { type: "string", default: "./keys" },
      force: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("keys generate", io);
    return 0;
  }

  const result = await generateAndSaveKeyPair(values["out-dir"], {
    force: values.force,
  });

  io.stdout("Generated Ed25519 key pair:");
  io.stdout(`  Public key : ${result.publicKeyPath}`);
  io.stdout(`  Private key: ${result.privateKeyPath} (keep secret; never ship to clients)`);
  io.stdout(`  Fingerprint: sha256:${result.keyFingerprint}`);
  return 0;
}

async function handleKeysFingerprint(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      key: { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("keys fingerprint", io);
    return 0;
  }

  if (!values.key) {
    io.stderr("Error: --key <public.pem> is required.");
    return 1;
  }

  const pem = await readFile(path.resolve(values.key), "utf8");
  const fingerprint = computePublicKeyFingerprint(pem);
  io.stdout(`sha256:${fingerprint}`);
  return 0;
}

async function handleKeysExportPrivate(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      key: { type: "string" },
      "confirm-export": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("keys export-private", io);
    return 0;
  }

  if (!values.key) {
    io.stderr("Error: --key <private.pem> is required.");
    return 1;
  }

  if (!values["confirm-export"]) {
    io.stderr(
      "Refusing to print private key material without --confirm-export.",
    );
    return 1;
  }

  const pem = await readFile(path.resolve(values.key), "utf8");
  parseEd25519PrivateKeyObject(pem);
  io.stdout(pem.trimEnd());
  return 0;
}

async function handleDeviceId(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      product: { type: "string", default: "default-app" },
      "data-dir": { type: "string" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("device id", io);
    return 0;
  }

  const identity = await getOrCreateInstallationId({
    productId: values.product,
    ...(values["data-dir"] !== undefined ? { dataDir: values["data-dir"] } : {}),
  });

  io.stdout(`Installation ID : ${identity.installationId}`);
  io.stdout(`Stored at       : ${identity.filePath}`);
  io.stdout(`Status          : ${identity.created ? "created" : "existing"}`);
  return 0;
}

async function handleLicenseCreate(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      "private-key": { type: "string" },
      product: { type: "string" },
      customer: { type: "string" },
      machine: { type: "string" },
      expires: { type: "string" },
      days: { type: "string" },
      type: { type: "string", default: "standard" },
      features: { type: "string" },
      "max-activations": { type: "string", default: "1" },
      "license-id": { type: "string" },
      out: { type: "string", default: "./license.json" },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("license create", io);
    return 0;
  }

  if (!values["private-key"] || !values.product || !values.customer || !values.machine) {
    io.stderr(
      "Error: --private-key, --product, --customer, and --machine are required.",
    );
    printCommandHelp("license create", io);
    return 1;
  }

  if (!values.expires && !values.days) {
    io.stderr("Error: specify either --expires <iso> or --days <number>.");
    return 1;
  }

  if (values.expires && values.days) {
    io.stderr("Error: use either --expires or --days, not both.");
    return 1;
  }

  let expiresAt = values.expires;
  if (!expiresAt && values.days) {
    const daysNum = Number(values.days);
    if (!Number.isFinite(daysNum) || daysNum <= 0) {
      io.stderr("Error: --days must be a positive number.");
      return 1;
    }
    expiresAt = new Date(Date.now() + daysNum * 24 * 60 * 60 * 1000).toISOString();
  }

  const parsedType = LicenseTypeSchema.safeParse(values.type);
  if (!parsedType.success) {
    io.stderr("Error: --type must be one of: trial, standard, enterprise.");
    return 1;
  }
  const licenseType: LicenseType = parsedType.data;

  const maxActivations = Number(values["max-activations"]);
  if (!Number.isInteger(maxActivations) || maxActivations < 1) {
    io.stderr("Error: --max-activations must be a positive integer.");
    return 1;
  }

  const privateKeyPem = await readFile(path.resolve(values["private-key"]), "utf8");
  const { payload, envelope } = generateSignedLicense(
    {
      ...(values["license-id"] ? { licenseId: values["license-id"] } : {}),
      productId: values.product,
      customerId: values.customer,
      licenseType,
      expiresAt: expiresAt!,
      machineId: values.machine,
      enabledFeatures: parseFeatureList(values.features),
      maximumActivations: maxActivations,
    },
    privateKeyPem,
  );

  const writtenPath = await writeLicenseFile(values.out, envelope);
  io.stdout(`Signed license written to: ${writtenPath}`);
  io.stdout(`  License ID : ${payload.licenseId}`);
  io.stdout(`  Product    : ${payload.productId}`);
  io.stdout(`  Customer   : ${payload.customerId}`);
  io.stdout(`  Type       : ${payload.licenseType}`);
  io.stdout(`  Machine ID : ${payload.machineId}`);
  io.stdout(`  Expires At : ${payload.expiresAt}`);
  io.stdout(
    `  Features   : ${payload.enabledFeatures.length > 0 ? payload.enabledFeatures.join(", ") : "(none)"}`,
  );
  return 0;
}

async function handleLicenseInspect(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      license: { type: "string" },
      "public-key": { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("license inspect", io);
    return 0;
  }

  if (!values.license) {
    io.stderr("Error: --license <path> is required.");
    return 1;
  }

  const rawText = await readLicenseFileText(values.license);
  const publicKeyPem = values["public-key"]
    ? await readFile(path.resolve(values["public-key"]), "utf8")
    : undefined;

  const inspection = inspectLicenseJson(rawText, publicKeyPem);

  if (values.json) {
    io.stdout(JSON.stringify(inspection, null, 2));
    return inspection.signatureVerified && inspection.signatureValid === false ? 1 : 0;
  }

  io.stdout(`Format             : ${inspection.envelope.format}`);
  io.stdout(`Signature Algorithm: ${inspection.envelope.signatureAlgorithm}`);
  io.stdout(
    `Signature Verified : ${
      inspection.signatureVerified
        ? inspection.signatureValid
          ? "YES (VALID)"
          : "YES (INVALID)"
        : "NO (no public key provided)"
    }`,
  );
  io.stdout(`Schema Valid       : ${inspection.schemaValid ? "YES" : "NO"}`);
  for (const warning of inspection.warnings) {
    io.stdout(`Warning            : ${warning}`);
  }
  io.stdout("Payload:");
  io.stdout(JSON.stringify(inspection.rawPayload, null, 2));

  return inspection.signatureVerified && inspection.signatureValid === false ? 1 : 0;
}

async function handleLicenseVerify(args: string[], io: CliIo): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      license: { type: "string" },
      "public-key": { type: "string" },
      product: { type: "string" },
      machine: { type: "string" },
      "data-dir": { type: "string" },
      features: { type: "string" },
      json: { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });

  if (values.help) {
    printCommandHelp("license verify", io);
    return 0;
  }

  if (!values.license || !values["public-key"] || !values.product) {
    io.stderr("Error: --license, --public-key, and --product are required.");
    printCommandHelp("license verify", io);
    return 1;
  }

  let publicKeyPem: string | undefined;
  try {
    publicKeyPem = await readFile(path.resolve(values["public-key"]), "utf8");
  } catch {
    publicKeyPem = undefined;
  }

  const machineId =
    values.machine ??
    (
      await getOrCreateInstallationId({
        productId: values.product,
        ...(values["data-dir"] !== undefined
          ? { dataDir: values["data-dir"] }
          : {}),
      })
    ).installationId;

  const result = await verifyLicenseFile(values.license, {
    publicKeyPem,
    expectedProductId: values.product,
    expectedMachineId: machineId,
    requiredFeatures: parseFeatureList(values.features),
  });

  if (values.json) {
    io.stdout(JSON.stringify(result, null, 2));
  } else if (result.valid) {
    io.stdout(`VALID (${result.code}): ${result.message}`);
    io.stdout(`  License ID : ${result.license.licenseId}`);
    io.stdout(`  Product    : ${result.license.productId}`);
    io.stdout(`  Customer   : ${result.license.customerId}`);
    io.stdout(`  Machine ID : ${result.license.machineId}`);
    io.stdout(`  Expires At : ${result.license.expiresAt}`);
    io.stdout(
      `  Features   : ${result.license.enabledFeatures.join(", ") || "(none)"}`,
    );
  } else {
    io.stderr(`INVALID (${result.code}): ${result.message}`);
  }

  return result.valid ? 0 : 1;
}

/**
 * Executes the Shield CLI with the provided argv (excluding node & script path).
 */
export async function runCli(
  argv: string[],
  io: CliIo = DEFAULT_IO,
): Promise<number> {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    printRootUsage(io);
    return 0;
  }

  const [group, subcommand, ...rest] = argv;
  const topic = `${group ?? ""} ${subcommand ?? ""}`.trim();

  try {
    switch (topic) {
      case "keys generate":
        return await handleKeysGenerate(rest, io);
      case "keys fingerprint":
        return await handleKeysFingerprint(rest, io);
      case "keys export-private":
        return await handleKeysExportPrivate(rest, io);
      case "device id":
        return await handleDeviceId(rest, io);
      case "license create":
        return await handleLicenseCreate(rest, io);
      case "license inspect":
        return await handleLicenseInspect(rest, io);
      case "license verify":
        return await handleLicenseVerify(rest, io);
      default:
        io.stderr(`Unknown command: ${argv.join(" ")}`);
        printRootUsage(io);
        return 1;
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`Error: ${message}`);
    return 1;
  }
}

function isExecutedAsMain(): boolean {
  const entry = process.argv[1];
  if (!entry) {
    return false;
  }
  try {
    const currentFile = realpathSync(fileURLToPath(import.meta.url));
    const entryFile = realpathSync(entry);
    return currentFile === entryFile;
  } catch {
    return false;
  }
}

if (isExecutedAsMain()) {
  const exitCode = await runCli(process.argv.slice(2));
  process.exitCode = exitCode;
}

