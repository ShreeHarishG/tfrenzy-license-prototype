#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  generateKeyForId,
  readOrInitKeyring,
  revokeKeyInKeyring,
} from "./key-generation.js";
import {
  issueSignedLicense,
  writeSignedLicenseFile,
} from "./license-issuer.js";
import {
  issueActivationToken,
  issueKeyUpdateToken,
  issuePasswordResetToken,
} from "./token-issuer.js";

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => console.log(line),
  stderr: (line) => console.error(line),
};

function printUsage(io: CliIo): void {
  io.stdout(`TFrenzy Shield Issuer CLI (v0.22) — Vendor Private-Key Tool

Usage:
  shield-issuer <group> <command> [options]

Commands:
  keys generate         --key-id <id> [--out-dir <dir>] [--keyring <file>] [--force]
  keys revoke           --key-id <id> --keyring <file>

  license issue         --private-key <pem> --key-id <id> --product <id> --installation <id> (--expires <iso> | --days <n>) [--out <file>]
  license inspect       --license <file>

  token issue           --request <TFREQ1...> --private-key <pem> --key-id <id> (--expires <iso> | --days <n>) [--product <id>]
  token reset-password  --request <TFREQ1...> --private-key <pem> --key-id <id> [--ttl-minutes <n>]
  token rotate-key      --request <TFREQ1...> --private-key <pem> --key-id <id> --keyring <file> [--ttl-days <n>]`);
}

export async function runIssuerCli(
  argv: string[],
  io: CliIo = DEFAULT_IO,
): Promise<number> {
  if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h") {
    printUsage(io);
    return 0;
  }

  const [group, subcommand, ...rest] = argv;
  const topic = `${group ?? ""} ${subcommand ?? ""}`.trim();

  try {
    if (topic === "keys generate") {
      const { values } = parseArgs({
        args: rest,
        options: {
          "key-id": { type: "string" },
          "out-dir": { type: "string", default: "./keys" },
          keyring: { type: "string" },
          force: { type: "boolean", default: false },
        },
      });
      if (!values["key-id"]) {
        io.stderr("Error: --key-id <id> is required.");
        return 1;
      }
      const res = await generateKeyForId(values["key-id"], values["out-dir"], {
        ...(values.keyring !== undefined ? { keyringPath: values.keyring } : {}),
        force: values.force,
      });
      io.stdout(`Generated keyId "${res.keyId}":`);
      io.stdout(`  Private key (SECRET): ${res.privateKeyPath}`);
      io.stdout(`  Public key          : ${res.publicKeyPath}`);
      io.stdout(`  Keyring updated     : ${res.keyringPath}`);
      io.stdout(`  Fingerprint         : sha256:${res.fingerprint}`);
      return 0;
    }

    if (topic === "keys revoke") {
      const { values } = parseArgs({
        args: rest,
        options: {
          "key-id": { type: "string" },
          keyring: { type: "string" },
        },
      });
      if (!values["key-id"] || !values.keyring) {
        io.stderr("Error: --key-id <id> and --keyring <file> are required.");
        return 1;
      }
      const updated = await revokeKeyInKeyring(values["key-id"], values.keyring);
      io.stdout(`Revoked keyId "${values["key-id"]}" in ${updated}`);
      return 0;
    }

    if (topic === "license issue") {
      const { values } = parseArgs({
        args: rest,
        options: {
          "private-key": { type: "string" },
          "key-id": { type: "string" },
          product: { type: "string" },
          installation: { type: "string" },
          expires: { type: "string" },
          days: { type: "string" },
          issued: { type: "string" },
          out: { type: "string", default: "./license.json" },
        },
      });

      if (
        !values["private-key"] ||
        !values["key-id"] ||
        !values.product ||
        !values.installation
      ) {
        io.stderr(
          "Error: --private-key, --key-id, --product, and --installation are required.",
        );
        return 1;
      }

      if ((!values.expires && !values.days) || (values.expires && values.days)) {
        io.stderr("Error: provide exactly one of --expires <iso> or --days <n>.");
        return 1;
      }

      let expiresAt = values.expires;
      if (!expiresAt && values.days) {
        const d = Number(values.days);
        if (!Number.isFinite(d) || d <= 0) {
          io.stderr("Error: --days must be a positive number.");
          return 1;
        }
        expiresAt = new Date(Date.now() + d * 86400 * 1000).toISOString();
      }

      const privPem = await readFile(path.resolve(values["private-key"]), "utf8");
      const doc = issueSignedLicense(
        {
          keyId: values["key-id"],
          productId: values.product,
          installationId: values.installation,
          ...(values.issued !== undefined ? { issuedAt: values.issued } : {}),
          expiresAt: expiresAt!,
        },
        privPem,
      );

      const written = await writeSignedLicenseFile(values.out, doc);
      io.stdout(`Signed v2.0 license written to: ${written}`);
      io.stdout(`  keyId          : ${doc.payload.keyId}`);
      io.stdout(`  productId      : ${doc.payload.productId}`);
      io.stdout(`  installationId : ${doc.payload.installationId}`);
      io.stdout(`  expiresAt      : ${doc.payload.expiresAt}`);
      return 0;
    }

    if (topic === "license inspect") {
      const { values } = parseArgs({
        args: rest,
        options: {
          license: { type: "string" },
        },
      });
      if (!values.license) {
        io.stderr("Error: --license <file> is required.");
        return 1;
      }
      const raw = await readFile(path.resolve(values.license), "utf8");
      io.stdout(JSON.stringify(JSON.parse(raw), null, 2));
      return 0;
    }

    if (topic === "token issue") {
      const { values } = parseArgs({
        args: rest,
        options: {
          request: { type: "string" },
          "private-key": { type: "string" },
          "key-id": { type: "string" },
          expires: { type: "string" },
          days: { type: "string", default: "90" },
          product: { type: "string" },
        },
      });
      if (!values.request || !values["private-key"] || !values["key-id"]) {
        io.stderr("Error: --request, --private-key, and --key-id are required.");
        return 1;
      }
      const expiresAt =
        values.expires ??
        new Date(Date.now() + Number(values.days) * 86400 * 1000).toISOString();
      const privPem = await readFile(path.resolve(values["private-key"]), "utf8");
      const { token } = issueActivationToken(values.request, {
        keyId: values["key-id"],
        privateKeyPem: privPem,
        expiresAt,
        ...(values.product !== undefined ? { productId: values.product } : {}),
      });
      io.stdout(token);
      return 0;
    }

    if (topic === "token reset-password") {
      const { values } = parseArgs({
        args: rest,
        options: {
          request: { type: "string" },
          "private-key": { type: "string" },
          "key-id": { type: "string" },
          "ttl-minutes": { type: "string", default: "30" },
        },
      });
      if (!values.request || !values["private-key"] || !values["key-id"]) {
        io.stderr("Error: --request, --private-key, and --key-id are required.");
        return 1;
      }
      const privPem = await readFile(path.resolve(values["private-key"]), "utf8");
      const { token } = issuePasswordResetToken(values.request, {
        keyId: values["key-id"],
        privateKeyPem: privPem,
        ttlMinutes: Number(values["ttl-minutes"]),
      });
      io.stdout(token);
      return 0;
    }

    if (topic === "token rotate-key") {
      const { values } = parseArgs({
        args: rest,
        options: {
          request: { type: "string" },
          "private-key": { type: "string" },
          "key-id": { type: "string" },
          keyring: { type: "string" },
          "ttl-days": { type: "string", default: "7" },
        },
      });
      if (
        !values.request ||
        !values["private-key"] ||
        !values["key-id"] ||
        !values.keyring
      ) {
        io.stderr(
          "Error: --request, --private-key, --key-id, and --keyring are required.",
        );
        return 1;
      }
      const privPem = await readFile(path.resolve(values["private-key"]), "utf8");
      const keyring = await readOrInitKeyring(values.keyring);
      const { token } = issueKeyUpdateToken(values.request, {
        keyId: values["key-id"],
        privateKeyPem: privPem,
        updates: keyring.keys,
        ttlDays: Number(values["ttl-days"]),
      });
      io.stdout(token);
      return 0;
    }

    io.stderr(`Unknown command: ${argv.join(" ")}`);
    printUsage(io);
    return 1;
  } catch (error) {
    io.stderr(`Error: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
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
  const code = await runIssuerCli(process.argv.slice(2));
  process.exitCode = code;
}
