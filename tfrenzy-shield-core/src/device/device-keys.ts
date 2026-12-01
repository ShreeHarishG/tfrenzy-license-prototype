import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { decodeBase64UrlStrict } from "../crypto/canonicalize.js";
import { getDefaultShieldDataDir } from "./device-identity.js";

// Fixed ASN.1 DER prefixes for 32-byte raw X25519 keys
const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from(
  "302e020100300506032b656e04220420",
  "hex",
);

export interface DeviceKeyPair {
  publicKeyB64: string;
  privateKeyB64: string;
  filePath: string;
}

export interface DeviceKeyOptions {
  productId?: string;
  dataDir?: string;
  deviceKeyPath?: string;
}

export function getDeviceKeyPath(options: DeviceKeyOptions = {}): string {
  if (options.deviceKeyPath) {
    return path.resolve(options.deviceKeyPath);
  }
  const baseDir = options.dataDir
    ? path.resolve(options.dataDir)
    : getDefaultShieldDataDir(options.productId);
  return path.join(baseDir, "device-key.json");
}

export function x25519PublicKeyFromRawB64(rawB64: string): KeyObject {
  const raw = decodeBase64UrlStrict(rawB64);
  if (!raw || raw.byteLength !== 32) {
    throw new Error("Invalid X25519 raw public key length.");
  }
  return createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

export function x25519PrivateKeyFromRawB64(rawB64: string): KeyObject {
  const raw = decodeBase64UrlStrict(rawB64);
  if (!raw || raw.byteLength !== 32) {
    throw new Error("Invalid X25519 raw private key length.");
  }
  return createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw]),
    format: "der",
    type: "pkcs8",
  });
}

/**
 * Loads or generates a persistent X25519 device key pair for encrypted v0.22 token exchange.
 */
export async function getOrCreateDeviceKeyPair(
  options: DeviceKeyOptions = {},
): Promise<DeviceKeyPair> {
  const filePath = getDeviceKeyPath(options);

  try {
    const raw = JSON.parse(await readFile(filePath, "utf8")) as {
      publicKeyB64?: unknown;
      privateKeyB64?: unknown;
    };
    if (
      typeof raw.publicKeyB64 === "string" &&
      typeof raw.privateKeyB64 === "string"
    ) {
      x25519PublicKeyFromRawB64(raw.publicKeyB64);
      x25519PrivateKeyFromRawB64(raw.privateKeyB64);
      return {
        publicKeyB64: raw.publicKeyB64,
        privateKeyB64: raw.privateKeyB64,
        filePath,
      };
    }
  } catch {
    // Generate fresh pair below
  }

  const { publicKey, privateKey } = generateKeyPairSync("x25519");
  const spki = publicKey.export({ type: "spki", format: "der" });
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });

  const publicKeyB64 = spki.subarray(spki.byteLength - 32).toString("base64url");
  const privateKeyB64 = pkcs8
    .subarray(pkcs8.byteLength - 32)
    .toString("base64url");

  await mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
  await writeFile(
    filePath,
    `${JSON.stringify({ publicKeyB64, privateKeyB64 }, null, 2)}\n`,
    { encoding: "utf8", mode: 0o600 },
  );

  return { publicKeyB64, privateKeyB64, filePath };
}
