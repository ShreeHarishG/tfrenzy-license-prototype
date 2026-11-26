import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { access, mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

export interface Ed25519KeyPair {
  publicKeyPem: string;
  privateKeyPem: string;
  keyFingerprint: string;
}

export interface SaveKeyPairOptions {
  force?: boolean;
  publicKeyFilename?: string;
  privateKeyFilename?: string;
}

export interface SavedKeyPairResult {
  publicKeyPath: string;
  privateKeyPath: string;
  keyFingerprint: string;
}

/**
 * Validates and parses an Ed25519 SPKI public key PEM string.
 */
export function parseEd25519PublicKeyObject(publicKeyPem: string): KeyObject {
  const key = createPublicKey({ key: publicKeyPem, format: "pem" });
  if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `Expected an Ed25519 public key, received ${key.type}/${key.asymmetricKeyType ?? "unknown"}`,
    );
  }
  return key;
}

/**
 * Validates and parses an Ed25519 PKCS#8 private key PEM string.
 */
export function parseEd25519PrivateKeyObject(privateKeyPem: string): KeyObject {
  const key = createPrivateKey({ key: privateKeyPem, format: "pem" });
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new Error(
      `Expected an Ed25519 private key, received ${key.type}/${key.asymmetricKeyType ?? "unknown"}`,
    );
  }
  return key;
}

/**
 * Computes a deterministic SHA-256 fingerprint over the DER-encoded SPKI public key.
 */
export function computePublicKeyFingerprint(publicKeyPem: string): string {
  const key = parseEd25519PublicKeyObject(publicKeyPem);
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

/**
 * Generates an Ed25519 signing key pair in PEM format (SPKI public, PKCS#8 private).
 */
export function generateEd25519KeyPair(): Ed25519KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: {
      type: "spki",
      format: "pem",
    },
    privateKeyEncoding: {
      type: "pkcs8",
      format: "pem",
    },
  });

  return {
    publicKeyPem: publicKey,
    privateKeyPem: privateKey,
    keyFingerprint: computePublicKeyFingerprint(publicKey),
  };
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

/**
 * Generates and persists an Ed25519 key pair to a directory.
 * Refuses to overwrite existing key files unless `force` is true.
 */
export async function generateAndSaveKeyPair(
  outDir: string,
  options: SaveKeyPairOptions = {},
): Promise<SavedKeyPairResult> {
  const resolvedDir = path.resolve(outDir);
  const publicKeyPath = path.join(
    resolvedDir,
    options.publicKeyFilename ?? "public.pem",
  );
  const privateKeyPath = path.join(
    resolvedDir,
    options.privateKeyFilename ?? "private.pem",
  );

  if (!options.force) {
    if (await fileExists(privateKeyPath)) {
      throw new Error(
        `Private key already exists at ${privateKeyPath}. Pass force=true (--force) to overwrite.`,
      );
    }
    if (await fileExists(publicKeyPath)) {
      throw new Error(
        `Public key already exists at ${publicKeyPath}. Pass force=true (--force) to overwrite.`,
      );
    }
  }

  const keyPair = generateEd25519KeyPair();
  await mkdir(resolvedDir, { recursive: true, mode: 0o700 });

  await writeFile(privateKeyPath, keyPair.privateKeyPem, {
    encoding: "utf8",
    mode: 0o600,
  });
  await writeFile(publicKeyPath, keyPair.publicKeyPem, {
    encoding: "utf8",
    mode: 0o644,
  });

  return {
    publicKeyPath,
    privateKeyPath,
    keyFingerprint: keyPair.keyFingerprint,
  };
}

