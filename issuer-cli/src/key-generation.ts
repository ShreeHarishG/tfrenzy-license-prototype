import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
} from "node:crypto";
import { access, mkdir, readFile, unlink, writeFile } from "node:fs/promises";
import path from "node:path";

export interface KeyringEntry {
  publicKey: string;
  status: "active" | "revoked";
}

export interface KeyringDocument {
  keys: Record<string, KeyringEntry>;
}

export interface GeneratedKeyFiles {
  keyId: string;
  privateKeyPath: string;
  publicKeyPath: string;
  keyringPath: string;
  fingerprint: string;
}

function sanitizeKeyId(keyId: string): string {
  const cleaned = keyId.trim();
  if (!/^[a-zA-Z0-9._-]{2,64}$/.test(cleaned)) {
    throw new Error(
      "keyId must be 2-64 characters of letters, numbers, '.', '_', or '-'.",
    );
  }
  return cleaned;
}

async function fileExists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

export function computeSpkiFingerprint(publicKeyPem: string): string {
  const pub = createPublicKey({ key: publicKeyPem, format: "pem" });
  if (pub.type !== "public" || pub.asymmetricKeyType !== "ed25519") {
    throw new Error("Expected an Ed25519 SPKI public key.");
  }
  const der = pub.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

export function assertEd25519PrivateKeyPem(privateKeyPem: string) {
  const key = createPrivateKey({ key: privateKeyPem, format: "pem" });
  if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") {
    throw new Error("Expected an Ed25519 PKCS#8 private key.");
  }
  return key;
}

export async function readOrInitKeyring(
  keyringPath: string,
): Promise<KeyringDocument> {
  const resolved = path.resolve(keyringPath);
  if (!(await fileExists(resolved))) {
    return { keys: {} };
  }
  const parsed = JSON.parse(await readFile(resolved, "utf8")) as unknown;
  if (
    typeof parsed !== "object" ||
    parsed === null ||
    typeof (parsed as { keys?: unknown }).keys !== "object" ||
    (parsed as { keys?: unknown }).keys === null
  ) {
    throw new Error(`Invalid keyring JSON at ${resolved}`);
  }
  return parsed as KeyringDocument;
}

/**
 * Generates an Ed25519 key pair for a specific keyId, writes private/public PEM files,
 * and registers the public key in keyring.json (never writing private key into keyring.json).
 */
export async function generateKeyForId(
  keyIdInput: string,
  outDir: string,
  options: { keyringPath?: string; force?: boolean } = {},
): Promise<GeneratedKeyFiles> {
  const keyId = sanitizeKeyId(keyIdInput);
  const resolvedOutDir = path.resolve(outDir);
  const privateKeyPath = path.join(resolvedOutDir, `${keyId}.private.pem`);
  const publicKeyPath = path.join(resolvedOutDir, `${keyId}.public.pem`);
  const keyringPath = path.resolve(
    options.keyringPath ?? path.join(resolvedOutDir, "keyring.json"),
  );

  if (!options.force) {
    if (await fileExists(privateKeyPath)) {
      throw new Error(
        `Private key already exists at ${privateKeyPath}. Pass --force to overwrite.`,
      );
    }
    if (await fileExists(publicKeyPath)) {
      throw new Error(
        `Public key already exists at ${publicKeyPath}. Pass --force to overwrite.`,
      );
    }
  }

  const { publicKey, privateKey } = generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });

  await mkdir(resolvedOutDir, { recursive: true, mode: 0o700 });
  await mkdir(path.dirname(keyringPath), { recursive: true });

  await writeFile(privateKeyPath, privateKey, { encoding: "utf8", mode: 0o600 });
  await writeFile(publicKeyPath, publicKey, { encoding: "utf8", mode: 0o644 });

  const keyring = await readOrInitKeyring(keyringPath);
  keyring.keys[keyId] = { publicKey, status: "active" };
  await writeFile(keyringPath, `${JSON.stringify(keyring, null, 2)}\n`, "utf8");

  return {
    keyId,
    privateKeyPath,
    publicKeyPath,
    keyringPath,
    fingerprint: computeSpkiFingerprint(publicKey),
  };
}

/**
 * Sets an existing keyId's status ("active" or "revoked") inside keyring.json.
 */
export async function setKeyStatusInKeyring(
  keyIdInput: string,
  keyringPath: string,
  status: "active" | "revoked",
): Promise<string> {
  const keyId = sanitizeKeyId(keyIdInput);
  const resolved = path.resolve(keyringPath);
  const keyring = await readOrInitKeyring(resolved);
  const entry = keyring.keys[keyId];
  if (!entry) {
    throw new Error(`Key ID "${keyId}" not found in ${resolved}.`);
  }
  entry.status = status;
  await writeFile(resolved, `${JSON.stringify(keyring, null, 2)}\n`, "utf8");
  return resolved;
}

/**
 * Marks an existing keyId as revoked inside keyring.json.
 */
export async function revokeKeyInKeyring(
  keyIdInput: string,
  keyringPath: string,
): Promise<string> {
  return setKeyStatusInKeyring(keyIdInput, keyringPath, "revoked");
}

/**
 * Permanently deletes a keyId from keyring.json and removes its local PEM files if present.
 */
export async function deleteKeyFromStore(
  keyIdInput: string,
  options: { keyringPath: string; keysDir?: string },
): Promise<boolean> {
  const keyId = sanitizeKeyId(keyIdInput);
  const resolved = path.resolve(options.keyringPath);
  const keyring = await readOrInitKeyring(resolved);
  const existed = Boolean(keyring.keys[keyId]);
  delete keyring.keys[keyId];
  await writeFile(resolved, `${JSON.stringify(keyring, null, 2)}\n`, "utf8");

  if (options.keysDir) {
    const keysDir = path.resolve(options.keysDir);
    for (const fileName of [`${keyId}.private.pem`, `${keyId}.public.pem`]) {
      const target = path.join(keysDir, fileName);
      if (await fileExists(target)) {
        await unlink(target);
      }
    }
  }
  return existed;
}
