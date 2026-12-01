import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { getDefaultShieldDataDir } from "../device/device-identity.js";

export interface PasswordStateOptions {
  productId?: string;
  dataDir?: string;
  passwordStatePath?: string;
}

interface StoredPasswordRecord {
  algorithm: "scrypt";
  salt: string;
  hash: string;
  updatedAt: string;
}

export function getPasswordStatePath(
  options: PasswordStateOptions = {},
): string {
  if (options.passwordStatePath) {
    return path.resolve(options.passwordStatePath);
  }
  const baseDir = options.dataDir
    ? path.resolve(options.dataDir)
    : getDefaultShieldDataDir(options.productId);
  return path.join(baseDir, "password-state.json");
}

async function readPasswordRecord(
  filePath: string,
): Promise<StoredPasswordRecord | null> {
  try {
    const parsed = JSON.parse(await readFile(filePath, "utf8")) as Partial<StoredPasswordRecord>;
    if (
      parsed.algorithm === "scrypt" &&
      typeof parsed.salt === "string" &&
      typeof parsed.hash === "string"
    ) {
      return parsed as StoredPasswordRecord;
    }
    return null;
  } catch {
    return null;
  }
}

export async function hasAdminPassword(
  options: PasswordStateOptions = {},
): Promise<boolean> {
  const rec = await readPasswordRecord(getPasswordStatePath(options));
  return rec !== null;
}

export async function setAdminPassword(
  newPassword: string,
  options: PasswordStateOptions = {},
): Promise<void> {
  if (newPassword.length < 4) {
    throw new Error("Password must be at least 4 characters.");
  }
  const filePath = getPasswordStatePath(options);
  const salt = randomBytes(16).toString("hex");
  const derived = scryptSync(newPassword, salt, 32, { N: 16384, r: 8, p: 1 });
  const record: StoredPasswordRecord = {
    algorithm: "scrypt",
    salt,
    hash: derived.toString("hex"),
    updatedAt: new Date().toISOString(),
  };
  await mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
  await writeFile(filePath, `${JSON.stringify(record, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });
}

export async function verifyAdminPassword(
  candidate: string,
  options: PasswordStateOptions = {},
): Promise<boolean> {
  const rec = await readPasswordRecord(getPasswordStatePath(options));
  if (!rec) {
    return false;
  }
  const derived = scryptSync(candidate, rec.salt, 32, { N: 16384, r: 8, p: 1 });
  const stored = Buffer.from(rec.hash, "hex");
  if (derived.byteLength !== stored.byteLength) {
    return false;
  }
  return timingSafeEqual(derived, stored);
}
