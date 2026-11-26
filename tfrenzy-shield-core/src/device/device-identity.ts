import { randomUUID } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

const INSTALLATION_ID_PATTERN = /^inst_[a-f0-9-]{16,64}$/i;

export interface DeviceIdentityOptions {
  /**
   * Application/product identifier used to namespace the default data directory.
   */
  productId?: string;
  /**
   * Optional explicit directory to store the installation ID file.
   * Useful for isolated testing and multi-installation demos.
   */
  dataDir?: string;
  /**
   * Optional explicit file path for the installation ID.
   */
  installationIdPath?: string;
}

export interface InstallationIdentity {
  installationId: string;
  filePath: string;
  created: boolean;
}

function sanitizeSegment(segment: string): string {
  const cleaned = segment.trim().replace(/[^a-zA-Z0-9._-]/g, "_");
  return cleaned.length > 0 ? cleaned : "default-app";
}

/**
 * Resolves a platform-appropriate application data directory without collecting
 * personal or sensitive hardware information.
 */
export function getDefaultShieldDataDir(productId = "default-app"): string {
  const envOverride = process.env.TFRENZY_SHIELD_DATA_DIR;
  const appSegment = sanitizeSegment(productId);

  if (envOverride && envOverride.trim().length > 0) {
    return path.join(path.resolve(envOverride), appSegment);
  }

  const platform = process.platform;
  const home = os.homedir();

  if (platform === "win32") {
    const localAppData =
      process.env.LOCALAPPDATA || path.join(home, "AppData", "Local");
    return path.join(localAppData, "tfrenzy-shield", appSegment);
  }

  if (platform === "darwin") {
    return path.join(
      home,
      "Library",
      "Application Support",
      "tfrenzy-shield",
      appSegment,
    );
  }

  const xdgDataHome =
    process.env.XDG_DATA_HOME || path.join(home, ".local", "share");
  return path.join(xdgDataHome, "tfrenzy-shield", appSegment);
}

/**
 * Returns the file path where the local installation ID is persisted.
 */
export function getInstallationIdPath(options: DeviceIdentityOptions = {}): string {
  if (options.installationIdPath) {
    return path.resolve(options.installationIdPath);
  }

  const baseDir = options.dataDir
    ? path.resolve(options.dataDir)
    : getDefaultShieldDataDir(options.productId);

  return path.join(baseDir, "installation-id");
}

/**
 * Reads an existing installation ID from disk if present and syntactically valid.
 */
export async function readInstallationId(
  options: DeviceIdentityOptions = {},
): Promise<string | null> {
  const filePath = getInstallationIdPath(options);
  try {
    const raw = (await readFile(filePath, "utf8")).trim();
    if (INSTALLATION_ID_PATTERN.test(raw)) {
      return raw;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Generates a new random installation identifier.
 * Security note: This is a soft installation identity for POC binding, not an
 * unclonable hardware token.
 */
export function generateInstallationId(): string {
  return `inst_${randomUUID()}`;
}

/**
 * Retrieves the existing installation ID or generates and persists a new one.
 */
export async function getOrCreateInstallationId(
  options: DeviceIdentityOptions = {},
): Promise<InstallationIdentity> {
  const filePath = getInstallationIdPath(options);
  const existing = await readInstallationId(options);

  if (existing) {
    return {
      installationId: existing,
      filePath,
      created: false,
    };
  }

  const installationId = generateInstallationId();
  await mkdir(path.dirname(filePath), { recursive: true, mode: 0o700 });
  await writeFile(filePath, `${installationId}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });

  return {
    installationId,
    filePath,
    created: true,
  };
}

