import { existsSync } from "node:fs";
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  decryptAssetBuffer,
  decryptAssetFileToBuffer,
  type EncryptedAssetHeader,
} from "../assets/asset-cipher.js";
import {
  encodeRequestCode,
  verifyAndDecryptResponseToken,
} from "../crypto/token-codec.js";
import type { TrustedKeyring } from "../crypto/verification.js";
import {
  getDefaultShieldDataDir,
  getOrCreateInstallationId,
} from "../device/device-identity.js";
import { getOrCreateDeviceKeyPair } from "../device/device-keys.js";
import { ShieldError, type ShieldFailureCode } from "../license/license-errors.js";
import {
  KeyringFileSchema,
  KeyUpdateTokenPayloadSchema,
  ResetTokenPayloadSchema,
  TOKEN_SCHEMA_VERSION,
} from "../license/license-schema.js";
import {
  verifyActivationToken,
  verifyLicenseFile,
  verifyLicenseJson,
  type LicenseVerificationResult,
  type LicenseVerificationSuccess,
} from "../license/license-validator.js";
import {
  consumePendingChallenge,
  issuePendingChallenge,
  type ChallengeAction,
} from "../state/challenge-state.js";
import {
  hasAdminPassword,
  setAdminPassword,
  verifyAdminPassword,
} from "../state/password-state.js";

export interface ShieldClientOptions {
  productId: string;
  keyring?: TrustedKeyring;
  keyringPath?: string;
  licensePath?: string;
  licenseJson?: string;
  licenseTokenPath?: string;
  installationId?: string;
  installationDataDir?: string;
  clockStatePath?: string;
  enforceClockRollback?: boolean;
  clockRollbackToleranceMs?: number;
  clockSkewMs?: number;
  now?: () => Date;
}

export interface VerifyCallOptions {
  now?: Date;
}

async function fileExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Client-side SDK for verifying TFrenzy Shield v2.0 / v2.2 licenses and
 * Hikvision-style challenge/response activation, password reset, and key updates.
 */
export class ShieldClient {
  private readonly productId: string;
  private readonly keyring: TrustedKeyring | undefined;
  private readonly keyringPath: string | undefined;
  private readonly licensePath: string | undefined;
  private readonly licenseJson: string | undefined;
  private readonly explicitLicenseTokenPath: string | undefined;
  private readonly explicitInstallationId: string | undefined;
  private readonly installationDataDir: string | undefined;
  private readonly clockStatePath: string | undefined;
  private readonly enforceClockRollback: boolean;
  private readonly clockRollbackToleranceMs: number | undefined;
  private readonly clockSkewMs: number | undefined;
  private readonly nowProvider: () => Date;

  constructor(options: ShieldClientOptions) {
    if (!options.productId || options.productId.trim().length === 0) {
      throw new Error("ShieldClient requires a non-empty productId.");
    }

    this.productId = options.productId.trim();
    this.keyring = options.keyring;
    this.keyringPath = options.keyringPath;
    this.licensePath = options.licensePath;
    this.licenseJson = options.licenseJson;
    this.explicitLicenseTokenPath = options.licenseTokenPath;
    this.explicitInstallationId = options.installationId;
    this.installationDataDir = options.installationDataDir;
    this.clockStatePath = options.clockStatePath;
    this.enforceClockRollback = options.enforceClockRollback ?? true;
    this.clockRollbackToleranceMs = options.clockRollbackToleranceMs;
    this.clockSkewMs = options.clockSkewMs;
    this.nowProvider = options.now ?? (() => new Date());
  }

  public getDataDir(): string {
    return this.installationDataDir
      ? path.resolve(this.installationDataDir)
      : getDefaultShieldDataDir(this.productId);
  }

  public getLicenseTokenPath(): string {
    if (this.explicitLicenseTokenPath) {
      return path.resolve(this.explicitLicenseTokenPath);
    }
    return path.join(this.getDataDir(), "license.token");
  }

  public getLocalKeyringPath(): string {
    return path.join(this.getDataDir(), "keyring.json");
  }

  private getBundledKeyringPath(): string | null {
    const here = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(here, "../../keyring.json"),
      path.resolve(here, "../../../keyring.json"),
    ];
    return candidates.find((p) => existsSync(p)) ?? null;
  }

  public async getInstallationId(): Promise<string> {
    if (this.explicitInstallationId !== undefined) {
      return this.explicitInstallationId;
    }

    const identity = await getOrCreateInstallationId({
      productId: this.productId,
      dataDir: this.getDataDir(),
    });
    return identity.installationId;
  }

  /**
   * Generates a Hikvision-style copyable Request Code (TFREQ1...) bound to this
   * installation's X25519 public key and a single-use challenge nonce.
   */
  public async createRequestCode(
    action: ChallengeAction = "activate",
  ): Promise<string> {
    const dataDir = this.getDataDir();
    const installationId = await this.getInstallationId();
    const deviceKeys = await getOrCreateDeviceKeyPair({
      productId: this.productId,
      dataDir,
    });
    const challenge = await issuePendingChallenge(
      action,
      { productId: this.productId, dataDir },
      this.nowProvider(),
    );

    return encodeRequestCode({
      v: TOKEN_SCHEMA_VERSION,
      action,
      productId: this.productId,
      installationId,
      devicePublicKey: deviceKeys.publicKeyB64,
      challengeNonce: challenge.nonce,
      createdAt: challenge.createdAt,
    });
  }

  /**
   * Verifies and activates a compact v0.22 encrypted+signed token (TFLIC2...).
   * Saves the verified token locally so future app startups work offline automatically.
   */
  public async activateWithToken(
    tokenString: string,
    options: { save?: boolean; now?: Date } = {},
  ): Promise<LicenseVerificationResult> {
    const now = options.now ?? this.nowProvider();
    const checkedAt = now.toISOString();
    const resolvedKeyring = await this.resolveKeyring();
    if (!resolvedKeyring.ok) {
      return {
        valid: false,
        code: "MISSING_KEYRING",
        message: resolvedKeyring.message,
        checkedAt,
      };
    }

    const dataDir = this.getDataDir();
    const installationId = await this.getInstallationId();
    const deviceKeys = await getOrCreateDeviceKeyPair({
      productId: this.productId,
      dataDir,
    });

    const result = await verifyActivationToken(tokenString, {
      keyring: resolvedKeyring.keyring,
      expectedProductId: this.productId,
      expectedInstallationId: installationId,
      devicePrivateKeyB64: deviceKeys.privateKeyB64,
      now,
      enforceClockRollback: this.enforceClockRollback,
      clockState: {
        productId: this.productId,
        dataDir,
        ...(this.clockStatePath !== undefined
          ? { clockStatePath: this.clockStatePath }
          : {}),
        ...(this.clockRollbackToleranceMs !== undefined
          ? { toleranceMs: this.clockRollbackToleranceMs }
          : {}),
      },
      ...(this.clockSkewMs !== undefined ? { clockSkewMs: this.clockSkewMs } : {}),
    });

    if (result.valid && options.save !== false) {
      const tokenPath = this.getLicenseTokenPath();
      await mkdir(path.dirname(tokenPath), { recursive: true, mode: 0o700 });
      await writeFile(tokenPath, `${tokenString.trim()}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    }

    return result;
  }

  /**
   * Verifies a single-use TFRST2... token from Vendor Studio and resets the local admin password.
   */
  public async resetPasswordWithToken(
    tokenString: string,
    newPassword: string,
    options: { now?: Date } = {},
  ): Promise<{ ok: true } | { ok: false; code: ShieldFailureCode; message: string }> {
    const now = options.now ?? this.nowProvider();
    const resolvedKeyring = await this.resolveKeyring();
    if (!resolvedKeyring.ok) {
      return { ok: false, code: "MISSING_KEYRING", message: resolvedKeyring.message };
    }

    const dataDir = this.getDataDir();
    const installationId = await this.getInstallationId();
    const deviceKeys = await getOrCreateDeviceKeyPair({
      productId: this.productId,
      dataDir,
    });

    const decrypted = verifyAndDecryptResponseToken(tokenString, {
      keyring: resolvedKeyring.keyring,
      expectedInstallationId: installationId,
      devicePrivateKeyB64: deviceKeys.privateKeyB64,
      expectedType: "TFRST2",
    });

    if (!decrypted.ok) {
      return { ok: false, code: decrypted.code, message: decrypted.message };
    }

    const parsed = ResetTokenPayloadSchema.safeParse(decrypted.payload);
    if (!parsed.success) {
      return {
        ok: false,
        code: "MALFORMED_PAYLOAD",
        message: "Password reset token payload is invalid.",
      };
    }

    if (parsed.data.productId !== this.productId) {
      return {
        ok: false,
        code: "PRODUCT_MISMATCH",
        message: "Password reset token belongs to a different product.",
      };
    }

    if (parsed.data.installationId !== installationId) {
      return {
        ok: false,
        code: "INSTALLATION_MISMATCH",
        message: "Password reset token belongs to a different installation.",
      };
    }

    if (now.getTime() >= Date.parse(parsed.data.expiresAt)) {
      return {
        ok: false,
        code: "LICENSE_EXPIRED",
        message: `Password reset token expired at ${parsed.data.expiresAt}.`,
      };
    }

    const nonceCheck = await consumePendingChallenge(
      parsed.data.challengeNonce,
      "reset-password",
      { productId: this.productId, dataDir },
      now,
    );
    if (!nonceCheck.ok) {
      return {
        ok: false,
        code: "NONCE_UNKNOWN_OR_REUSED",
        message: nonceCheck.message,
      };
    }

    await setAdminPassword(newPassword, { productId: this.productId, dataDir });
    return { ok: true };
  }

  /**
   * Verifies a single-use TFKEY2... token and updates the writable local keyring.json file.
   */
  public async updateKeyringWithToken(
    tokenString: string,
    options: { now?: Date } = {},
  ): Promise<
    | { ok: true; updatedKeys: string[] }
    | { ok: false; code: ShieldFailureCode; message: string }
  > {
    const now = options.now ?? this.nowProvider();
    const resolvedKeyring = await this.resolveKeyring();
    if (!resolvedKeyring.ok) {
      return { ok: false, code: "MISSING_KEYRING", message: resolvedKeyring.message };
    }

    const dataDir = this.getDataDir();
    const installationId = await this.getInstallationId();
    const deviceKeys = await getOrCreateDeviceKeyPair({
      productId: this.productId,
      dataDir,
    });

    const decrypted = verifyAndDecryptResponseToken(tokenString, {
      keyring: resolvedKeyring.keyring,
      expectedInstallationId: installationId,
      devicePrivateKeyB64: deviceKeys.privateKeyB64,
      expectedType: "TFKEY2",
    });

    if (!decrypted.ok) {
      return { ok: false, code: decrypted.code, message: decrypted.message };
    }

    const parsed = KeyUpdateTokenPayloadSchema.safeParse(decrypted.payload);
    if (!parsed.success) {
      return {
        ok: false,
        code: "MALFORMED_PAYLOAD",
        message: "Key update token payload is invalid.",
      };
    }

    if (parsed.data.productId !== this.productId) {
      return {
        ok: false,
        code: "PRODUCT_MISMATCH",
        message: "Key update token belongs to a different product.",
      };
    }

    if (parsed.data.installationId !== installationId) {
      return {
        ok: false,
        code: "INSTALLATION_MISMATCH",
        message: "Key update token belongs to a different installation.",
      };
    }

    if (now.getTime() >= Date.parse(parsed.data.expiresAt)) {
      return {
        ok: false,
        code: "LICENSE_EXPIRED",
        message: `Key update token expired at ${parsed.data.expiresAt}.`,
      };
    }

    const nonceCheck = await consumePendingChallenge(
      parsed.data.challengeNonce,
      "rotate-key",
      { productId: this.productId, dataDir },
      now,
    );
    if (!nonceCheck.ok) {
      return {
        ok: false,
        code: "NONCE_UNKNOWN_OR_REUSED",
        message: nonceCheck.message,
      };
    }

    const targetPath = this.keyringPath
      ? path.resolve(this.keyringPath)
      : this.getLocalKeyringPath();
    const merged: Record<string, unknown> = { ...resolvedKeyring.keyring };
    const updatedKeys: string[] = [];
    for (const [kId, entry] of Object.entries(parsed.data.updates)) {
      merged[kId] = entry;
      updatedKeys.push(kId);
    }
    await mkdir(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    await writeFile(
      targetPath,
      `${JSON.stringify({ keys: merged }, null, 2)}\n`,
      "utf8",
    );

    return { ok: true, updatedKeys };
  }

  public async hasAdminPassword(): Promise<boolean> {
    return hasAdminPassword({
      productId: this.productId,
      dataDir: this.getDataDir(),
    });
  }

  public async setAdminPassword(newPassword: string): Promise<void> {
    await setAdminPassword(newPassword, {
      productId: this.productId,
      dataDir: this.getDataDir(),
    });
  }

  public async verifyAdminPassword(candidate: string): Promise<boolean> {
    return verifyAdminPassword(candidate, {
      productId: this.productId,
      dataDir: this.getDataDir(),
    });
  }

  /**
   * Verifies the configured license (v2.0 license.json OR saved v0.22 TFLIC2 token).
   */
  public async verifyLicense(
    options: VerifyCallOptions = {},
  ): Promise<LicenseVerificationResult> {
    const now = options.now ?? this.nowProvider();
    const checkedAt = now.toISOString();

    const resolvedKeyring = await this.resolveKeyring();
    if (!resolvedKeyring.ok) {
      return {
        valid: false,
        code: "MISSING_KEYRING",
        message: resolvedKeyring.message,
        checkedAt,
      };
    }

    const dataDir = this.getDataDir();
    const expectedInstallationId = await this.getInstallationId();
    const deviceKeys = await getOrCreateDeviceKeyPair({
      productId: this.productId,
      dataDir,
    });

    const verifyOptions = {
      keyring: resolvedKeyring.keyring,
      expectedProductId: this.productId,
      expectedInstallationId,
      devicePrivateKeyB64: deviceKeys.privateKeyB64,
      now,
      enforceClockRollback: this.enforceClockRollback,
      clockState: {
        productId: this.productId,
        dataDir,
        ...(this.clockStatePath !== undefined
          ? { clockStatePath: this.clockStatePath }
          : {}),
        ...(this.clockRollbackToleranceMs !== undefined
          ? { toleranceMs: this.clockRollbackToleranceMs }
          : {}),
      },
      ...(this.clockSkewMs !== undefined ? { clockSkewMs: this.clockSkewMs } : {}),
    };

    if (this.licenseJson !== undefined) {
      return verifyLicenseJson(this.licenseJson, verifyOptions);
    }

    // Prefer saved compact token if licensePath was not explicitly provided or doesn't exist
    const tokenPath = this.getLicenseTokenPath();
    if (this.licensePath !== undefined) {
      if (await fileExists(path.resolve(this.licensePath))) {
        return verifyLicenseFile(this.licensePath, verifyOptions);
      }
      if (await fileExists(tokenPath)) {
        return verifyLicenseFile(tokenPath, verifyOptions);
      }
      return verifyLicenseFile(this.licensePath, verifyOptions);
    }

    if (await fileExists(tokenPath)) {
      return verifyLicenseFile(tokenPath, verifyOptions);
    }

    return {
      valid: false,
      code: "LICENSE_FILE_NOT_FOUND",
      message: "No license file or activation token found for this installation.",
      checkedAt,
    };
  }

  public async requireLicense(
    options: VerifyCallOptions = {},
  ): Promise<LicenseVerificationSuccess> {
    const result = await this.verifyLicense(options);
    if (!result.valid) {
      throw new ShieldError(result.code, result.message, result.details);
    }
    return result;
  }

  /**
   * Verifies license and decrypts an encrypted .tfenc asset file in memory using TFLIC2 assetKeys.
   */
  public async decryptAssetFile(
    encPath: string,
    options: VerifyCallOptions = {},
  ): Promise<{ header: EncryptedAssetHeader; plaintext: Buffer }> {
    const lic = await this.requireLicense(options);
    if (!lic.assetKeys || Object.keys(lic.assetKeys).length === 0) {
      throw new ShieldError(
        "UNKNOWN_KEY_ID",
        "Active license does not include asset decryption keys.",
      );
    }
    return decryptAssetFileToBuffer(encPath, {
      assetKeys: lic.assetKeys,
      expectedProductId: this.productId,
    });
  }

  /**
   * Verifies license and decrypts an in-memory TFENC1 buffer using TFLIC2 assetKeys.
   */
  public async decryptAsset(
    encryptedBuffer: Buffer,
    options: VerifyCallOptions = {},
  ): Promise<{ header: EncryptedAssetHeader; plaintext: Buffer }> {
    const lic = await this.requireLicense(options);
    if (!lic.assetKeys || Object.keys(lic.assetKeys).length === 0) {
      throw new ShieldError(
        "UNKNOWN_KEY_ID",
        "Active license does not include asset decryption keys.",
      );
    }
    return decryptAssetBuffer(encryptedBuffer, {
      assetKeys: lic.assetKeys,
      expectedProductId: this.productId,
    });
  }

  private async resolveKeyring(): Promise<
    { ok: true; keyring: TrustedKeyring } | { ok: false; message: string }
  > {
    if (this.keyring !== undefined) {
      return { ok: true, keyring: this.keyring };
    }

    if (this.keyringPath !== undefined) {
      const resolvedPath = path.resolve(this.keyringPath);
      try {
        const raw = await readFile(resolvedPath, "utf8");
        const parsed = JSON.parse(raw) as unknown;
        const asEnvelope = KeyringFileSchema.safeParse(parsed);
        if (asEnvelope.success) {
          return { ok: true, keyring: asEnvelope.data.keys };
        }
        return {
          ok: false,
          message: `Keyring file at ${resolvedPath} failed schema validation.`,
        };
      } catch {
        return {
          ok: false,
          message: `Could not read keyring file at ${resolvedPath}.`,
        };
      }
    }

    // 1. Check writable per-installation keyring in dataDir
    const localPath = this.getLocalKeyringPath();
    if (await fileExists(localPath)) {
      try {
        const parsed = JSON.parse(await readFile(localPath, "utf8")) as unknown;
        const checked = KeyringFileSchema.safeParse(parsed);
        if (checked.success && Object.keys(checked.data.keys).length > 0) {
          return { ok: true, keyring: checked.data.keys };
        }
      } catch {
        // Fall through to bundled keyring
      }
    }

    // 2. Seed from bundled keyring.json inside @tfrenzy/shield-core
    const bundledPath = this.getBundledKeyringPath();
    if (bundledPath) {
      try {
        const rawBundled = await readFile(bundledPath, "utf8");
        const parsed = JSON.parse(rawBundled) as unknown;
        const checked = KeyringFileSchema.safeParse(parsed);
        if (checked.success && Object.keys(checked.data.keys).length > 0) {
          await mkdir(path.dirname(localPath), { recursive: true, mode: 0o700 });
          await writeFile(
            localPath,
            `${JSON.stringify(checked.data, null, 2)}\n`,
            "utf8",
          );
          return { ok: true, keyring: checked.data.keys };
        }
      } catch {
        // Fall through
      }
    }

    return {
      ok: false,
      message:
        "No trusted keyring found. Sync keys to SDK from Vendor Studio or pass keyringPath.",
    };
  }
}
