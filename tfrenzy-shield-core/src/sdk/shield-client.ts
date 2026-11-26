import { readFile } from "node:fs/promises";
import path from "node:path";
import type { TrustedKeyring } from "../crypto/verification.js";
import { getOrCreateInstallationId } from "../device/device-identity.js";
import { ShieldError } from "../license/license-errors.js";
import { KeyringFileSchema } from "../license/license-schema.js";
import {
  verifyLicenseFile,
  verifyLicenseJson,
  type LicenseVerificationResult,
  type LicenseVerificationSuccess,
} from "../license/license-validator.js";

export interface ShieldClientOptions {
  /**
   * Product identifier expected by this application.
   */
  productId: string;
  /**
   * Trusted keyring mapping keyId -> public key PEM or { publicKey, status }.
   */
  keyring?: TrustedKeyring;
  /**
   * Optional path to a keyring.json file (alternative to in-memory keyring).
   */
  keyringPath?: string;
  /**
   * Path to license.json on disk.
   */
  licensePath?: string;
  /**
   * Raw license.json string (alternative to licensePath).
   */
  licenseJson?: string;
  /**
   * Optional explicit installation ID override.
   * When omitted, ShieldClient uses the local installation-id stored in app data.
   */
  installationId?: string;
  /**
   * Optional override for the local Shield data directory (installation-id + clock-state.json).
   */
  installationDataDir?: string;
  /**
   * Optional explicit path for clock-state.json.
   */
  clockStatePath?: string;
  /**
   * Enables monotonic clock-rollback detection (defaults to true).
   */
  enforceClockRollback?: boolean;
  /**
   * Clock rollback jitter tolerance in milliseconds (defaults to 5000ms).
   */
  clockRollbackToleranceMs?: number;
  /**
   * Features required for the application to run.
   */
  requiredFeatures?: string[];
  /**
   * Allowed clock skew in milliseconds for issuedAt validation.
   */
  clockSkewMs?: number;
  /**
   * Optional clock provider for deterministic testing.
   */
  now?: () => Date;
}

export interface VerifyCallOptions {
  requiredFeatures?: string[];
  now?: Date;
}

/**
 * Client-side SDK for verifying TFrenzy Shield v2.0 licenses inside a Node.js application.
 * Contains only public-key verification logic — zero private-key code.
 */
export class ShieldClient {
  private readonly productId: string;
  private readonly keyring: TrustedKeyring | undefined;
  private readonly keyringPath: string | undefined;
  private readonly licensePath: string | undefined;
  private readonly licenseJson: string | undefined;
  private readonly explicitInstallationId: string | undefined;
  private readonly installationDataDir: string | undefined;
  private readonly clockStatePath: string | undefined;
  private readonly enforceClockRollback: boolean;
  private readonly clockRollbackToleranceMs: number | undefined;
  private readonly baseRequiredFeatures: string[];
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
    this.explicitInstallationId = options.installationId;
    this.installationDataDir = options.installationDataDir;
    this.clockStatePath = options.clockStatePath;
    this.enforceClockRollback = options.enforceClockRollback ?? true;
    this.clockRollbackToleranceMs = options.clockRollbackToleranceMs;
    this.baseRequiredFeatures = (options.requiredFeatures ?? [])
      .map((f) => f.trim())
      .filter(Boolean);
    this.clockSkewMs = options.clockSkewMs;
    this.nowProvider = options.now ?? (() => new Date());
  }

  /**
   * Returns the installation ID used to verify license binding.
   */
  public async getInstallationId(): Promise<string> {
    if (this.explicitInstallationId !== undefined) {
      return this.explicitInstallationId;
    }

    const identity = await getOrCreateInstallationId({
      productId: this.productId,
      ...(this.installationDataDir !== undefined
        ? { dataDir: this.installationDataDir }
        : {}),
    });

    return identity.installationId;
  }

  /**
   * Verifies the configured license against keyring, signature, schema,
   * clock rollback, expiration, product, installation, and required features.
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

    const expectedInstallationId = await this.getInstallationId();
    const combinedFeatures = Array.from(
      new Set([
        ...this.baseRequiredFeatures,
        ...(options.requiredFeatures ?? []).map((f) => f.trim()).filter(Boolean),
      ]),
    );

    const verifyOptions = {
      keyring: resolvedKeyring.keyring,
      expectedProductId: this.productId,
      expectedInstallationId,
      requiredFeatures: combinedFeatures,
      now,
      enforceClockRollback: this.enforceClockRollback,
      clockState: {
        productId: this.productId,
        ...(this.installationDataDir !== undefined
          ? { dataDir: this.installationDataDir }
          : {}),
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

    if (this.licensePath !== undefined) {
      return verifyLicenseFile(this.licensePath, verifyOptions);
    }

    return {
      valid: false,
      code: "LICENSE_FILE_NOT_FOUND",
      message: "No licensePath or licenseJson was configured on ShieldClient.",
      checkedAt,
    };
  }

  /**
   * Verifies the license and returns the verified payload, or throws ShieldError.
   */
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
   * Re-verifies the license including a specific required feature entitlement.
   */
  public async checkFeature(
    feature: string,
  ): Promise<LicenseVerificationResult> {
    return this.verifyLicense({ requiredFeatures: [feature] });
  }

  /**
   * Returns true only when the full license is valid AND enables the requested feature.
   */
  public async isFeatureEnabled(feature: string): Promise<boolean> {
    const result = await this.checkFeature(feature);
    return result.valid;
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

    return {
      ok: false,
      message: "No trusted keyring or keyringPath was configured on ShieldClient.",
    };
  }
}
