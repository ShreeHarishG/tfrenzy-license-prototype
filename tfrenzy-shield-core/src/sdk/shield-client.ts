import { readFile } from "node:fs/promises";
import path from "node:path";
import { getOrCreateInstallationId } from "../device/device-identity.js";
import { ShieldError } from "../license/license-errors.js";
import {
  verifyLicenseFile,
  verifyLicenseJson,
  type LicenseVerificationResult,
  type LicenseVerificationSuccess,
} from "../license/license-validator.js";

export interface ShieldClientOptions {
  /**
   * Product identifier this protected application expects.
   */
  productId: string;
  /**
   * Ed25519 public verification key in PEM format (embedded in or shipped with the client).
   */
  publicKey?: string;
  /**
   * Optional path to a public key PEM file if publicKey string is not passed directly.
   */
  publicKeyPath?: string;
  /**
   * Path to the signed license JSON file on disk.
   */
  licensePath?: string;
  /**
   * Raw signed license JSON string (alternative to licensePath).
   */
  licenseJson?: string;
  /**
   * Optional explicit machine/installation ID override.
   * When omitted, ShieldClient uses the local installation ID stored in app data.
   */
  machineId?: string;
  /**
   * Optional override for the local installation data directory.
   */
  installationDataDir?: string;
  /**
   * Features required for the application to run.
   */
  requiredFeatures?: string[];
  /**
   * Allowed clock skew in milliseconds for issuedAt validation.
   */
  clockSkewMs?: number;
  /**
   * Optional clock provider (mainly for deterministic testing).
   */
  now?: () => Date;
}

export interface VerifyCallOptions {
  requiredFeatures?: string[];
  now?: Date;
}

/**
 * Client-side SDK for verifying TFrenzy Shield licenses inside a Node.js application.
 * Only holds the public verification key — never any private signing key.
 */
export class ShieldClient {
  private readonly productId: string;
  private readonly publicKey: string | undefined;
  private readonly publicKeyPath: string | undefined;
  private readonly licensePath: string | undefined;
  private readonly licenseJson: string | undefined;
  private readonly explicitMachineId: string | undefined;
  private readonly installationDataDir: string | undefined;
  private readonly baseRequiredFeatures: string[];
  private readonly clockSkewMs: number | undefined;
  private readonly nowProvider: () => Date;

  constructor(options: ShieldClientOptions) {
    if (!options.productId || options.productId.trim().length === 0) {
      throw new Error("ShieldClient requires a non-empty productId.");
    }

    this.productId = options.productId.trim();
    this.publicKey = options.publicKey;
    this.publicKeyPath = options.publicKeyPath;
    this.licensePath = options.licensePath;
    this.licenseJson = options.licenseJson;
    this.explicitMachineId = options.machineId;
    this.installationDataDir = options.installationDataDir;
    this.baseRequiredFeatures = (options.requiredFeatures ?? [])
      .map((f) => f.trim())
      .filter(Boolean);
    this.clockSkewMs = options.clockSkewMs;
    this.nowProvider = options.now ?? (() => new Date());
  }

  /**
   * Returns the machine/installation ID used to verify license binding.
   */
  public async getInstallationId(): Promise<string> {
    if (this.explicitMachineId !== undefined) {
      return this.explicitMachineId;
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
   * Verifies the configured license against signature, schema, product,
   * expiration, installation binding, and required features.
   *
   * Never throws on license validation failures; returns a structured result.
   */
  public async verifyLicense(
    options: VerifyCallOptions = {},
  ): Promise<LicenseVerificationResult> {
    const now = options.now ?? this.nowProvider();
    const checkedAt = now.toISOString();

    const resolvedPublicKey = await this.resolvePublicKeyPem();
    if (!resolvedPublicKey.ok) {
      return {
        valid: false,
        code: "MISSING_PUBLIC_KEY",
        message: resolvedPublicKey.message,
        checkedAt,
      };
    }

    const expectedMachineId = await this.getInstallationId();
    const combinedFeatures = Array.from(
      new Set([
        ...this.baseRequiredFeatures,
        ...(options.requiredFeatures ?? []).map((f) => f.trim()).filter(Boolean),
      ]),
    );

    const verifyOptions = {
      publicKeyPem: resolvedPublicKey.pem,
      expectedProductId: this.productId,
      expectedMachineId,
      requiredFeatures: combinedFeatures,
      now,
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
   * Verifies the license and returns the verified license payload, or throws a typed ShieldError.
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

  private async resolvePublicKeyPem(): Promise<
    { ok: true; pem: string } | { ok: false; message: string }
  > {
    if (this.publicKey !== undefined) {
      return { ok: true, pem: this.publicKey };
    }

    if (this.publicKeyPath !== undefined) {
      const resolvedPath = path.resolve(this.publicKeyPath);
      try {
        const pem = await readFile(resolvedPath, "utf8");
        return { ok: true, pem };
      } catch {
        return {
          ok: false,
          message: `Could not read public key file at ${resolvedPath}.`,
        };
      }
    }

    return {
      ok: false,
      message: "Public verification key was not provided.",
    };
  }
}

