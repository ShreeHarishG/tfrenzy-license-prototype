import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  canonicalizeJcsBytes,
  decodeBase64UrlStrict,
} from "../crypto/canonicalize.js";
import {
  isCompactResponseToken,
  verifyAndDecryptResponseToken,
} from "../crypto/token-codec.js";
import {
  ED25519_SIGNATURE_BYTE_LENGTH,
  resolveKeyFromKeyring,
  verifyPayloadSignature,
  type TrustedKeyring,
} from "../crypto/verification.js";
import {
  checkAndAdvanceClockState,
  type ClockStateOptions,
} from "../state/clock-state.js";
import type {
  ShieldErrorDetails,
  ShieldFailureCode,
} from "./license-errors.js";
import {
  ActivationTokenPayloadSchema,
  LicensePayloadSchema,
  SUPPORTED_SCHEMA_VERSION,
  SignedLicenseEnvelopeSchema,
  TOKEN_SCHEMA_VERSION,
  type LicensePayload,
} from "./license-schema.js";

const DEFAULT_CLOCK_SKEW_MS = 5 * 60 * 1000;

export interface VerifyLicenseOptions {
  /**
   * Trusted public keyring mapping keyId -> PEM or { publicKey, status }.
   */
  keyring: TrustedKeyring | undefined | null;
  /**
   * Expected application/product identifier.
   */
  expectedProductId: string;
  /**
   * Expected installation identifier.
   */
  expectedInstallationId: string;
  /**
   * Required when verifying compact encrypted v0.22 TFLIC2 tokens.
   */
  devicePrivateKeyB64?: string;
  /**
   * Optional clock override for deterministic tests.
   */
  now?: Date;
  /**
   * Allowed clock skew in milliseconds for issuedAt check. Defaults to 5 minutes.
   */
  clockSkewMs?: number;
  /**
   * Whether to enforce monotonic clock-rollback detection (defaults to true).
   */
  enforceClockRollback?: boolean;
  /**
   * Options for locating and tuning the monotonic clock-state file.
   */
  clockState?: ClockStateOptions;
}

export interface LicenseVerificationSuccess {
  valid: true;
  code: "VALID";
  message: string;
  license: LicensePayload;
  checkedAt: string;
  assetKeys?: Record<string, string>;
}

export interface LicenseVerificationFailure {
  valid: false;
  code: ShieldFailureCode;
  message: string;
  details?: ShieldErrorDetails;
  checkedAt: string;
}

export type LicenseVerificationResult =
  | LicenseVerificationSuccess
  | LicenseVerificationFailure;

function fail(
  code: ShieldFailureCode,
  message: string,
  checkedAt: string,
  details?: ShieldErrorDetails,
): LicenseVerificationFailure {
  if (details !== undefined) {
    return { valid: false, code, message, details, checkedAt };
  }
  return { valid: false, code, message, checkedAt };
}

async function validateCommonBusinessRules(
  payload: LicensePayload,
  options: VerifyLicenseOptions,
  now: Date,
  checkedAt: string,
  clockSkewMs: number,
): Promise<LicenseVerificationResult> {
  if (options.enforceClockRollback !== false) {
    const clockCheck = await checkAndAdvanceClockState(now, {
      productId: options.expectedProductId,
      ...options.clockState,
    });
    if (!clockCheck.ok) {
      return fail(
        clockCheck.code,
        clockCheck.message,
        checkedAt,
        clockCheck.details,
      );
    }
  }

  const nowMs = now.getTime();
  const issuedMs = Date.parse(payload.issuedAt);
  const expiresMs = Date.parse(payload.expiresAt);

  if (nowMs + clockSkewMs < issuedMs) {
    return fail(
      "LICENSE_NOT_YET_VALID",
      `License is not valid until ${payload.issuedAt}.`,
      checkedAt,
      { issuedAt: payload.issuedAt },
    );
  }

  if (nowMs >= expiresMs) {
    return fail(
      "LICENSE_EXPIRED",
      `License expired at ${payload.expiresAt}.`,
      checkedAt,
      { expiresAt: payload.expiresAt },
    );
  }

  if (payload.productId !== options.expectedProductId) {
    return fail(
      "PRODUCT_MISMATCH",
      `License is issued for product "${payload.productId}", not "${options.expectedProductId}".`,
      checkedAt,
      {
        expectedProductId: options.expectedProductId,
        actualProductId: payload.productId,
      },
    );
  }

  if (payload.installationId !== options.expectedInstallationId) {
    return fail(
      "INSTALLATION_MISMATCH",
      "License is bound to a different installation ID.",
      checkedAt,
      {
        expectedInstallationId: options.expectedInstallationId,
        actualInstallationId: payload.installationId,
      },
    );
  }

  return {
    valid: true,
    code: "VALID",
    message:
      "License signature, keyId, clock state, and constraints verified successfully.",
    license: payload,
    checkedAt,
  };
}

/**
 * Verifies a compact v0.22 encrypted + Ed25519-signed activation token (TFLIC2...).
 */
export async function verifyActivationToken(
  tokenString: string,
  options: VerifyLicenseOptions,
): Promise<LicenseVerificationResult> {
  const now = options.now ?? new Date();
  const checkedAt = now.toISOString();
  const clockSkewMs = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;

  if (!options.devicePrivateKeyB64) {
    return fail(
      "DECRYPTION_FAILED",
      "Device private key is required to decrypt compact TFLIC2 tokens.",
      checkedAt,
    );
  }

  const decrypted = verifyAndDecryptResponseToken(tokenString, {
    keyring: options.keyring,
    expectedInstallationId: options.expectedInstallationId,
    devicePrivateKeyB64: options.devicePrivateKeyB64,
    expectedType: "TFLIC2",
  });

  if (!decrypted.ok) {
    return fail(decrypted.code, decrypted.message, checkedAt);
  }

  if (typeof decrypted.payload.schemaVersion !== "string") {
    return fail(
      "MALFORMED_PAYLOAD",
      "Token payload is missing schemaVersion.",
      checkedAt,
    );
  }

  if (decrypted.payload.schemaVersion !== TOKEN_SCHEMA_VERSION) {
    return fail(
      "UNSUPPORTED_SCHEMA_VERSION",
      `Unsupported token schema version "${decrypted.payload.schemaVersion}". Expected "${TOKEN_SCHEMA_VERSION}".`,
      checkedAt,
    );
  }

  const parsed = ActivationTokenPayloadSchema.safeParse(decrypted.payload);
  if (!parsed.success) {
    const hasTs = parsed.error.issues.some(
      (i) => i.path.includes("issuedAt") || i.path.includes("expiresAt"),
    );
    return fail(
      hasTs ? "INVALID_TIMESTAMP" : "MALFORMED_PAYLOAD",
      "Decrypted activation token failed schema validation.",
      checkedAt,
    );
  }

  const normalizedPayload: LicensePayload = {
    schemaVersion: SUPPORTED_SCHEMA_VERSION,
    keyId: parsed.data.keyId,
    productId: parsed.data.productId,
    installationId: parsed.data.installationId,
    issuedAt: parsed.data.issuedAt,
    expiresAt: parsed.data.expiresAt,
  };

  const res = await validateCommonBusinessRules(
    normalizedPayload,
    options,
    now,
    checkedAt,
    clockSkewMs,
  );
  if (res.valid && parsed.data.assetKeys && Object.keys(parsed.data.assetKeys).length > 0) {
    return {
      ...res,
      assetKeys: parsed.data.assetKeys,
    };
  }
  return res;
}

/**
 * Verifies either a v2.0 license.json string OR a compact v0.22 TFLIC2... token string.
 */
export async function verifyLicenseJson(
  rawLicenseOrToken: string,
  options: VerifyLicenseOptions,
): Promise<LicenseVerificationResult> {
  if (isCompactResponseToken(rawLicenseOrToken)) {
    return verifyActivationToken(rawLicenseOrToken, options);
  }

  const now = options.now ?? new Date();
  const checkedAt = now.toISOString();
  const clockSkewMs = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;

  let parsedEnvelopeRaw: unknown;
  try {
    parsedEnvelopeRaw = JSON.parse(rawLicenseOrToken);
  } catch {
    return fail(
      "MALFORMED_LICENSE_ENVELOPE",
      "License file is not valid JSON.",
      checkedAt,
    );
  }

  // Also allow { "token": "TFLIC2...." } wrapper if stored on disk
  if (
    typeof parsedEnvelopeRaw === "object" &&
    parsedEnvelopeRaw !== null &&
    !Array.isArray(parsedEnvelopeRaw) &&
    typeof (parsedEnvelopeRaw as { token?: unknown }).token === "string"
  ) {
    return verifyActivationToken(
      (parsedEnvelopeRaw as { token: string }).token,
      options,
    );
  }

  const envelopeCheck = SignedLicenseEnvelopeSchema.safeParse(parsedEnvelopeRaw);
  if (!envelopeCheck.success) {
    return fail(
      "MALFORMED_LICENSE_ENVELOPE",
      "License envelope must contain a payload object and signature string.",
      checkedAt,
      { issues: envelopeCheck.error.issues.map((i) => i.message) },
    );
  }

  const { payload: untrustedPayload, signature } = envelopeCheck.data;

  const keyLookup = resolveKeyFromKeyring(
    options.keyring,
    untrustedPayload.keyId,
  );
  if (!keyLookup.ok) {
    return fail(keyLookup.code, keyLookup.message, checkedAt, {
      keyId: untrustedPayload.keyId ?? null,
    });
  }

  const signatureBuffer = decodeBase64UrlStrict(signature);
  if (
    !signatureBuffer ||
    signatureBuffer.byteLength !== ED25519_SIGNATURE_BYTE_LENGTH
  ) {
    return fail(
      "INVALID_SIGNATURE",
      "License signature encoding or length is invalid.",
      checkedAt,
    );
  }

  let jcsBytes: Buffer;
  try {
    jcsBytes = canonicalizeJcsBytes(untrustedPayload);
  } catch {
    return fail(
      "MALFORMED_PAYLOAD",
      "License payload cannot be canonicalized per RFC 8785.",
      checkedAt,
    );
  }

  const signatureOk = verifyPayloadSignature(
    jcsBytes,
    signatureBuffer,
    keyLookup.key,
  );
  if (!signatureOk) {
    return fail(
      "INVALID_SIGNATURE",
      "License signature verification failed. The license may be forged or modified.",
      checkedAt,
    );
  }

  if (typeof untrustedPayload.schemaVersion !== "string") {
    return fail(
      "MALFORMED_PAYLOAD",
      "License payload is missing schemaVersion.",
      checkedAt,
    );
  }

  if (untrustedPayload.schemaVersion !== SUPPORTED_SCHEMA_VERSION) {
    return fail(
      "UNSUPPORTED_SCHEMA_VERSION",
      `Unsupported license schema version "${untrustedPayload.schemaVersion}". Expected "${SUPPORTED_SCHEMA_VERSION}".`,
      checkedAt,
      {
        supportedSchemaVersion: SUPPORTED_SCHEMA_VERSION,
        actualSchemaVersion: untrustedPayload.schemaVersion,
      },
    );
  }

  const payloadCheck = LicensePayloadSchema.safeParse(untrustedPayload);
  if (!payloadCheck.success) {
    const hasTimestampIssue = payloadCheck.error.issues.some(
      (issue) =>
        issue.path.includes("issuedAt") || issue.path.includes("expiresAt"),
    );
    return fail(
      hasTimestampIssue ? "INVALID_TIMESTAMP" : "MALFORMED_PAYLOAD",
      hasTimestampIssue
        ? "License contains invalid issuedAt or expiresAt timestamps."
        : "License payload failed schema validation.",
      checkedAt,
      {
        issues: payloadCheck.error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
      },
    );
  }

  return validateCommonBusinessRules(
    payloadCheck.data,
    options,
    now,
    checkedAt,
    clockSkewMs,
  );
}

/**
 * Reads a license file (JSON or compact TFLIC2 token) from disk and verifies it.
 */
export async function verifyLicenseFile(
  licensePath: string,
  options: VerifyLicenseOptions,
): Promise<LicenseVerificationResult> {
  const checkedAt = (options.now ?? new Date()).toISOString();
  const resolvedPath = path.resolve(licensePath);

  let rawText: string;
  try {
    rawText = await readFile(resolvedPath, "utf8");
  } catch (error) {
    const errCode = (error as NodeJS.ErrnoException)?.code;
    if (errCode === "ENOENT") {
      return fail(
        "LICENSE_FILE_NOT_FOUND",
        `License file not found at ${resolvedPath}.`,
        checkedAt,
        { licensePath: resolvedPath },
      );
    }
    return fail(
      "LICENSE_FILE_READ_ERROR",
      `Failed to read license file at ${resolvedPath}.`,
      checkedAt,
      { licensePath: resolvedPath, errno: errCode ?? "UNKNOWN" },
    );
  }

  return verifyLicenseJson(rawText, options);
}
