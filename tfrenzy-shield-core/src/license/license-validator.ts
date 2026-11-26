import { readFile } from "node:fs/promises";
import path from "node:path";
import {
  canonicalizeJcsBytes,
  decodeBase64UrlStrict,
} from "../crypto/canonicalize.js";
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
  LicensePayloadSchema,
  SUPPORTED_SCHEMA_VERSION,
  SignedLicenseEnvelopeSchema,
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
   * Features required for this check.
   */
  requiredFeatures?: string[];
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

/**
 * Verifies a signed v2.0 license.json string using RFC 8785 (JCS) canonicalization,
 * keyId keyring lookup, Ed25519 signature verification, schema validation,
 * monotonic clock-rollback detection, expiration, product, installation, and feature gates.
 */
export async function verifyLicenseJson(
  rawLicenseJson: string,
  options: VerifyLicenseOptions,
): Promise<LicenseVerificationResult> {
  const now = options.now ?? new Date();
  const checkedAt = now.toISOString();
  const clockSkewMs = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;

  // 1. Parse and validate outer envelope structure.
  let parsedEnvelopeRaw: unknown;
  try {
    parsedEnvelopeRaw = JSON.parse(rawLicenseJson);
  } catch {
    return fail(
      "MALFORMED_LICENSE_ENVELOPE",
      "License file is not valid JSON.",
      checkedAt,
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

  // 2. Look up the public key from the trusted keyring using payload.keyId.
  const keyLookup = resolveKeyFromKeyring(
    options.keyring,
    untrustedPayload.keyId,
  );
  if (!keyLookup.ok) {
    return fail(keyLookup.code, keyLookup.message, checkedAt, {
      keyId: untrustedPayload.keyId ?? null,
    });
  }

  // 3. Decode detached signature strictly.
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

  // 4. Canonicalize payload via RFC 8785 (JCS) and verify Ed25519 signature FIRST.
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

  // 5. Signature is valid. Check schemaVersion explicitly before full schema parse.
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

  // 6. Validate strict v2.0 payload schema.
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

  const payload = payloadCheck.data;

  // 7. Enforce monotonic clock-rollback detection before evaluating expiration.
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

  // 8. Validate runtime timestamps.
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

  // 9. Validate product binding.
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

  // 10. Validate installation binding.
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

  // 11. Validate required features.
  const required = (options.requiredFeatures ?? [])
    .map((f) => f.trim())
    .filter(Boolean);
  if (required.length > 0) {
    const enabledSet = new Set(payload.features);
    const missingFeatures = required.filter((f) => !enabledSet.has(f));
    if (missingFeatures.length > 0) {
      return fail(
        "FEATURE_NOT_ENABLED",
        `License does not enable required feature(s): ${missingFeatures.join(", ")}.`,
        checkedAt,
        {
          missingFeatures,
          enabledFeatures: payload.features,
        },
      );
    }
  }

  return {
    valid: true,
    code: "VALID",
    message: "License signature, keyId, clock state, and constraints verified successfully.",
    license: payload,
    checkedAt,
  };
}

/**
 * Reads a license.json file from disk and verifies it.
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
