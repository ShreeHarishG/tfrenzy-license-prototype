import { readFile } from "node:fs/promises";
import path from "node:path";
import { decodeBase64UrlStrict } from "../crypto/signing.js";
import {
  ED25519_SIGNATURE_BYTE_LENGTH,
  tryParseEd25519PublicKey,
  verifyPayloadSignature,
} from "../crypto/verification.js";
import {
  ShieldError,
  type ShieldErrorDetails,
  type ShieldFailureCode,
} from "./license-errors.js";
import {
  LicensePayloadSchema,
  SUPPORTED_SCHEMA_VERSION,
  SignedLicenseEnvelopeSchema,
  type LicensePayload,
  type SignedLicenseEnvelope,
} from "./license-schema.js";

const DEFAULT_CLOCK_SKEW_MS = 5 * 60 * 1000; // 5 minutes

export interface VerifyLicenseOptions {
  /**
   * Ed25519 public verification key in SPKI PEM format.
   */
  publicKeyPem: string | undefined | null;
  /**
   * Expected application/product identifier.
   */
  expectedProductId: string;
  /**
   * Expected installation/machine identifier.
   */
  expectedMachineId: string;
  /**
   * Features required by the caller for this verification check.
   */
  requiredFeatures?: string[];
  /**
   * Optional clock override for deterministic expiration tests.
   */
  now?: Date;
  /**
   * Allowed clock skew in milliseconds for issuedAt check. Defaults to 5 minutes.
   */
  clockSkewMs?: number;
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

export interface LicenseInspectionResult {
  envelope: SignedLicenseEnvelope;
  rawPayload: Record<string, unknown>;
  payload: LicensePayload | null;
  schemaValid: boolean;
  signatureVerified: boolean;
  signatureValid: boolean | null;
  warnings: string[];
}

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
 * Verifies a signed license JSON string against a public key and runtime constraints.
 *
 * Security property: The Ed25519 signature is verified over the exact decoded
 * payload bytes BEFORE parsing or trusting any payload fields.
 */
export function verifyLicenseJson(
  rawLicenseJson: string,
  options: VerifyLicenseOptions,
): LicenseVerificationResult {
  const now = options.now ?? new Date();
  const checkedAt = now.toISOString();
  const clockSkewMs = options.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;

  // 1. Validate public key before processing untrusted license input.
  const keyResult = tryParseEd25519PublicKey(options.publicKeyPem);
  if (!keyResult.ok) {
    return fail(
      keyResult.reason === "missing" ? "MISSING_PUBLIC_KEY" : "INVALID_PUBLIC_KEY",
      keyResult.message,
      checkedAt,
    );
  }

  // 2. Parse and validate the outer envelope structure.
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
      "License envelope structure is invalid or missing required fields.",
      checkedAt,
      { issues: envelopeCheck.error.issues.map((i) => i.message) },
    );
  }

  const envelope = envelopeCheck.data;

  // 3. Decode exact payload bytes and signature bytes without re-serializing JSON.
  const payloadBuffer = decodeBase64UrlStrict(envelope.payloadBytes);
  if (!payloadBuffer || payloadBuffer.byteLength === 0) {
    return fail(
      "MALFORMED_LICENSE_ENVELOPE",
      "License payloadBytes is not valid base64url data.",
      checkedAt,
    );
  }

  const signatureBuffer = decodeBase64UrlStrict(envelope.signature);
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

  // 4. Verify Ed25519 signature over the exact decoded payload bytes FIRST.
  const signatureOk = verifyPayloadSignature(
    payloadBuffer,
    signatureBuffer,
    keyResult.key,
  );
  if (!signatureOk) {
    return fail(
      "INVALID_SIGNATURE",
      "License signature verification failed. The license may be forged or modified.",
      checkedAt,
    );
  }

  // 5. Only after cryptographic authenticity is confirmed, parse the payload JSON.
  let rawPayload: unknown;
  try {
    rawPayload = JSON.parse(payloadBuffer.toString("utf8"));
  } catch {
    return fail(
      "MALFORMED_PAYLOAD",
      "Verified license payload bytes do not contain valid JSON.",
      checkedAt,
    );
  }

  if (
    typeof rawPayload !== "object" ||
    rawPayload === null ||
    Array.isArray(rawPayload)
  ) {
    return fail(
      "MALFORMED_PAYLOAD",
      "License payload must be a JSON object.",
      checkedAt,
    );
  }

  const payloadRecord = rawPayload as Record<string, unknown>;

  // 6. Explicitly check schemaVersion before full schema parse so unsupported versions
  //    produce a dedicated, clear failure code.
  if (typeof payloadRecord.schemaVersion !== "string") {
    return fail(
      "MALFORMED_PAYLOAD",
      "License payload is missing schemaVersion.",
      checkedAt,
    );
  }

  if (payloadRecord.schemaVersion !== SUPPORTED_SCHEMA_VERSION) {
    return fail(
      "UNSUPPORTED_SCHEMA_VERSION",
      `Unsupported license schema version "${payloadRecord.schemaVersion}". Expected "${SUPPORTED_SCHEMA_VERSION}".`,
      checkedAt,
      {
        supportedSchemaVersion: SUPPORTED_SCHEMA_VERSION,
        actualSchemaVersion: payloadRecord.schemaVersion,
      },
    );
  }

  // 7. Validate full payload schema.
  const payloadCheck = LicensePayloadSchema.safeParse(payloadRecord);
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
      { expiresAt: payload.expiresAt, licenseId: payload.licenseId },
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

  // 10. Validate machine/installation binding.
  if (payload.machineId !== options.expectedMachineId) {
    return fail(
      "MACHINE_MISMATCH",
      "License is bound to a different machine or installation ID.",
      checkedAt,
      {
        expectedMachineId: options.expectedMachineId,
        actualMachineId: payload.machineId,
      },
    );
  }

  // 11. Validate required features.
  const required = (options.requiredFeatures ?? [])
    .map((f) => f.trim())
    .filter(Boolean);
  if (required.length > 0) {
    const enabledSet = new Set(payload.enabledFeatures);
    const missingFeatures = required.filter((f) => !enabledSet.has(f));
    if (missingFeatures.length > 0) {
      return fail(
        "FEATURE_NOT_ENABLED",
        `License does not enable required feature(s): ${missingFeatures.join(", ")}.`,
        checkedAt,
        {
          missingFeatures,
          enabledFeatures: payload.enabledFeatures,
        },
      );
    }
  }

  return {
    valid: true,
    code: "VALID",
    message: "License signature and constraints verified successfully.",
    license: payload,
    checkedAt,
  };
}

/**
 * Reads a license file from disk and verifies it. Never throws on missing/unreadable files.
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

/**
 * Inspects a license envelope for developer diagnostics.
 * If publicKeyPem is provided, cryptographically verifies the signature.
 * Otherwise marks signatureVerified=false and includes a warning.
 */
export function inspectLicenseJson(
  rawLicenseJson: string,
  publicKeyPem?: string,
): LicenseInspectionResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawLicenseJson);
  } catch {
    throw new ShieldError(
      "MALFORMED_LICENSE_ENVELOPE",
      "License file is not valid JSON.",
    );
  }

  const envelopeCheck = SignedLicenseEnvelopeSchema.safeParse(parsed);
  if (!envelopeCheck.success) {
    throw new ShieldError(
      "MALFORMED_LICENSE_ENVELOPE",
      "License envelope structure is invalid.",
      { issues: envelopeCheck.error.issues.map((i) => i.message) },
    );
  }

  const envelope = envelopeCheck.data;
  const payloadBuffer = decodeBase64UrlStrict(envelope.payloadBytes);
  const signatureBuffer = decodeBase64UrlStrict(envelope.signature);

  if (!payloadBuffer || !signatureBuffer) {
    throw new ShieldError(
      "MALFORMED_LICENSE_ENVELOPE",
      "License envelope contains invalid base64url encoding.",
    );
  }

  const warnings: string[] = [];
  let signatureVerified = false;
  let signatureValid: boolean | null = null;

  if (publicKeyPem !== undefined) {
    const keyResult = tryParseEd25519PublicKey(publicKeyPem);
    if (!keyResult.ok) {
      throw new ShieldError(
        keyResult.reason === "missing"
          ? "MISSING_PUBLIC_KEY"
          : "INVALID_PUBLIC_KEY",
        keyResult.message,
      );
    }
    signatureVerified = true;
    signatureValid = verifyPayloadSignature(
      payloadBuffer,
      signatureBuffer,
      keyResult.key,
    );
    if (!signatureValid) {
      warnings.push("Signature verification FAILED: payload is untrusted.");
    }
  } else {
    warnings.push(
      "No public key provided; payload displayed below has NOT been cryptographically verified.",
    );
  }

  let rawPayloadObj: unknown;
  try {
    rawPayloadObj = JSON.parse(payloadBuffer.toString("utf8"));
  } catch {
    throw new ShieldError(
      "MALFORMED_PAYLOAD",
      "License payload bytes do not contain valid JSON.",
    );
  }

  if (
    typeof rawPayloadObj !== "object" ||
    rawPayloadObj === null ||
    Array.isArray(rawPayloadObj)
  ) {
    throw new ShieldError(
      "MALFORMED_PAYLOAD",
      "License payload must be a JSON object.",
    );
  }

  const schemaCheck = LicensePayloadSchema.safeParse(rawPayloadObj);
  if (!schemaCheck.success) {
    warnings.push("Payload does not conform to supported schema v1.0.");
  }

  return {
    envelope,
    rawPayload: rawPayloadObj as Record<string, unknown>,
    payload: schemaCheck.success ? schemaCheck.data : null,
    schemaValid: schemaCheck.success,
    signatureVerified,
    signatureValid,
    warnings,
  };
}

