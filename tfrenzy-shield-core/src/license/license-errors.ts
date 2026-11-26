export const SHIELD_FAILURE_CODES = [
  "MISSING_PUBLIC_KEY",
  "INVALID_PUBLIC_KEY",
  "LICENSE_FILE_NOT_FOUND",
  "LICENSE_FILE_READ_ERROR",
  "MALFORMED_LICENSE_ENVELOPE",
  "INVALID_SIGNATURE",
  "MALFORMED_PAYLOAD",
  "UNSUPPORTED_SCHEMA_VERSION",
  "INVALID_TIMESTAMP",
  "LICENSE_NOT_YET_VALID",
  "LICENSE_EXPIRED",
  "PRODUCT_MISMATCH",
  "MACHINE_MISMATCH",
  "FEATURE_NOT_ENABLED",
] as const;

export type ShieldFailureCode = (typeof SHIELD_FAILURE_CODES)[number];

export type ShieldVerificationCode = "VALID" | ShieldFailureCode;

export interface ShieldErrorDetails {
  [key: string]: unknown;
}

/**
 * Structured error thrown by Shield helpers when strict throwing mode is used.
 * Error messages and details never include private key material.
 */
export class ShieldError extends Error {
  public readonly code: ShieldFailureCode;
  public readonly details?: ShieldErrorDetails;

  constructor(
    code: ShieldFailureCode,
    message: string,
    details?: ShieldErrorDetails,
  ) {
    super(message);
    this.name = "ShieldError";
    this.code = code;
    if (details !== undefined) {
      this.details = details;
    }
  }
}

