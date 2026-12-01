export const SHIELD_FAILURE_CODES = [
  "MISSING_KEYRING",
  "MISSING_KEY_ID",
  "UNKNOWN_KEY_ID",
  "REVOKED_KEY_ID",
  "INVALID_PUBLIC_KEY",
  "LICENSE_FILE_NOT_FOUND",
  "LICENSE_FILE_READ_ERROR",
  "MALFORMED_LICENSE_ENVELOPE",
  "INVALID_TOKEN_FORMAT",
  "INVALID_SIGNATURE",
  "DECRYPTION_FAILED",
  "NONCE_UNKNOWN_OR_REUSED",
  "MALFORMED_PAYLOAD",
  "UNSUPPORTED_SCHEMA_VERSION",
  "INVALID_TIMESTAMP",
  "CLOCK_STATE_INVALID",
  "CLOCK_ROLLBACK_DETECTED",
  "LICENSE_NOT_YET_VALID",
  "LICENSE_EXPIRED",
  "PRODUCT_MISMATCH",
  "INSTALLATION_MISMATCH",
] as const;

export type ShieldFailureCode = (typeof SHIELD_FAILURE_CODES)[number];

export type ShieldVerificationCode = "VALID" | ShieldFailureCode;

export interface ShieldErrorDetails {
  [key: string]: unknown;
}

/**
 * Structured error thrown by Shield helpers when strict throwing mode is used.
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
