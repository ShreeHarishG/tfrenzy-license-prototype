import { createPublicKey, verify, type KeyObject } from "node:crypto";

export const ED25519_SIGNATURE_BYTE_LENGTH = 64;

export type KeyStatus = "active" | "revoked";

export interface TrustedKeyEntry {
  publicKey: string;
  status?: KeyStatus | undefined;
}

export type TrustedKeyring = Record<string, string | TrustedKeyEntry>;

export type PublicKeyParseResult =
  | { ok: true; key: KeyObject }
  | { ok: false; reason: "missing" | "invalid"; message: string };

export type KeyLookupResult =
  | { ok: true; keyId: string; key: KeyObject }
  | {
      ok: false;
      code:
        | "MISSING_KEYRING"
        | "MISSING_KEY_ID"
        | "UNKNOWN_KEY_ID"
        | "REVOKED_KEY_ID"
        | "INVALID_PUBLIC_KEY";
      message: string;
    };

/**
 * Safely parses and validates an Ed25519 SPKI public key PEM string.
 */
export function tryParseEd25519PublicKey(
  publicKeyPem: string | undefined | null,
): PublicKeyParseResult {
  if (typeof publicKeyPem !== "string" || publicKeyPem.trim().length === 0) {
    return {
      ok: false,
      reason: "missing",
      message: "Public verification key is missing or empty.",
    };
  }

  try {
    const key = createPublicKey({ key: publicKeyPem, format: "pem" });
    if (key.type !== "public" || key.asymmetricKeyType !== "ed25519") {
      return {
        ok: false,
        reason: "invalid",
        message: `Expected an Ed25519 public key, received ${key.type}/${key.asymmetricKeyType ?? "unknown"}.`,
      };
    }
    return { ok: true, key };
  } catch (error) {
    const detail = error instanceof Error ? error.message : "Invalid PEM key";
    return {
      ok: false,
      reason: "invalid",
      message: `Public verification key is invalid: ${detail}`,
    };
  }
}

/**
 * Resolves and validates a public verification key from a trusted keyring by keyId.
 */
export function resolveKeyFromKeyring(
  keyring: TrustedKeyring | undefined | null,
  keyId: unknown,
): KeyLookupResult {
  if (!keyring || Object.keys(keyring).length === 0) {
    return {
      ok: false,
      code: "MISSING_KEYRING",
      message: "Trusted public keyring is missing or empty.",
    };
  }

  if (typeof keyId !== "string" || keyId.trim().length === 0) {
    return {
      ok: false,
      code: "MISSING_KEY_ID",
      message: "License payload is missing a non-empty keyId.",
    };
  }

  const normalizedKeyId = keyId.trim();
  const entry = Object.prototype.hasOwnProperty.call(keyring, normalizedKeyId)
    ? keyring[normalizedKeyId]
    : undefined;

  if (!entry) {
    return {
      ok: false,
      code: "UNKNOWN_KEY_ID",
      message: `Key ID "${normalizedKeyId}" is not present in the trusted keyring.`,
    };
  }

  const pem = typeof entry === "string" ? entry : entry.publicKey;
  const status: KeyStatus =
    typeof entry === "string" ? "active" : (entry.status ?? "active");

  if (status === "revoked") {
    return {
      ok: false,
      code: "REVOKED_KEY_ID",
      message: `Key ID "${normalizedKeyId}" has been revoked.`,
    };
  }

  const parsed = tryParseEd25519PublicKey(pem);
  if (!parsed.ok) {
    return {
      ok: false,
      code: "INVALID_PUBLIC_KEY",
      message: `Public key for keyId "${normalizedKeyId}" is invalid: ${parsed.message}`,
    };
  }

  return { ok: true, keyId: normalizedKeyId, key: parsed.key };
}

/**
 * Verifies a detached Ed25519 signature over exact canonical JCS payload bytes.
 */
export function verifyPayloadSignature(
  payloadBytes: Uint8Array,
  signatureBytes: Uint8Array,
  publicKey: KeyObject,
): boolean {
  if (signatureBytes.byteLength !== ED25519_SIGNATURE_BYTE_LENGTH) {
    return false;
  }

  try {
    return verify(null, payloadBytes, publicKey, signatureBytes);
  } catch {
    return false;
  }
}
