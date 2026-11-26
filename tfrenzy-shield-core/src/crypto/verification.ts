import { verify, type KeyObject } from "node:crypto";
import { parseEd25519PublicKeyObject } from "./key-generation.js";

export const ED25519_SIGNATURE_BYTE_LENGTH = 64;

export type PublicKeyParseResult =
  | { ok: true; key: KeyObject }
  | { ok: false; reason: "missing" | "invalid"; message: string };

/**
 * Safely parses and validates an Ed25519 public key PEM without throwing.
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
    const key = parseEd25519PublicKeyObject(publicKeyPem);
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
 * Verifies an Ed25519 signature over the exact raw payload bytes.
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

