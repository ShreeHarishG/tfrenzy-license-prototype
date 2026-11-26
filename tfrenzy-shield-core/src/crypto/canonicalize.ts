import canonicalize from "canonicalize";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Canonicalizes a JSON-compatible value according to RFC 8785 (JCS)
 * and returns its exact UTF-8 byte representation.
 */
export function canonicalizeJcsBytes(value: unknown): Buffer {
  const serialized = canonicalize(value);
  if (typeof serialized !== "string" || serialized.length === 0) {
    throw new Error("Value cannot be canonicalized according to RFC 8785 (JCS).");
  }
  return Buffer.from(serialized, "utf8");
}

/**
 * Strictly decodes an unpadded base64url string into raw bytes.
 * Returns null on invalid characters, padding, or non-canonical tails.
 */
export function decodeBase64UrlStrict(encoded: string): Buffer | null {
  if (encoded.length === 0 || !BASE64URL_PATTERN.test(encoded)) {
    return null;
  }
  const decoded = Buffer.from(encoded, "base64url");
  if (decoded.toString("base64url") !== encoded) {
    return null;
  }
  return decoded;
}
