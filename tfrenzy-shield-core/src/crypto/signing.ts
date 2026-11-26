import { sign } from "node:crypto";
import { parseEd25519PrivateKeyObject } from "./key-generation.js";

const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;

/**
 * Deterministic canonical JSON serializer.
 * Sorts object keys lexicographically at every level and rejects non-finite numbers
 * or unsupported runtime types so signed payload bytes are reproducible.
 */
export function canonicalizeJson(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null) {
    return "null";
  }

  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) {
        throw new Error("Cannot canonicalize non-finite number in license payload");
      }
      return JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "object":
      break;
    default:
      throw new Error(`Unsupported value type in license payload: ${typeof value}`);
  }

  if (seen.has(value)) {
    throw new Error("Circular reference detected in license payload");
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      const items = value.map((item) =>
        item === undefined ? "null" : canonicalizeJson(item, seen),
      );
      return `[${items.join(",")}]`;
    }

    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort();
    const entries: string[] = [];

    for (const key of sortedKeys) {
      const propValue = record[key];
      if (propValue === undefined) {
        continue;
      }
      entries.push(`${JSON.stringify(key)}:${canonicalizeJson(propValue, seen)}`);
    }

    return `{${entries.join(",")}}`;
  } finally {
    seen.delete(value);
  }
}

/**
 * Encodes raw bytes as unpadded base64url.
 */
export function encodeBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/**
 * Decodes an unpadded base64url string strictly without silently stripping invalid chars.
 * Returns null if the input is not valid base64url.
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

/**
 * Signs raw payload bytes using an Ed25519 PKCS#8 private key PEM.
 */
export function signPayloadBytes(
  payloadBytes: Uint8Array,
  privateKeyPem: string,
): Buffer {
  if (!privateKeyPem || privateKeyPem.trim().length === 0) {
    throw new Error("Private signing key must not be empty");
  }

  // Never include private key content in thrown errors.
  const privateKey = parseEd25519PrivateKeyObject(privateKeyPem);
  return sign(null, payloadBytes, privateKey);
}

