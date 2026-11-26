import { sign } from "node:crypto";
import canonicalize from "canonicalize";
import { assertEd25519PrivateKeyPem } from "./key-generation.js";

/**
 * Canonicalizes a JSON payload using RFC 8785 (JCS) and signs the UTF-8 bytes with Ed25519.
 * Returns a base64url-encoded detached signature.
 */
export function signPayloadJcs(
  payload: Record<string, unknown>,
  privateKeyPem: string,
): string {
  const jcsString = canonicalize(payload);
  if (typeof jcsString !== "string" || jcsString.length === 0) {
    throw new Error("Failed to canonicalize payload per RFC 8785.");
  }
  const privateKey = assertEd25519PrivateKeyPem(privateKeyPem);
  const signature = sign(null, Buffer.from(jcsString, "utf8"), privateKey);
  return signature.toString("base64url");
}
