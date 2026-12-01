import { createDecipheriv, diffieHellman, hkdfSync } from "node:crypto";
import { z } from "zod";
import {
  x25519PrivateKeyFromRawB64,
  x25519PublicKeyFromRawB64,
} from "../device/device-keys.js";
import {
  ED25519_SIGNATURE_BYTE_LENGTH,
  resolveKeyFromKeyring,
  verifyPayloadSignature,
  type TrustedKeyring,
} from "./verification.js";
import { canonicalizeJcsBytes, decodeBase64UrlStrict } from "./canonicalize.js";

export const TOKEN_VERSION = "2.2" as const;
export const REQUEST_PREFIX = "TFREQ1." as const;
export type ResponseTokenType = "TFLIC2" | "TFRST2" | "TFKEY2";

const HKDF_SALT = Buffer.from("tfrenzy-shield-v2.2", "utf8");

export const RequestCodeSchema = z
  .object({
    v: z.literal(TOKEN_VERSION),
    action: z.enum(["activate", "reset-password", "rotate-key"]),
    productId: z.string().trim().min(1).max(128),
    installationId: z.string().trim().min(1).max(256),
    devicePublicKey: z.string().min(1),
    challengeNonce: z.string().min(1),
    createdAt: z.string().min(1),
  })
  .strict();

export type RequestCodePayload = z.infer<typeof RequestCodeSchema>;

const TokenHeaderSchema = z
  .object({
    v: z.literal(TOKEN_VERSION),
    type: z.enum(["TFLIC2", "TFRST2", "TFKEY2"]),
    keyId: z.string().trim().min(1),
    ephemeralPublicKey: z.string().min(1),
    iv: z.string().min(1),
    ciphertext: z.string().min(1),
    authTag: z.string().min(1),
  })
  .strict();

const TokenEnvelopeSchema = z
  .object({
    header: TokenHeaderSchema,
    signature: z.string().min(1),
  })
  .strict();

export function encodeRequestCode(payload: RequestCodePayload): string {
  const validated = RequestCodeSchema.parse(payload);
  const bytes = canonicalizeJcsBytes(validated);
  return `${REQUEST_PREFIX}${bytes.toString("base64url")}`;
}

export function decodeRequestCode(code: string): RequestCodePayload {
  const trimmed = code.trim();
  if (!trimmed.startsWith(REQUEST_PREFIX)) {
    throw new Error('Request code must start with "TFREQ1.".');
  }
  const rawB64 = trimmed.slice(REQUEST_PREFIX.length);
  const rawBytes = decodeBase64UrlStrict(rawB64);
  if (!rawBytes) {
    throw new Error("Request code contains invalid base64url encoding.");
  }
  const parsed = JSON.parse(rawBytes.toString("utf8")) as unknown;
  const validated = RequestCodeSchema.parse(parsed);
  x25519PublicKeyFromRawB64(validated.devicePublicKey);
  return validated;
}

export function isCompactResponseToken(input: string): boolean {
  const trimmed = input.trim();
  return (
    trimmed.startsWith("TFLIC2.") ||
    trimmed.startsWith("TFRST2.") ||
    trimmed.startsWith("TFKEY2.")
  );
}

export type DecryptTokenResult =
  | {
      ok: true;
      type: ResponseTokenType;
      keyId: string;
      payload: Record<string, unknown>;
    }
  | {
      ok: false;
      code:
        | "INVALID_TOKEN_FORMAT"
        | "MISSING_KEYRING"
        | "MISSING_KEY_ID"
        | "UNKNOWN_KEY_ID"
        | "REVOKED_KEY_ID"
        | "INVALID_PUBLIC_KEY"
        | "INVALID_SIGNATURE"
        | "DECRYPTION_FAILED"
        | "MALFORMED_PAYLOAD";
      message: string;
    };

/**
 * Verifies a compact v0.22 response token (TFLIC2./TFRST2./TFKEY2.):
 * 1. Parses envelope & checks prefix matches header.type
 * 2. Looks up keyId in trusted keyring
 * 3. Verifies Ed25519 signature over RFC 8785 JCS bytes of header FIRST
 * 4. Derives AES-256-GCM key via X25519 ECDH + HKDF-SHA256 and decrypts ciphertext
 */
export function verifyAndDecryptResponseToken(
  tokenString: string,
  options: {
    keyring: TrustedKeyring | undefined | null;
    expectedInstallationId: string;
    devicePrivateKeyB64: string;
    expectedType?: ResponseTokenType;
  },
): DecryptTokenResult {
  const trimmed = tokenString.trim();
  const dotIdx = trimmed.indexOf(".");
  if (dotIdx <= 0) {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: "Token is missing a type prefix.",
    };
  }

  const prefix = trimmed.slice(0, dotIdx);
  const bodyB64 = trimmed.slice(dotIdx + 1);
  if (prefix !== "TFLIC2" && prefix !== "TFRST2" && prefix !== "TFKEY2") {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: `Unsupported token prefix "${prefix}".`,
    };
  }

  if (options.expectedType && prefix !== options.expectedType) {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: `Expected a ${options.expectedType} token, received ${prefix}.`,
    };
  }

  const envBytes = decodeBase64UrlStrict(bodyB64);
  if (!envBytes) {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: "Token body is not valid base64url.",
    };
  }

  let envObj: unknown;
  try {
    envObj = JSON.parse(envBytes.toString("utf8"));
  } catch {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: "Token body does not contain valid JSON.",
    };
  }

  const envCheck = TokenEnvelopeSchema.safeParse(envObj);
  if (!envCheck.success || envCheck.data.header.type !== prefix) {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: "Token envelope structure is invalid.",
    };
  }

  const { header, signature } = envCheck.data;

  // 1. Keyring lookup by keyId
  const keyLookup = resolveKeyFromKeyring(options.keyring, header.keyId);
  if (!keyLookup.ok) {
    return { ok: false, code: keyLookup.code, message: keyLookup.message };
  }

  // 2. Verify Ed25519 signature over RFC 8785 JCS bytes of header BEFORE decrypting
  const sigBytes = decodeBase64UrlStrict(signature);
  if (!sigBytes || sigBytes.byteLength !== ED25519_SIGNATURE_BYTE_LENGTH) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: "Token signature encoding or length is invalid.",
    };
  }

  const headerJcsBytes = canonicalizeJcsBytes(header);
  if (!verifyPayloadSignature(headerJcsBytes, sigBytes, keyLookup.key)) {
    return {
      ok: false,
      code: "INVALID_SIGNATURE",
      message: "Token Ed25519 signature verification failed.",
    };
  }

  // 3. Decrypt AES-256-GCM using ECDH(clientDevicePriv, vendorEphemeralPub)
  const iv = decodeBase64UrlStrict(header.iv);
  const ciphertext = decodeBase64UrlStrict(header.ciphertext);
  const authTag = decodeBase64UrlStrict(header.authTag);
  if (!iv || iv.byteLength !== 12 || !ciphertext || !authTag || authTag.byteLength !== 16) {
    return {
      ok: false,
      code: "INVALID_TOKEN_FORMAT",
      message: "Encrypted token parameters are invalid.",
    };
  }

  let plaintext: Buffer;
  try {
    const devPriv = x25519PrivateKeyFromRawB64(options.devicePrivateKeyB64);
    const ephPub = x25519PublicKeyFromRawB64(header.ephemeralPublicKey);
    const sharedSecret = diffieHellman({
      privateKey: devPriv,
      publicKey: ephPub,
    });
    const info = Buffer.from(
      `${header.type}:${header.keyId}:${options.expectedInstallationId}`,
      "utf8",
    );
    const aesKey = Buffer.from(
      hkdfSync("sha256", sharedSecret, HKDF_SALT, info, 32),
    );
    const aad = Buffer.from(
      `${header.type}|${header.keyId}|${header.ephemeralPublicKey}`,
      "utf8",
    );

    const decipher = createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    return {
      ok: false,
      code: "DECRYPTION_FAILED",
      message:
        "Could not decrypt token for this installation (wrong device or corrupted token).",
    };
  }

  try {
    const parsed = JSON.parse(plaintext.toString("utf8")) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return {
        ok: false,
        code: "MALFORMED_PAYLOAD",
        message: "Decrypted token payload must be a JSON object.",
      };
    }
    return {
      ok: true,
      type: header.type,
      keyId: header.keyId,
      payload: parsed as Record<string, unknown>,
    };
  } catch {
    return {
      ok: false,
      code: "MALFORMED_PAYLOAD",
      message: "Decrypted token payload is not valid JSON.",
    };
  }
}
