import {
  createCipheriv,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
} from "node:crypto";
import canonicalize from "canonicalize";
import { z } from "zod";
import { assertEd25519PrivateKeyPem } from "./key-generation.js";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const HKDF_SALT = Buffer.from("tfrenzy-shield-v2.2", "utf8");
const TOKEN_VERSION = "2.2" as const;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export type ResponseTokenType = "TFLIC2" | "TFRST2" | "TFKEY2";

const RequestCodeSchema = z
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

export type ClientRequestCode = z.infer<typeof RequestCodeSchema>;

function decodeB64UrlStrict(encoded: string): Buffer | null {
  if (!encoded || !BASE64URL_RE.test(encoded)) {
    return null;
  }
  const buf = Buffer.from(encoded, "base64url");
  return buf.toString("base64url") === encoded ? buf : null;
}

export function parseClientRequestCode(code: string): ClientRequestCode {
  const trimmed = code.trim();
  if (!trimmed.startsWith("TFREQ1.")) {
    throw new Error('Request code must start with "TFREQ1.".');
  }
  const raw = decodeB64UrlStrict(trimmed.slice("TFREQ1.".length));
  if (!raw) {
    throw new Error("Request code has invalid base64url encoding.");
  }
  const parsed = RequestCodeSchema.parse(JSON.parse(raw.toString("utf8")));
  const pubRaw = decodeB64UrlStrict(parsed.devicePublicKey);
  if (!pubRaw || pubRaw.byteLength !== 32) {
    throw new Error("Request code has invalid X25519 devicePublicKey.");
  }
  return parsed;
}

function encryptAndSignToken(params: {
  type: ResponseTokenType;
  keyId: string;
  privateKeyPem: string;
  devicePublicKeyB64: string;
  installationId: string;
  innerPayload: Record<string, unknown>;
}): string {
  const pubRaw = decodeB64UrlStrict(params.devicePublicKeyB64);
  if (!pubRaw || pubRaw.byteLength !== 32) {
    throw new Error("Invalid X25519 devicePublicKey.");
  }

  const clientPubKey = createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, pubRaw]),
    format: "der",
    type: "spki",
  });

  const ephemeral = generateKeyPairSync("x25519");
  const ephSpki = ephemeral.publicKey.export({ type: "spki", format: "der" });
  const ephPubB64 = ephSpki.subarray(ephSpki.byteLength - 32).toString("base64url");

  const sharedSecret = diffieHellman({
    privateKey: ephemeral.privateKey,
    publicKey: clientPubKey,
  });

  const info = Buffer.from(
    `${params.type}:${params.keyId}:${params.installationId}`,
    "utf8",
  );
  const aesKey = Buffer.from(
    hkdfSync("sha256", sharedSecret, HKDF_SALT, info, 32),
  );
  const iv = randomBytes(12);
  const aad = Buffer.from(
    `${params.type}|${params.keyId}|${ephPubB64}`,
    "utf8",
  );

  const plaintextStr = canonicalize(params.innerPayload);
  if (typeof plaintextStr !== "string") {
    throw new Error("Failed to canonicalize inner token payload.");
  }

  const cipher = createCipheriv("aes-256-gcm", aesKey, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([
    cipher.update(Buffer.from(plaintextStr, "utf8")),
    cipher.final(),
  ]);
  const authTag = cipher.getAuthTag();

  const header = {
    v: TOKEN_VERSION,
    type: params.type,
    keyId: params.keyId,
    ephemeralPublicKey: ephPubB64,
    iv: iv.toString("base64url"),
    ciphertext: ciphertext.toString("base64url"),
    authTag: authTag.toString("base64url"),
  };

  const headerJcs = canonicalize(header);
  if (typeof headerJcs !== "string") {
    throw new Error("Failed to canonicalize token header.");
  }

  const signingKey = assertEd25519PrivateKeyPem(params.privateKeyPem);
  const signature = sign(
    null,
    Buffer.from(headerJcs, "utf8"),
    signingKey,
  ).toString("base64url");

  const envelopeJcs = canonicalize({ header, signature });
  if (typeof envelopeJcs !== "string") {
    throw new Error("Failed to canonicalize token envelope.");
  }

  return `${params.type}.${Buffer.from(envelopeJcs, "utf8").toString("base64url")}`;
}

export function issueActivationToken(
  requestCode: string,
  options: {
    keyId: string;
    privateKeyPem: string;
    expiresAt: string;
    productId?: string;
    issuedAt?: string;
    assetKeys?: Record<string, string>;
  },
): { token: string; request: ClientRequestCode } {
  const req = parseClientRequestCode(requestCode);
  const issuedAt = options.issuedAt ?? new Date().toISOString();
  const productId = options.productId?.trim() || req.productId;
  const assetKeys =
    options.assetKeys && Object.keys(options.assetKeys).length > 0
      ? options.assetKeys
      : undefined;

  const token = encryptAndSignToken({
    type: "TFLIC2",
    keyId: options.keyId,
    privateKeyPem: options.privateKeyPem,
    devicePublicKeyB64: req.devicePublicKey,
    installationId: req.installationId,
    innerPayload: {
      schemaVersion: TOKEN_VERSION,
      keyId: options.keyId,
      productId,
      installationId: req.installationId,
      challengeNonce: req.challengeNonce,
      issuedAt,
      expiresAt: options.expiresAt,
      ...(assetKeys ? { assetKeys } : {}),
    },
  });

  return { token, request: req };
}

export function issuePasswordResetToken(
  requestCode: string,
  options: {
    keyId: string;
    privateKeyPem: string;
    ttlMinutes?: number;
    issuedAt?: string;
  },
): { token: string; request: ClientRequestCode; expiresAt: string } {
  const req = parseClientRequestCode(requestCode);
  const now = options.issuedAt ? new Date(options.issuedAt) : new Date();
  const ttlMinutes = options.ttlMinutes ?? 30;
  const expiresAt = new Date(
    now.getTime() + ttlMinutes * 60 * 1000,
  ).toISOString();

  const token = encryptAndSignToken({
    type: "TFRST2",
    keyId: options.keyId,
    privateKeyPem: options.privateKeyPem,
    devicePublicKeyB64: req.devicePublicKey,
    installationId: req.installationId,
    innerPayload: {
      schemaVersion: TOKEN_VERSION,
      action: "reset-password",
      productId: req.productId,
      installationId: req.installationId,
      challengeNonce: req.challengeNonce,
      issuedAt: now.toISOString(),
      expiresAt,
    },
  });

  return { token, request: req, expiresAt };
}

export function issueKeyUpdateToken(
  requestCode: string,
  options: {
    keyId: string;
    privateKeyPem: string;
    updates: Record<string, { publicKey: string; status: "active" | "revoked" }>;
    ttlDays?: number;
    issuedAt?: string;
  },
): { token: string; request: ClientRequestCode; expiresAt: string } {
  const req = parseClientRequestCode(requestCode);
  const now = options.issuedAt ? new Date(options.issuedAt) : new Date();
  const ttlDays = options.ttlDays ?? 7;
  const expiresAt = new Date(
    now.getTime() + ttlDays * 24 * 60 * 60 * 1000,
  ).toISOString();

  const token = encryptAndSignToken({
    type: "TFKEY2",
    keyId: options.keyId,
    privateKeyPem: options.privateKeyPem,
    devicePublicKeyB64: req.devicePublicKey,
    installationId: req.installationId,
    innerPayload: {
      schemaVersion: TOKEN_VERSION,
      action: "rotate-key",
      productId: req.productId,
      installationId: req.installationId,
      challengeNonce: req.challengeNonce,
      issuedAt: now.toISOString(),
      expiresAt,
      updates: options.updates,
    },
  });

  return { token, request: req, expiresAt };
}
