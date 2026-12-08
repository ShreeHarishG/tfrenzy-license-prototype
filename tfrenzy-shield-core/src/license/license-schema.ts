import { z } from "zod";

export const SUPPORTED_SCHEMA_VERSION = "2.0" as const;
export const TOKEN_SCHEMA_VERSION = "2.2" as const;

const ISO_TIMESTAMP_WITH_TZ_REGEX =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})$/;

/**
 * Validates an ISO-8601 timestamp with explicit timezone and real calendar date.
 */
export function isValidIsoTimestamp(value: string): boolean {
  const match = ISO_TIMESTAMP_WITH_TZ_REGEX.exec(value);
  if (!match) {
    return false;
  }

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);

  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
    return false;
  }

  const probe = new Date(Date.UTC(year, month - 1, day));
  if (
    probe.getUTCFullYear() !== year ||
    probe.getUTCMonth() !== month - 1 ||
    probe.getUTCDate() !== day
  ) {
    return false;
  }

  return Number.isFinite(Date.parse(value));
}

export const IsoTimestampSchema = z
  .string()
  .min(1)
  .refine(isValidIsoTimestamp, {
    message:
      "Must be a valid ISO-8601 timestamp with timezone (e.g. 2027-12-31T23:59:59Z)",
  });

export const LicensePayloadSchema = z
  .object({
    schemaVersion: z.literal(SUPPORTED_SCHEMA_VERSION),
    keyId: z.string().trim().min(1).max(128),
    productId: z.string().trim().min(1).max(128),
    installationId: z.string().trim().min(1).max(256),
    issuedAt: IsoTimestampSchema,
    expiresAt: IsoTimestampSchema,
  })
  .strict()
  .superRefine((data, ctx) => {
    const issuedMs = Date.parse(data.issuedAt);
    const expiresMs = Date.parse(data.expiresAt);
    if (expiresMs <= issuedMs) {
      ctx.addIssue({
        code: "custom",
        path: ["expiresAt"],
        message: "expiresAt must be strictly later than issuedAt",
      });
    }
  });

export type LicensePayload = z.infer<typeof LicensePayloadSchema>;

/**
 * Outer license.json envelope carrying the JSON payload object and detached Ed25519 signature.
 * Payload fields are never trusted until the signature over RFC 8785 JCS bytes verifies.
 */
export const SignedLicenseEnvelopeSchema = z
  .object({
    payload: z.record(z.string(), z.unknown()),
    signature: z.string().min(1),
  })
  .strict();

export type SignedLicenseEnvelope = z.infer<typeof SignedLicenseEnvelopeSchema>;

export const KeyringEntrySchema = z.union([
  z.string().min(1),
  z
    .object({
      publicKey: z.string().min(1),
      status: z.enum(["active", "revoked"]).optional(),
    })
    .strict(),
]);

export const KeyringFileSchema = z
  .object({
    keys: z.record(z.string().min(1), KeyringEntrySchema),
  })
  .strict();

export type KeyringFile = z.infer<typeof KeyringFileSchema>;

export const ActivationTokenPayloadSchema = z
  .object({
    schemaVersion: z.literal(TOKEN_SCHEMA_VERSION),
    keyId: z.string().trim().min(1).max(128),
    productId: z.string().trim().min(1).max(128),
    installationId: z.string().trim().min(1).max(256),
    challengeNonce: z.string().trim().min(1).optional(),
    issuedAt: IsoTimestampSchema,
    expiresAt: IsoTimestampSchema,
    assetKeys: z
      .record(z.string().trim().min(1).max(64), z.string().trim().min(1))
      .optional(),
  })
  .strict()
  .superRefine((data, ctx) => {
    if (Date.parse(data.expiresAt) <= Date.parse(data.issuedAt)) {
      ctx.addIssue({
        code: "custom",
        path: ["expiresAt"],
        message: "expiresAt must be strictly later than issuedAt",
      });
    }
    if (data.assetKeys) {
      for (const [akId, akVal] of Object.entries(data.assetKeys)) {
        const raw = Buffer.from(akVal, "base64url");
        if (raw.toString("base64url") !== akVal || raw.byteLength !== 32) {
          ctx.addIssue({
            code: "custom",
            path: ["assetKeys", akId],
            message: "Each assetKey must be a 32-byte base64url secret",
          });
        }
      }
    }
  });

export const ResetTokenPayloadSchema = z
  .object({
    schemaVersion: z.literal(TOKEN_SCHEMA_VERSION),
    action: z.literal("reset-password"),
    productId: z.string().trim().min(1).max(128),
    installationId: z.string().trim().min(1).max(256),
    challengeNonce: z.string().trim().min(1),
    issuedAt: IsoTimestampSchema,
    expiresAt: IsoTimestampSchema,
  })
  .strict();

export const KeyUpdateTokenPayloadSchema = z
  .object({
    schemaVersion: z.literal(TOKEN_SCHEMA_VERSION),
    action: z.literal("rotate-key"),
    productId: z.string().trim().min(1).max(128),
    installationId: z.string().trim().min(1).max(256),
    challengeNonce: z.string().trim().min(1),
    issuedAt: IsoTimestampSchema,
    expiresAt: IsoTimestampSchema,
    updates: z.record(
      z.string().min(1),
      z
        .object({
          publicKey: z.string().min(1),
          status: z.enum(["active", "revoked"]),
        })
        .strict(),
    ),
  })
  .strict();

export type ActivationTokenPayload = z.infer<typeof ActivationTokenPayloadSchema>;
export type ResetTokenPayload = z.infer<typeof ResetTokenPayloadSchema>;
export type KeyUpdateTokenPayload = z.infer<typeof KeyUpdateTokenPayloadSchema>;
