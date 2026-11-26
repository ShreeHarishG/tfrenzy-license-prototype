import { z } from "zod";

export const SUPPORTED_SCHEMA_VERSION = "1.0" as const;
export const LICENSE_ENVELOPE_FORMAT = "tfrenzy-shield-license-v1" as const;
export const LICENSE_PAYLOAD_ENCODING = "base64url" as const;
export const LICENSE_SIGNATURE_ALGORITHM = "Ed25519" as const;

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

  // Validate real calendar day in UTC for the given year/month (prevents Feb 31 rollover).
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

export const LicenseTypeSchema = z.enum(["trial", "standard", "enterprise"]);
export type LicenseType = z.infer<typeof LicenseTypeSchema>;

export const IsoTimestampSchema = z
  .string()
  .min(1)
  .refine(isValidIsoTimestamp, {
    message: "Must be a valid ISO-8601 timestamp with timezone (e.g. 2027-12-31T23:59:59Z)",
  });

export const LicensePayloadSchema = z
  .object({
    schemaVersion: z.literal(SUPPORTED_SCHEMA_VERSION),
    licenseId: z.string().trim().min(1).max(128),
    productId: z.string().trim().min(1).max(128),
    customerId: z.string().trim().min(1).max(128),
    licenseType: LicenseTypeSchema,
    issuedAt: IsoTimestampSchema,
    expiresAt: IsoTimestampSchema,
    machineId: z.string().trim().min(1).max(256),
    enabledFeatures: z.array(z.string().trim().min(1).max(128)),
    maximumActivations: z.number().int().min(1).max(100000),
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

export const SignedLicenseEnvelopeSchema = z
  .object({
    format: z.literal(LICENSE_ENVELOPE_FORMAT),
    payloadEncoding: z.literal(LICENSE_PAYLOAD_ENCODING),
    payloadBytes: z.string().min(1),
    signatureAlgorithm: z.literal(LICENSE_SIGNATURE_ALGORITHM),
    signature: z.string().min(1),
  })
  .strict();

export type SignedLicenseEnvelope = z.infer<typeof SignedLicenseEnvelopeSchema>;

