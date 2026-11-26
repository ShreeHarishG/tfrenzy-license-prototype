import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { signPayloadJcs } from "./signing.js";

export const SCHEMA_VERSION = "2.0" as const;

const IssueLicenseInputSchema = z.object({
  keyId: z.string().trim().min(1),
  productId: z.string().trim().min(1),
  installationId: z.string().trim().min(1),
  issuedAt: z.string().trim().min(1),
  expiresAt: z.string().trim().min(1),
  features: z.array(z.string().trim().min(1)),
});

export interface IssueLicenseInput {
  keyId: string;
  productId: string;
  installationId: string;
  issuedAt?: string;
  expiresAt: string;
  features?: string[];
}

export interface IssuedLicensePayload {
  schemaVersion: typeof SCHEMA_VERSION;
  keyId: string;
  productId: string;
  installationId: string;
  issuedAt: string;
  expiresAt: string;
  features: string[];
}

export interface SignedLicenseDocument {
  payload: IssuedLicensePayload;
  signature: string;
}

export function issueSignedLicense(
  input: IssueLicenseInput,
  privateKeyPem: string,
): SignedLicenseDocument {
  const issuedAt = input.issuedAt ?? new Date().toISOString();
  const features = Array.from(
    new Set((input.features ?? []).map((f) => f.trim()).filter(Boolean)),
  ).sort();

  const parsed = IssueLicenseInputSchema.parse({
    keyId: input.keyId,
    productId: input.productId,
    installationId: input.installationId,
    issuedAt,
    expiresAt: input.expiresAt,
    features,
  });

  const issuedMs = Date.parse(parsed.issuedAt);
  const expiresMs = Date.parse(parsed.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    throw new Error("issuedAt and expiresAt must be valid ISO-8601 timestamps.");
  }
  if (expiresMs <= issuedMs) {
    throw new Error("expiresAt must be strictly later than issuedAt.");
  }

  const payload: IssuedLicensePayload = {
    schemaVersion: SCHEMA_VERSION,
    keyId: parsed.keyId,
    productId: parsed.productId,
    installationId: parsed.installationId,
    issuedAt: parsed.issuedAt,
    expiresAt: parsed.expiresAt,
    features: parsed.features,
  };

  const signature = signPayloadJcs(payload as unknown as Record<string, unknown>, privateKeyPem);
  return { payload, signature };
}

export async function writeSignedLicenseFile(
  outPath: string,
  doc: SignedLicenseDocument,
): Promise<string> {
  const resolved = path.resolve(outPath);
  await mkdir(path.dirname(resolved), { recursive: true });
  await writeFile(resolved, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
  return resolved;
}
