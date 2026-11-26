import { randomUUID } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  canonicalizeJson,
  encodeBase64Url,
  signPayloadBytes,
} from "../crypto/signing.js";
import {
  LICENSE_ENVELOPE_FORMAT,
  LICENSE_PAYLOAD_ENCODING,
  LICENSE_SIGNATURE_ALGORITHM,
  LicensePayloadSchema,
  SUPPORTED_SCHEMA_VERSION,
  type LicensePayload,
  type LicenseType,
  type SignedLicenseEnvelope,
} from "./license-schema.js";

export interface CreateLicenseInput {
  licenseId?: string;
  productId: string;
  customerId: string;
  licenseType?: LicenseType;
  issuedAt?: string;
  expiresAt: string;
  machineId: string;
  enabledFeatures?: string[];
  maximumActivations?: number;
}

/**
 * Builds and validates a v1.0 license payload with sensible defaults.
 */
export function createLicensePayload(input: CreateLicenseInput): LicensePayload {
  const uniqueFeatures = Array.from(
    new Set((input.enabledFeatures ?? []).map((f) => f.trim()).filter(Boolean)),
  ).sort();

  const candidate: LicensePayload = {
    schemaVersion: SUPPORTED_SCHEMA_VERSION,
    licenseId: input.licenseId?.trim() || `lic_${randomUUID()}`,
    productId: input.productId.trim(),
    customerId: input.customerId.trim(),
    licenseType: input.licenseType ?? "standard",
    issuedAt: input.issuedAt ?? new Date().toISOString(),
    expiresAt: input.expiresAt,
    machineId: input.machineId.trim(),
    enabledFeatures: uniqueFeatures,
    maximumActivations: input.maximumActivations ?? 1,
  };

  return LicensePayloadSchema.parse(candidate);
}

/**
 * Deterministically serializes and signs a license payload with an Ed25519 private key.
 * Note: For standard issuance use createLicensePayload() first. Accepting a generic
 * record here also allows signing raw payloads in compatibility/negative tests.
 */
export function signLicensePayload(
  payload: LicensePayload,
  privateKeyPem: string,
): SignedLicenseEnvelope {
  const validated = LicensePayloadSchema.parse(payload);
  return signCanonicalPayloadBytes(validated, privateKeyPem);
}

/**
 * Signs an arbitrary payload object deterministically (useful for testing
 * unsupported schema versions signed with a valid issuer key).
 */
export function signRawLicensePayload(
  payload: Record<string, unknown>,
  privateKeyPem: string,
): SignedLicenseEnvelope {
  return signCanonicalPayloadBytes(payload, privateKeyPem);
}

function signCanonicalPayloadBytes(
  payload: Record<string, unknown>,
  privateKeyPem: string,
): SignedLicenseEnvelope {
  const canonicalJson = canonicalizeJson(payload);
  const rawPayloadBytes = Buffer.from(canonicalJson, "utf8");
  const signatureBytes = signPayloadBytes(rawPayloadBytes, privateKeyPem);

  return {
    format: LICENSE_ENVELOPE_FORMAT,
    payloadEncoding: LICENSE_PAYLOAD_ENCODING,
    payloadBytes: encodeBase64Url(rawPayloadBytes),
    signatureAlgorithm: LICENSE_SIGNATURE_ALGORITHM,
    signature: encodeBase64Url(signatureBytes),
  };
}

/**
 * Creates and signs a new license envelope from customer/product inputs.
 */
export function generateSignedLicense(
  input: CreateLicenseInput,
  privateKeyPem: string,
): { payload: LicensePayload; envelope: SignedLicenseEnvelope } {
  const payload = createLicensePayload(input);
  const envelope = signLicensePayload(payload, privateKeyPem);
  return { payload, envelope };
}

/**
 * Writes a signed license envelope to disk as formatted JSON.
 */
export async function writeLicenseFile(
  filePath: string,
  envelope: SignedLicenseEnvelope,
): Promise<string> {
  const resolvedPath = path.resolve(filePath);
  await mkdir(path.dirname(resolvedPath), { recursive: true });
  await writeFile(resolvedPath, `${JSON.stringify(envelope, null, 2)}\n`, "utf8");
  return resolvedPath;
}

/**
 * Reads a raw license file from disk as UTF-8 text.
 */
export async function readLicenseFileText(filePath: string): Promise<string> {
  return readFile(path.resolve(filePath), "utf8");
}

