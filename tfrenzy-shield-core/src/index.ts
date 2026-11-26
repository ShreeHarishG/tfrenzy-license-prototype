export {
  computePublicKeyFingerprint,
  generateAndSaveKeyPair,
  generateEd25519KeyPair,
  parseEd25519PrivateKeyObject,
  parseEd25519PublicKeyObject,
  type Ed25519KeyPair,
  type SaveKeyPairOptions,
  type SavedKeyPairResult,
} from "./crypto/key-generation.js";
export {
  canonicalizeJson,
  decodeBase64UrlStrict,
  encodeBase64Url,
  signPayloadBytes,
} from "./crypto/signing.js";
export {
  ED25519_SIGNATURE_BYTE_LENGTH,
  tryParseEd25519PublicKey,
  verifyPayloadSignature,
  type PublicKeyParseResult,
} from "./crypto/verification.js";
export {
  generateInstallationId,
  getDefaultShieldDataDir,
  getInstallationIdPath,
  getOrCreateInstallationId,
  readInstallationId,
  type DeviceIdentityOptions,
  type InstallationIdentity,
} from "./device/device-identity.js";
export {
  SHIELD_FAILURE_CODES,
  ShieldError,
  type ShieldErrorDetails,
  type ShieldFailureCode,
  type ShieldVerificationCode,
} from "./license/license-errors.js";
export {
  createLicensePayload,
  generateSignedLicense,
  readLicenseFileText,
  signLicensePayload,
  signRawLicensePayload,
  writeLicenseFile,
  type CreateLicenseInput,
} from "./license/license-generator.js";
export {
  isValidIsoTimestamp,
  IsoTimestampSchema,
  LICENSE_ENVELOPE_FORMAT,
  LICENSE_PAYLOAD_ENCODING,
  LICENSE_SIGNATURE_ALGORITHM,
  LicensePayloadSchema,
  LicenseTypeSchema,
  SignedLicenseEnvelopeSchema,
  SUPPORTED_SCHEMA_VERSION,
  type LicensePayload,
  type LicenseType,
  type SignedLicenseEnvelope,
} from "./license/license-schema.js";
export {
  inspectLicenseJson,
  verifyLicenseFile,
  verifyLicenseJson,
  type LicenseInspectionResult,
  type LicenseVerificationFailure,
  type LicenseVerificationResult,
  type LicenseVerificationSuccess,
  type VerifyLicenseOptions,
} from "./license/license-validator.js";
export {
  ShieldClient,
  type ShieldClientOptions,
  type VerifyCallOptions,
} from "./sdk/shield-client.js";

