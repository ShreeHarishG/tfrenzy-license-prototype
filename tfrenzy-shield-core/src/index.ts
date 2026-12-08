export {
  decryptAssetBuffer,
  decryptAssetFileToBuffer,
  encryptAssetBuffer,
  encryptAssetFile,
  inferAssetType,
  TFENC_ALG,
  TFENC_DEFAULT_CHUNK_SIZE,
  TFENC_MAGIC,
  TFENC_SUFFIX,
  type AssetType,
  type DecryptAssetOptions,
  type EncryptAssetOptions,
  type EncryptedAssetHeader,
} from "./assets/asset-cipher.js";
export {
  canonicalizeJcsBytes,
  decodeBase64UrlStrict,
} from "./crypto/canonicalize.js";
export {
  decodeRequestCode,
  encodeRequestCode,
  isCompactResponseToken,
  REQUEST_PREFIX,
  TOKEN_VERSION,
  verifyAndDecryptResponseToken,
  type DecryptTokenResult,
  type RequestCodePayload,
  type ResponseTokenType,
} from "./crypto/token-codec.js";
export {
  ED25519_SIGNATURE_BYTE_LENGTH,
  resolveKeyFromKeyring,
  tryParseEd25519PublicKey,
  verifyPayloadSignature,
  type KeyLookupResult,
  type KeyStatus,
  type PublicKeyParseResult,
  type TrustedKeyEntry,
  type TrustedKeyring,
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
  getDeviceKeyPath,
  getOrCreateDeviceKeyPair,
  x25519PrivateKeyFromRawB64,
  x25519PublicKeyFromRawB64,
  type DeviceKeyOptions,
  type DeviceKeyPair,
} from "./device/device-keys.js";
export {
  SHIELD_FAILURE_CODES,
  ShieldError,
  type ShieldErrorDetails,
  type ShieldFailureCode,
  type ShieldVerificationCode,
} from "./license/license-errors.js";
export {
  ActivationTokenPayloadSchema,
  isValidIsoTimestamp,
  IsoTimestampSchema,
  KeyringEntrySchema,
  KeyringFileSchema,
  KeyUpdateTokenPayloadSchema,
  LicensePayloadSchema,
  ResetTokenPayloadSchema,
  SignedLicenseEnvelopeSchema,
  SUPPORTED_SCHEMA_VERSION,
  TOKEN_SCHEMA_VERSION,
  type ActivationTokenPayload,
  type KeyringFile,
  type KeyUpdateTokenPayload,
  type LicensePayload,
  type ResetTokenPayload,
  type SignedLicenseEnvelope,
} from "./license/license-schema.js";
export {
  verifyActivationToken,
  verifyLicenseFile,
  verifyLicenseJson,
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
export {
  consumePendingChallenge,
  getChallengeStatePath,
  issuePendingChallenge,
  type ChallengeAction,
  type ChallengeRecord,
  type ChallengeStateOptions,
} from "./state/challenge-state.js";
export {
  checkAndAdvanceClockState,
  DEFAULT_CLOCK_ROLLBACK_TOLERANCE_MS,
  getClockStatePath,
  readClockState,
  type ClockCheckResult,
  type ClockStateOptions,
  type ClockStateRecord,
} from "./state/clock-state.js";
export {
  getPasswordStatePath,
  hasAdminPassword,
  setAdminPassword,
  verifyAdminPassword,
  type PasswordStateOptions,
} from "./state/password-state.js";
