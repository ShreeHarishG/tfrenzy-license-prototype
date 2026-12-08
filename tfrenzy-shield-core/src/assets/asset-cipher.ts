import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { mkdir, open, stat } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { canonicalizeJcsBytes, decodeBase64UrlStrict } from "../crypto/canonicalize.js";
import { ShieldError } from "../license/license-errors.js";

export const TFENC_MAGIC = Buffer.from("TFENC001", "ascii");
export const TFENC_ALG = "aes-256-gcm-chunked" as const;
export const TFENC_DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024; // 4 MiB
export const TFENC_MIN_CHUNK_SIZE = 4096;
export const TFENC_MAX_CHUNK_SIZE = 64 * 1024 * 1024;
export const TFENC_MAX_HEADER_BYTES = 64 * 1024;
export const TFENC_TAG_BYTES = 16;
export const TFENC_SUFFIX = ".tfenc";

export type AssetType = "pt" | "safetensors" | "pickle" | "image" | "raw";

const AssetHeaderSchema = z
  .object({
    v: z.literal(1),
    alg: z.literal(TFENC_ALG),
    productId: z.string().trim().min(1).max(128),
    keyId: z.string().trim().min(1).max(64),
    assetType: z.enum(["pt", "safetensors", "pickle", "image", "raw"]),
    originalName: z.string().trim().min(1).max(512),
    chunkSize: z
      .number()
      .int()
      .min(TFENC_MIN_CHUNK_SIZE)
      .max(TFENC_MAX_CHUNK_SIZE),
    plaintextSize: z.number().int().min(0),
    chunkCount: z.number().int().min(1),
    fileSalt: z.string().min(1),
    noncePrefix: z.string().min(1),
  })
  .strict();

export type EncryptedAssetHeader = z.infer<typeof AssetHeaderSchema>;

const PT_EXTS = new Set([".pt", ".pth", ".bin", ".ckpt"]);
const PICKLE_EXTS = new Set([".pkl", ".pickle"]);
const IMAGE_EXTS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".webp",
  ".bmp",
  ".tif",
  ".tiff",
  ".gif",
]);

/**
 * Infers TFrenzy asset classification from a filename extension.
 */
export function inferAssetType(filePath: string): AssetType {
  const lower = filePath.toLowerCase().endsWith(TFENC_SUFFIX)
    ? filePath.slice(0, -TFENC_SUFFIX.length)
    : filePath;
  const ext = path.extname(lower).toLowerCase();
  if (ext === ".safetensors") return "safetensors";
  if (PT_EXTS.has(ext)) return "pt";
  if (PICKLE_EXTS.has(ext)) return "pickle";
  if (IMAGE_EXTS.has(ext)) return "image";
  return "raw";
}

function decodeMasterKey(masterKeyB64Url: string, keyId: string): Buffer {
  const raw = decodeBase64UrlStrict(masterKeyB64Url.trim());
  if (!raw || raw.byteLength !== 32) {
    throw new ShieldError(
      "DECRYPTION_FAILED",
      `Asset master key "${keyId}" must be 32 bytes base64url.`,
    );
  }
  return raw;
}

function deriveFileDek(
  masterKey: Buffer,
  fileSalt: Buffer,
  header: Pick<EncryptedAssetHeader, "productId" | "keyId" | "originalName">,
): Buffer {
  const info = Buffer.from(
    `tfenc1|${header.productId}|${header.keyId}|${header.originalName}`,
    "utf8",
  );
  return Buffer.from(hkdfSync("sha256", masterKey, fileSalt, info, 32));
}

function buildChunkNonceAndAad(
  noncePrefix: Buffer,
  headerDigest: Buffer,
  chunkIndex: number,
  isFinal: boolean,
): { nonce: Buffer; aad: Buffer } {
  const finalByte = isFinal ? 1 : 0;
  const nonce = Buffer.allocUnsafe(12);
  noncePrefix.copy(nonce, 0);
  nonce.writeUInt32BE(chunkIndex, 7);
  nonce.writeUInt8(finalByte, 11);

  const aad = Buffer.allocUnsafe(37);
  headerDigest.copy(aad, 0);
  aad.writeUInt32BE(chunkIndex, 32);
  aad.writeUInt8(finalByte, 36);

  return { nonce, aad };
}

function parseAndValidateHeaderBytes(rawHeaderBytes: Buffer): {
  header: EncryptedAssetHeader;
  fileSalt: Buffer;
  noncePrefix: Buffer;
  headerDigest: Buffer;
} {
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawHeaderBytes.toString("utf8"));
  } catch {
    throw new ShieldError("MALFORMED_PAYLOAD", "TFENC header is not valid JSON.");
  }

  const parsed = AssetHeaderSchema.safeParse(parsedJson);
  if (!parsed.success) {
    throw new ShieldError(
      "MALFORMED_PAYLOAD",
      `Invalid TFENC header: ${parsed.error.issues.map((i) => i.message).join("; ")}`,
    );
  }

  const header = parsed.data;
  const expectedChunks =
    header.plaintextSize === 0
      ? 1
      : Math.ceil(header.plaintextSize / header.chunkSize);
  if (header.chunkCount !== expectedChunks) {
    throw new ShieldError(
      "MALFORMED_PAYLOAD",
      "TFENC header chunkCount does not match plaintextSize/chunkSize.",
    );
  }

  const fileSalt = decodeBase64UrlStrict(header.fileSalt);
  const noncePrefix = decodeBase64UrlStrict(header.noncePrefix);
  if (
    !fileSalt ||
    fileSalt.byteLength !== 16 ||
    !noncePrefix ||
    noncePrefix.byteLength !== 7
  ) {
    throw new ShieldError(
      "MALFORMED_PAYLOAD",
      "TFENC header contains invalid salt or noncePrefix.",
    );
  }

  const headerDigest = createHash("sha256").update(rawHeaderBytes).digest();
  return { header, fileSalt, noncePrefix, headerDigest };
}

export interface EncryptAssetOptions {
  productId: string;
  keyId: string;
  masterKeyB64Url: string;
  assetType?: AssetType;
  originalName?: string;
  chunkSize?: number;
}

/**
 * Encrypts a single asset file using chunked AES-256-GCM (TFENC1) with bounded RAM.
 */
export async function encryptAssetFile(
  inputPath: string,
  outputPath: string,
  options: EncryptAssetOptions,
): Promise<{ header: EncryptedAssetHeader; outputPath: string; encryptedSize: number }> {
  const chunkSize = options.chunkSize ?? TFENC_DEFAULT_CHUNK_SIZE;
  if (
    !Number.isInteger(chunkSize) ||
    chunkSize < TFENC_MIN_CHUNK_SIZE ||
    chunkSize > TFENC_MAX_CHUNK_SIZE
  ) {
    throw new Error(
      `chunkSize must be an integer between ${TFENC_MIN_CHUNK_SIZE} and ${TFENC_MAX_CHUNK_SIZE}.`,
    );
  }

  const resolvedIn = path.resolve(inputPath);
  const resolvedOut = path.resolve(outputPath);
  const st = await stat(resolvedIn);
  const plaintextSize = st.size;
  const chunkCount =
    plaintextSize === 0 ? 1 : Math.ceil(plaintextSize / chunkSize);

  const fileSalt = randomBytes(16);
  const noncePrefix = randomBytes(7);
  const originalName = options.originalName?.trim() || path.basename(resolvedIn);

  const header: EncryptedAssetHeader = {
    v: 1,
    alg: TFENC_ALG,
    productId: options.productId.trim(),
    keyId: options.keyId.trim(),
    assetType: options.assetType ?? inferAssetType(resolvedIn),
    originalName,
    chunkSize,
    plaintextSize,
    chunkCount,
    fileSalt: fileSalt.toString("base64url"),
    noncePrefix: noncePrefix.toString("base64url"),
  };

  const headerBytes = canonicalizeJcsBytes(header);
  if (headerBytes.byteLength > TFENC_MAX_HEADER_BYTES) {
    throw new Error("TFENC header exceeds maximum permitted size.");
  }

  const headerLenBuf = Buffer.allocUnsafe(4);
  headerLenBuf.writeUInt32BE(headerBytes.byteLength, 0);
  const headerDigest = createHash("sha256").update(headerBytes).digest();

  const masterKey = decodeMasterKey(options.masterKeyB64Url, header.keyId);
  const dek = deriveFileDek(masterKey, fileSalt, header);

  await mkdir(path.dirname(resolvedOut), { recursive: true });
  const inFh = await open(resolvedIn, "r");
  const outFh = await open(resolvedOut, "w", 0o644);
  const readBuf = Buffer.allocUnsafe(chunkSize);

  try {
    await outFh.write(TFENC_MAGIC);
    await outFh.write(headerLenBuf);
    await outFh.write(headerBytes);

    if (plaintextSize === 0) {
      const { nonce, aad } = buildChunkNonceAndAad(
        noncePrefix,
        headerDigest,
        0,
        true,
      );
      const cipher = createCipheriv("aes-256-gcm", dek, nonce);
      cipher.setAAD(aad);
      cipher.final();
      await outFh.write(cipher.getAuthTag());
    } else {
      let offset = 0;
      for (let i = 0; i < chunkCount; i++) {
        const toRead = Math.min(chunkSize, plaintextSize - offset);
        let filled = 0;
        while (filled < toRead) {
          const { bytesRead } = await inFh.read(
            readBuf,
            filled,
            toRead - filled,
            offset + filled,
          );
          if (bytesRead <= 0) {
            throw new Error(`Unexpected EOF while reading ${resolvedIn}`);
          }
          filled += bytesRead;
        }

        const isFinal = i === chunkCount - 1;
        const { nonce, aad } = buildChunkNonceAndAad(
          noncePrefix,
          headerDigest,
          i,
          isFinal,
        );
        const cipher = createCipheriv("aes-256-gcm", dek, nonce);
        cipher.setAAD(aad);
        const ct = cipher.update(readBuf.subarray(0, toRead));
        const finalCt = cipher.final();
        const tag = cipher.getAuthTag();
        if (ct.byteLength > 0) await outFh.write(ct);
        if (finalCt.byteLength > 0) await outFh.write(finalCt);
        await outFh.write(tag);
        offset += toRead;
      }
    }

    const outStat = await outFh.stat();
    return {
      header,
      outputPath: resolvedOut,
      encryptedSize: outStat.size,
    };
  } finally {
    masterKey.fill(0);
    dek.fill(0);
    readBuf.fill(0);
    await inFh.close();
    await outFh.close();
  }
}

/**
 * Encrypts an in-memory Buffer into TFENC1 binary format.
 */
export function encryptAssetBuffer(
  plaintext: Buffer,
  options: EncryptAssetOptions,
): { header: EncryptedAssetHeader; encrypted: Buffer } {
  const chunkSize = options.chunkSize ?? TFENC_DEFAULT_CHUNK_SIZE;
  const plaintextSize = plaintext.byteLength;
  const chunkCount =
    plaintextSize === 0 ? 1 : Math.ceil(plaintextSize / chunkSize);

  const fileSalt = randomBytes(16);
  const noncePrefix = randomBytes(7);
  const originalName = options.originalName?.trim() || "asset.bin";

  const header: EncryptedAssetHeader = {
    v: 1,
    alg: TFENC_ALG,
    productId: options.productId.trim(),
    keyId: options.keyId.trim(),
    assetType: options.assetType ?? inferAssetType(originalName),
    originalName,
    chunkSize,
    plaintextSize,
    chunkCount,
    fileSalt: fileSalt.toString("base64url"),
    noncePrefix: noncePrefix.toString("base64url"),
  };

  const headerBytes = canonicalizeJcsBytes(header);
  const headerLenBuf = Buffer.allocUnsafe(4);
  headerLenBuf.writeUInt32BE(headerBytes.byteLength, 0);
  const headerDigest = createHash("sha256").update(headerBytes).digest();

  const masterKey = decodeMasterKey(options.masterKeyB64Url, header.keyId);
  const dek = deriveFileDek(masterKey, fileSalt, header);
  const parts: Buffer[] = [TFENC_MAGIC, headerLenBuf, headerBytes];

  try {
    for (let i = 0; i < chunkCount; i++) {
      const start = i * chunkSize;
      const end = Math.min(start + chunkSize, plaintextSize);
      const isFinal = i === chunkCount - 1;
      const { nonce, aad } = buildChunkNonceAndAad(
        noncePrefix,
        headerDigest,
        i,
        isFinal,
      );
      const cipher = createCipheriv("aes-256-gcm", dek, nonce);
      cipher.setAAD(aad);
      const ct = cipher.update(plaintext.subarray(start, end));
      const fin = cipher.final();
      const tag = cipher.getAuthTag();
      if (ct.byteLength > 0) parts.push(ct);
      if (fin.byteLength > 0) parts.push(fin);
      parts.push(tag);
    }
    return { header, encrypted: Buffer.concat(parts) };
  } finally {
    masterKey.fill(0);
    dek.fill(0);
  }
}

export interface DecryptAssetOptions {
  assetKeys: Record<string, string>;
  expectedProductId: string;
}

/**
 * Decrypts a TFENC1 Buffer completely in memory after authenticating header & every chunk.
 */
export function decryptAssetBuffer(
  encryptedBuffer: Buffer,
  options: DecryptAssetOptions,
): { header: EncryptedAssetHeader; plaintext: Buffer } {
  if (encryptedBuffer.byteLength < 12) {
    throw new ShieldError("INVALID_TOKEN_FORMAT", "Encrypted asset is too small.");
  }
  if (!encryptedBuffer.subarray(0, 8).equals(TFENC_MAGIC)) {
    throw new ShieldError("INVALID_TOKEN_FORMAT", "Missing TFENC001 file magic.");
  }

  const headerLen = encryptedBuffer.readUInt32BE(8);
  if (headerLen <= 0 || headerLen > TFENC_MAX_HEADER_BYTES || 12 + headerLen > encryptedBuffer.byteLength) {
    throw new ShieldError("MALFORMED_PAYLOAD", "Invalid TFENC header length.");
  }

  const rawHeaderBytes = encryptedBuffer.subarray(12, 12 + headerLen);
  const { header, fileSalt, noncePrefix, headerDigest } =
    parseAndValidateHeaderBytes(rawHeaderBytes);

  if (header.productId !== options.expectedProductId) {
    throw new ShieldError(
      "PRODUCT_MISMATCH",
      `Encrypted asset belongs to product "${header.productId}", not "${options.expectedProductId}".`,
    );
  }

  const expectedTotal =
    12 + headerLen + header.plaintextSize + header.chunkCount * TFENC_TAG_BYTES;
  if (encryptedBuffer.byteLength !== expectedTotal) {
    throw new ShieldError(
      "DECRYPTION_FAILED",
      "Encrypted asset length mismatch (truncated or trailing bytes).",
    );
  }

  const masterKeyB64 = options.assetKeys[header.keyId];
  if (!masterKeyB64) {
    throw new ShieldError(
      "UNKNOWN_KEY_ID",
      `License token does not contain asset key "${header.keyId}".`,
    );
  }

  const masterKey = decodeMasterKey(masterKeyB64, header.keyId);
  const dek = deriveFileDek(masterKey, fileSalt, header);
  const output = Buffer.allocUnsafe(header.plaintextSize);

  let cursor = 12 + headerLen;
  let outOffset = 0;

  try {
    for (let i = 0; i < header.chunkCount; i++) {
      const isFinal = i === header.chunkCount - 1;
      const plainLen =
        header.plaintextSize === 0
          ? 0
          : isFinal
            ? header.plaintextSize - i * header.chunkSize
            : header.chunkSize;
      const ct = encryptedBuffer.subarray(cursor, cursor + plainLen);
      const tag = encryptedBuffer.subarray(
        cursor + plainLen,
        cursor + plainLen + TFENC_TAG_BYTES,
      );
      cursor += plainLen + TFENC_TAG_BYTES;

      const { nonce, aad } = buildChunkNonceAndAad(
        noncePrefix,
        headerDigest,
        i,
        isFinal,
      );
      const decipher = createDecipheriv("aes-256-gcm", dek, nonce);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const dec1 = decipher.update(ct);
      const dec2 = decipher.final();
      if (dec1.byteLength > 0) {
        dec1.copy(output, outOffset);
        outOffset += dec1.byteLength;
      }
      if (dec2.byteLength > 0) {
        dec2.copy(output, outOffset);
        outOffset += dec2.byteLength;
      }
    }
    return { header, plaintext: output };
  } catch (err) {
    output.fill(0);
    if (err instanceof ShieldError) throw err;
    throw new ShieldError(
      "DECRYPTION_FAILED",
      "Encrypted asset failed authentication or key verification.",
    );
  } finally {
    masterKey.fill(0);
    dek.fill(0);
  }
}

/**
 * Streams and decrypts a TFENC1 file directly into an in-memory Buffer without writing plaintext to disk.
 */
export async function decryptAssetFileToBuffer(
  encPath: string,
  options: DecryptAssetOptions,
): Promise<{ header: EncryptedAssetHeader; plaintext: Buffer }> {
  const resolved = path.resolve(encPath);
  const fh = await open(resolved, "r");

  try {
    const fileStat = await fh.stat();
    if (fileStat.size < 12) {
      throw new ShieldError("INVALID_TOKEN_FORMAT", "Encrypted asset file is too small.");
    }

    const prefix = Buffer.allocUnsafe(12);
    const { bytesRead: pRead } = await fh.read(prefix, 0, 12, 0);
    if (pRead !== 12 || !prefix.subarray(0, 8).equals(TFENC_MAGIC)) {
      throw new ShieldError("INVALID_TOKEN_FORMAT", "Missing TFENC001 file magic.");
    }

    const headerLen = prefix.readUInt32BE(8);
    if (
      headerLen <= 0 ||
      headerLen > TFENC_MAX_HEADER_BYTES ||
      12 + headerLen > fileStat.size
    ) {
      throw new ShieldError("MALFORMED_PAYLOAD", "Invalid TFENC header length.");
    }

    const rawHeaderBytes = Buffer.allocUnsafe(headerLen);
    const { bytesRead: hRead } = await fh.read(rawHeaderBytes, 0, headerLen, 12);
    if (hRead !== headerLen) {
      throw new ShieldError("MALFORMED_PAYLOAD", "Failed to read TFENC header.");
    }

    const { header, fileSalt, noncePrefix, headerDigest } =
      parseAndValidateHeaderBytes(rawHeaderBytes);

    if (header.productId !== options.expectedProductId) {
      throw new ShieldError(
        "PRODUCT_MISMATCH",
        `Encrypted asset belongs to product "${header.productId}", not "${options.expectedProductId}".`,
      );
    }

    const expectedTotal =
      12 + headerLen + header.plaintextSize + header.chunkCount * TFENC_TAG_BYTES;
    if (fileStat.size !== expectedTotal) {
      throw new ShieldError(
        "DECRYPTION_FAILED",
        "Encrypted asset file size mismatch (truncated or modified).",
      );
    }

    const masterKeyB64 = options.assetKeys[header.keyId];
    if (!masterKeyB64) {
      throw new ShieldError(
        "UNKNOWN_KEY_ID",
        `License token does not contain asset key "${header.keyId}".`,
      );
    }

    const masterKey = decodeMasterKey(masterKeyB64, header.keyId);
    const dek = deriveFileDek(masterKey, fileSalt, header);
    const output = Buffer.allocUnsafe(header.plaintextSize);
    const chunkBuf = Buffer.allocUnsafe(header.chunkSize + TFENC_TAG_BYTES);

    let fileOffset = 12 + headerLen;
    let outOffset = 0;

    try {
      for (let i = 0; i < header.chunkCount; i++) {
        const isFinal = i === header.chunkCount - 1;
        const plainLen =
          header.plaintextSize === 0
            ? 0
            : isFinal
              ? header.plaintextSize - i * header.chunkSize
              : header.chunkSize;
        const chunkTotal = plainLen + TFENC_TAG_BYTES;

        let filled = 0;
        while (filled < chunkTotal) {
          const { bytesRead } = await fh.read(
            chunkBuf,
            filled,
            chunkTotal - filled,
            fileOffset + filled,
          );
          if (bytesRead <= 0) {
            throw new ShieldError("DECRYPTION_FAILED", "Unexpected EOF in TFENC file.");
          }
          filled += bytesRead;
        }
        fileOffset += chunkTotal;

        const ct = chunkBuf.subarray(0, plainLen);
        const tag = chunkBuf.subarray(plainLen, plainLen + TFENC_TAG_BYTES);
        const { nonce, aad } = buildChunkNonceAndAad(
          noncePrefix,
          headerDigest,
          i,
          isFinal,
        );
        const decipher = createDecipheriv("aes-256-gcm", dek, nonce);
        decipher.setAAD(aad);
        decipher.setAuthTag(tag);
        const dec1 = decipher.update(ct);
        const dec2 = decipher.final();
        if (dec1.byteLength > 0) {
          dec1.copy(output, outOffset);
          outOffset += dec1.byteLength;
        }
        if (dec2.byteLength > 0) {
          dec2.copy(output, outOffset);
          outOffset += dec2.byteLength;
        }
      }
      return { header, plaintext: output };
    } catch (err) {
      output.fill(0);
      if (err instanceof ShieldError) throw err;
      throw new ShieldError(
        "DECRYPTION_FAILED",
        "Encrypted asset failed authentication or key verification.",
      );
    } finally {
      masterKey.fill(0);
      dek.fill(0);
      chunkBuf.fill(0);
    }
  } finally {
    await fh.close();
  }
}
